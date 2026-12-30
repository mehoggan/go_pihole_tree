package blocks

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3" // database driver
)

// Entry is one manually blocked domain.
type Entry struct {
	Domain  string
	Since   time.Time
	By      string // who blocked it
	Problem string // non-empty: the last change didn't reach every Pi-hole
}

// Manager keeps the list of manual blocks (in its own database, since the
// collector owns tree.db) and applies changes to every Pi-hole.
type Manager struct {
	Targets []Target
	Devices []string // the only device IPs that may be blocked

	db   *sql.DB
	http *http.Client
	mu   sync.Mutex // one change at a time
}

// Open opens (creating it if needed) the list at path.
func Open(path string, targets []Target, devices []string) (*Manager, error) {
	db, err := sql.Open("sqlite3", "file:"+path+"?_busy_timeout=5000")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS manual_blocks (
		client_ip  TEXT NOT NULL,
		domain     TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		created_by TEXT NOT NULL,
		problem    TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (client_ip, domain))`); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return &Manager{Targets: targets, Devices: devices, db: db, http: &http.Client{Timeout: 10 * time.Second}}, nil
}

// Close closes the database.
func (m *Manager) Close() error { return m.db.Close() }

// Supports reports whether ip is a device this app may block domains for.
func (m *Manager) Supports(ip string) bool {
	return m != nil && ip != "" && slices.Contains(m.Devices, ip)
}

// List returns ip's manual blocks by name.
func (m *Manager) List(ip string) ([]*Entry, error) {
	rows, err := m.db.Query(`SELECT domain, created_at, created_by, problem FROM manual_blocks WHERE client_ip = ? ORDER BY domain`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Entry
	for rows.Next() {
		var e Entry
		var ts int64
		if err := rows.Scan(&e.Domain, &ts, &e.By, &e.Problem); err != nil {
			return nil, err
		}
		e.Since = time.Unix(ts, 0)
		out = append(out, &e)
	}
	return out, rows.Err()
}

var domainRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)

// Set blocks or unblocks exactly name for ip on every Pi-hole. The entry is
// written before the Pi-holes are touched and only cleared once all of them
// agree, so a half-finished change stays visible and can be retried.
// problem describes such a change; err means nothing was attempted.
func (m *Manager) Set(ctx context.Context, ip, name, by string, block bool) (problem string, err error) {
	name = strings.ToLower(name)
	if !m.Supports(ip) {
		return "", fmt.Errorf("blocking is not enabled for %q", ip)
	}
	if len(name) > 253 || !domainRE.MatchString(name) {
		return "", fmt.Errorf("%q is not a domain name", name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if block {
		_, err = m.db.Exec(`INSERT INTO manual_blocks VALUES (?, ?, ?, ?, 'block not finished')
			ON CONFLICT DO UPDATE SET problem = excluded.problem`, ip, name, time.Now().Unix(), by)
	} else {
		_, err = m.db.Exec(`UPDATE manual_blocks SET problem = 'unblock not finished' WHERE client_ip = ? AND domain = ?`, ip, name)
	}
	if err != nil {
		return "", err
	}

	problems := make([]string, len(m.Targets))
	var wg sync.WaitGroup
	for i, t := range m.Targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.apply(ctx, t, ip, name, block); err != nil {
				problems[i] = t.Name + ": " + err.Error()
			}
		}()
	}
	wg.Wait()
	problems = slices.DeleteFunc(problems, func(p string) bool { return p == "" })
	if len(problems) > 0 {
		problem = "Could not " + map[bool]string{true: "block", false: "unblock"}[block] + " on " + strings.Join(problems, "; ")
	}

	if !block && problem == "" {
		_, err = m.db.Exec(`DELETE FROM manual_blocks WHERE client_ip = ? AND domain = ?`, ip, name)
	} else {
		_, err = m.db.Exec(`UPDATE manual_blocks SET problem = ? WHERE client_ip = ? AND domain = ?`, problem, ip, name)
	}
	return problem, err
}

func (m *Manager) apply(ctx context.Context, t Target, ip, name string, block bool) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	s, err := login(ctx, m.http, t)
	if err != nil {
		return err
	}
	defer s.logout()
	if block {
		return s.block(ip, name)
	}
	return s.unblock(ip, name)
}
