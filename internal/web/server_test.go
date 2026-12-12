package web

import (
	"database/sql"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func TestServer_RendersTabsAndPanes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tree.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE domain_segments (source TEXT, client_ip TEXT, full_domain TEXT, segment TEXT, depth INTEGER, parent TEXT, path TEXT, hits INTEGER, blocked_hits INTEGER, risky_hits INTEGER, updated_at TIMESTAMP)`,
		`CREATE TABLE clients (ip TEXT PRIMARY KEY, name TEXT, last_seen TIMESTAMP)`,
		`INSERT INTO domain_segments VALUES ('pi1','10.0.0.5','com','com',0,NULL,'com',4,2,2,0)`,
		`INSERT INTO domain_segments VALUES ('pi1','10.0.0.5','bad.com','bad',1,'com','bad.com',2,2,2,0)`,
		`INSERT INTO domain_segments VALUES ('pi1','10.0.0.5','ok.com','ok',1,'com','ok.com',2,0,0,0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s := &Server{DBPath: path, MaxNodes: 50, RefreshEvery: 30 * time.Minute, Location: time.UTC,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.Refresh()

	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	for _, want := range []string{"10.0.0.5", ".com", "<svg", "#d62728", "Flagged domains", "bad.com", `content="1800"`, `href="/favicon.svg"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}

	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/pane?ip=10.0.0.5&tld=com", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<svg") {
		t.Errorf("pane: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Errorf("healthz = %d %s", rec.Code, rec.Body.String())
	}
}

func TestFavicon(t *testing.T) {
	s := &Server{}
	for path, ctype := range map[string]string{"/favicon.svg": "image/svg+xml", "/favicon.ico": "image/x-icon"} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != ctype || rec.Body.Len() == 0 {
			t.Errorf("%s: %d %q %d bytes", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.Len())
		}
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/favicon.svg", nil))
	if b := rec.Body.String(); !strings.Contains(b, "radialGradient") || !strings.HasPrefix(b, "<svg") {
		t.Errorf("favicon.svg is not the web icon: %.80q", b)
	}
}
