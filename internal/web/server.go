// Package web serves the domain graphs. Everything is pre-rendered into an
// immutable Snapshot on a schedule (see Server.Refresh), so page views cost
// nothing but a map lookup.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/mehoggan/go_pihole_tree/internal/data"
	"github.com/mehoggan/go_pihole_tree/internal/radial"
	"github.com/mehoggan/go_pihole_tree/internal/render"
)

//go:embed templates/*.html
var templateFS embed.FS

var tmpl = template.Must(template.ParseFS(templateFS, "templates/*.html"))

//go:embed static/favicon.svg
var faviconSVG []byte

//go:embed static/favicon.ico
var faviconICO []byte

// asset serves an embedded file. The icons only change with a new binary,
// so browsers may cache them for a day.
func asset(contentType string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(body)
	}
}

// Pane is one TLD's graph for one client.
type Pane struct {
	TLD      string
	Hits     int
	Flagged  int
	Shown    int // nodes drawn (after pruning)
	Total    int // nodes before pruning
	SVG      template.HTML
	Flaggeds []*data.Node // flagged domains in this pane
}

// Tab is one client.
type Tab struct {
	Client data.Client
	Panes  []Pane
}

// Snapshot is everything rendered at one refresh.
type Snapshot struct {
	Built   time.Time
	Tabs    []*Tab
	ByIP    map[string]*Tab
	Took    time.Duration
	Problem string // non-empty if the last refresh failed
}

// Server holds the latest snapshot.
type Server struct {
	DBPath       string
	MaxNodes     int // per pane
	RefreshEvery time.Duration
	Location     *time.Location
	Log          *slog.Logger

	mu   sync.RWMutex
	snap *Snapshot
}

// Refresh rebuilds the snapshot from the database. On failure the previous
// snapshot stays in place and the error is shown on the page.
func (s *Server) Refresh() {
	start := time.Now()
	snap, err := s.build()
	if err != nil {
		s.Log.Error("refresh failed", "err", err)
		s.mu.Lock()
		if s.snap == nil {
			s.snap = &Snapshot{ByIP: map[string]*Tab{}}
		}
		s.snap.Problem = err.Error()
		s.mu.Unlock()
		return
	}
	snap.Took = time.Since(start)
	panes := 0
	for _, t := range snap.Tabs {
		panes += len(t.Panes)
	}
	s.Log.Info("refreshed", "clients", len(snap.Tabs), "panes", panes, "took", snap.Took)
	s.mu.Lock()
	s.snap = snap
	s.mu.Unlock()
}

func (s *Server) build() (*Snapshot, error) {
	st, err := data.Open(s.DBPath)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", s.DBPath, err)
	}
	defer st.Close()

	clients, err := st.Clients()
	if err != nil {
		return nil, fmt.Errorf("clients: %w", err)
	}
	snap := &Snapshot{Built: time.Now().In(s.Location), ByIP: map[string]*Tab{}}
	opts := radial.DefaultOptions()
	for _, c := range clients {
		forest, err := st.Forest(c.IP)
		if err != nil {
			return nil, fmt.Errorf("forest for %s: %w", c.IP, err)
		}
		tab := &Tab{Client: c}
		for _, root := range forest {
			pruned := data.Prune(root, s.MaxNodes)
			l := radial.Compute(pruned, opts)
			if err := l.Verify(); err != nil {
				// Should be impossible by construction; log loudly rather
				// than hide the pane.
				s.Log.Error("layout not planar", "ip", c.IP, "tld", root.Label, "err", err)
			}
			tab.Panes = append(tab.Panes, Pane{
				TLD: root.Label, Hits: root.Hits, Flagged: root.Flagged,
				Shown: data.Count(pruned), Total: data.Count(root),
				SVG:      template.HTML(render.SVG(l)), //nolint:gosec // generated, all text escaped
				Flaggeds: data.FlaggedDomains(root),
			})
		}
		snap.Tabs = append(snap.Tabs, tab)
		snap.ByIP[c.IP] = tab
	}
	return snap, nil
}

func (s *Server) current() *Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.snap == nil {
		return &Snapshot{ByIP: map[string]*Tab{}, Problem: "first refresh still running"}
	}
	return s.snap
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("GET /pane", s.pane)
	mux.HandleFunc("GET /favicon.svg", asset("image/svg+xml", faviconSVG))
	mux.HandleFunc("GET /favicon.ico", asset("image/x-icon", faviconICO))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		snap := s.current()
		if snap.Problem != "" {
			http.Error(w, snap.Problem, http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, "ok %s\n", snap.Built.Format(time.RFC3339))
	})
	return mux
}

type pageData struct {
	Snap        *Snapshot
	Active      *Tab
	RefreshSecs int
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	snap := s.current()
	var active *Tab
	if ip := r.URL.Query().Get("ip"); ip != "" {
		active = snap.ByIP[ip]
		if active == nil {
			http.Error(w, "no data for that IP today", http.StatusNotFound)
			return
		}
	} else if len(snap.Tabs) > 0 {
		active = snap.Tabs[0]
	}
	s.exec(w, "page.html", pageData{Snap: snap, Active: active, RefreshSecs: int(s.RefreshEvery.Seconds())})
}

func (s *Server) pane(w http.ResponseWriter, r *http.Request) {
	snap := s.current()
	tab := snap.ByIP[r.URL.Query().Get("ip")]
	if tab == nil {
		http.NotFound(w, r)
		return
	}
	tld := r.URL.Query().Get("tld")
	for i := range tab.Panes {
		if tab.Panes[i].TLD == tld {
			s.exec(w, "pane.html", struct {
				Tab         *Tab
				Pane        *Pane
				RefreshSecs int
			}{tab, &tab.Panes[i], int(s.RefreshEvery.Seconds())})
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) exec(w http.ResponseWriter, name string, v any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, name, v); err != nil {
		s.Log.Error("template", "name", name, "err", err)
	}
}
