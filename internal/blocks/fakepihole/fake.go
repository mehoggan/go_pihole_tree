// Package fakepihole is an in-memory stand-in for the parts of the Pi-hole
// v6 API manual blocking uses, for tests.
package fakepihole

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// Item is a group, client or deny rule.
type Item struct {
	ID      int     `json:"id"`
	Name    string  `json:"name,omitempty"`
	Client  string  `json:"client,omitempty"`
	Domain  string  `json:"domain,omitempty"`
	Comment *string `json:"comment"`
	Groups  []int   `json:"groups"`
	Enabled bool    `json:"enabled"`
}

// Server is the fake. Set its fields before use; read them via Snapshot.
type Server struct {
	Password string
	ReadOnly bool // refuse changes, as for a session without write access
	Groups   []Item
	Clients  []Item
	Domains  []Item            // exact deny rules
	Devices  map[string]string // ip -> MAC

	mu       sync.Mutex
	Sessions int // logged in and not logged out
}

// Snapshot returns copies of the current clients, deny rules and session count.
func (f *Server) Snapshot() (clients, domains []Item, sessions int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.Clients), slices.Clone(f.Domains), f.Sessions
}

func reply(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

func (f *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api")
	fail := func(code int, msg string) { reply(w, code, map[string]any{"error": map[string]string{"message": msg}}) }
	var in Item
	in.Enabled = true
	if path == "/auth" && r.Method == http.MethodPost {
		var c struct{ Password string }
		json.NewDecoder(r.Body).Decode(&c) //nolint:errcheck
		if c.Password != f.Password {
			fail(401, "password incorrect")
			return
		}
		f.Sessions++
		reply(w, 200, map[string]any{"session": map[string]any{"valid": true, "sid": "sid"}})
		return
	}
	if r.Header.Get("X-FTL-SID") != "sid" {
		fail(401, "Unauthorized")
		return
	}
	if path == "/auth" {
		f.Sessions--
		w.WriteHeader(204)
		return
	}
	if r.Method != http.MethodGet && f.ReadOnly {
		fail(403, "Forbidden")
		return
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			fail(400, err.Error())
			return
		}
		if in.Groups == nil {
			in.Groups = []int{0} // as Pi-hole does: the Default group
		}
	}
	var list *[]Item
	var field, key string
	name := func(i Item) string { return i.Name + i.Client + i.Domain }
	switch {
	case path == "/network/devices":
		var out []any
		for ip, mac := range f.Devices {
			out = append(out, map[string]any{"hwaddr": mac, "ips": []any{map[string]string{"ip": ip}}})
		}
		reply(w, 200, map[string]any{"devices": out})
		return
	case strings.HasPrefix(path, "/groups"):
		list, field, key = &f.Groups, "groups", strings.TrimPrefix(path, "/groups")
	case strings.HasPrefix(path, "/clients"):
		list, field, key = &f.Clients, "clients", strings.TrimPrefix(path, "/clients")
	case strings.HasPrefix(path, "/domains/deny/exact"):
		list, field, key = &f.Domains, "domains", strings.TrimPrefix(path, "/domains/deny/exact")
	default:
		fail(404, "not found")
		return
	}
	key = strings.TrimPrefix(key, "/")
	at := slices.IndexFunc(*list, func(i Item) bool { return name(i) == key })
	switch r.Method {
	case http.MethodGet:
		out := []Item{}
		for _, i := range *list {
			if key == "" || name(i) == key {
				out = append(out, i)
			}
		}
		reply(w, 200, map[string]any{field: out})
	case http.MethodPost:
		if slices.ContainsFunc(*list, func(i Item) bool { return name(i) == name(in) }) {
			fail(400, "UNIQUE constraint failed")
			return
		}
		in.ID = len(*list) + 1
		*list = append(*list, in)
		reply(w, 201, map[string]any{})
	case http.MethodPut:
		if at < 0 {
			fail(404, "not found")
			return
		}
		(*list)[at].Comment, (*list)[at].Groups, (*list)[at].Enabled = in.Comment, in.Groups, in.Enabled
		reply(w, 200, map[string]any{})
	case http.MethodDelete:
		if at < 0 {
			fail(404, "not found")
			return
		}
		*list = slices.Delete(*list, at, at+1)
		w.WriteHeader(204)
	}
}
