package web

import (
	"context"
	"net/http"
	"net/url"

	"github.com/mehoggan/go_pihole_tree/internal/blocks"
)

// blocksView is what the "blocks" template (the manual block list below the
// Activity tables) needs. Nil when the picked device can't be blocked.
type blocksView struct {
	IP      string
	Entries []*blocks.Entry
	CanEdit bool // signed in as someone who may make changes
	By      map[string]*blocks.Entry
}

func (s *Server) blocksFor(ip string, r *http.Request) *blocksView {
	if !s.Blocks.Supports(ip) {
		return nil
	}
	entries, err := s.Blocks.List(ip)
	if err != nil {
		s.Log.Error("blocks: list", "ip", ip, "err", err)
		return nil
	}
	v := &blocksView{IP: ip, Entries: entries, By: map[string]*blocks.Entry{}}
	for _, e := range entries {
		e.Since = e.Since.In(s.Location)
		v.By[e.Domain] = e
	}
	if s.Access != nil {
		_, err := s.Access.Admin(r)
		v.CanEdit = err == nil
	}
	return v
}

// sameOrigin reports whether a browser sent r from this site's own pages,
// so another site can't make a signed-in browser change blocks.
func sameOrigin(r *http.Request) bool {
	if f := r.Header.Get("Sec-Fetch-Site"); f != "" {
		return f == "same-origin"
	}
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Host != "" && u.Host == r.Host
}

// setBlock handles the toggles: it blocks or unblocks one domain for one
// device and replies with the refreshed list, which the page's script also
// uses to update the toggles.
func (s *Server) setBlock(w http.ResponseWriter, r *http.Request) {
	if s.Blocks == nil || s.Access == nil {
		http.Error(w, "blocking is not set up", http.StatusNotFound)
		return
	}
	who, err := s.Access.Admin(r)
	if err != nil {
		s.Log.Warn("block refused", "err", err, "remote", r.RemoteAddr)
		http.Error(w, "Not allowed: "+err.Error(), http.StatusForbidden)
		return
	}
	if !sameOrigin(r) {
		http.Error(w, "Not allowed: request came from another site", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	ip, name, action := r.PostFormValue("ip"), r.PostFormValue("domain"), r.PostFormValue("action")
	if action != "block" && action != "unblock" {
		http.Error(w, "action must be block or unblock", http.StatusBadRequest)
		return
	}
	problem, err := s.Blocks.Set(context.WithoutCancel(r.Context()), ip, name, who, action == "block")
	s.Log.Info("manual block", "action", action, "ip", ip, "domain", name, "by", who, "problem", problem, "err", err)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.exec(w, "blocks", s.blocksFor(ip, r))
}
