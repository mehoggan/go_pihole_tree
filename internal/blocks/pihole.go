// Package blocks lets the web app block a domain for one device: it keeps
// its own list of manual blocks and applies each to every Pi-hole.
package blocks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// Target is one Pi-hole (v6) instance.
type Target struct {
	Name     string
	BaseURL  string
	Password string
}

// ParseTargets reads the collector's formats: "name=url,..." and
// "name=password,...".
func ParseTargets(hosts, passwords string) ([]Target, error) {
	pw := map[string]string{}
	for _, kv := range strings.Split(passwords, ",") {
		if name, v, ok := strings.Cut(kv, "="); ok {
			pw[strings.TrimSpace(name)] = strings.TrimSpace(v)
		}
	}
	var out []Target
	for _, kv := range strings.Split(hosts, ",") {
		if kv = strings.TrimSpace(kv); kv == "" {
			continue
		}
		name, u, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("PIHOLE_HOSTS entry %q must be name=url", kv)
		}
		name = strings.TrimSpace(name)
		out = append(out, Target{Name: name, BaseURL: strings.TrimRight(strings.TrimSpace(u), "/"), Password: pw[name]})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("PIHOLE_HOSTS is empty")
	}
	return out, nil
}

// ownComment marks the groups, clients and domains this app creates.
const ownComment = "pihole-graph manual block"

func groupName(ip string) string { return "pihole-graph-" + ip }

type group struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type client struct {
	Client  string  `json:"client"`
	Comment *string `json:"comment"`
	Groups  []int   `json:"groups"`
}

type domain struct {
	Domain  string  `json:"domain"`
	Comment *string `json:"comment"`
	Groups  []int   `json:"groups"`
	Enabled bool    `json:"enabled"`
}

// session is one logged-in Pi-hole API session.
type session struct {
	ctx  context.Context
	http *http.Client
	base string
	sid  string
}

// call sends one API request and decodes the reply into out (if non-nil).
// A 404 on GET leaves out untouched: "no such item".
func (s *session) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(s.ctx, method, s.base+"/api"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.sid != "" {
		req.Header.Set("X-FTL-SID", s.sid)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if method == http.MethodGet && resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		json.Unmarshal(b, &e) //nolint:errcheck // best effort, for the message
		return fmt.Errorf("%s %s: status %d %s", method, path, resp.StatusCode, e.Error.Message)
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	return nil
}

func login(ctx context.Context, hc *http.Client, t Target) (*session, error) {
	s := &session{ctx: ctx, http: hc, base: t.BaseURL}
	if t.Password == "" {
		return s, nil
	}
	var r struct {
		Session struct {
			Valid bool   `json:"valid"`
			SID   string `json:"sid"`
		} `json:"session"`
	}
	if err := s.call(http.MethodPost, "/auth", map[string]string{"password": t.Password}, &r); err != nil {
		return nil, err
	}
	if !r.Session.Valid || r.Session.SID == "" {
		return nil, fmt.Errorf("login rejected")
	}
	s.sid = r.Session.SID
	return s, nil
}

// logout frees the session; Pi-hole allows only a limited number.
func (s *session) logout() {
	if s.sid != "" {
		s.call(http.MethodDelete, "/auth", nil, nil) //nolint:errcheck // it expires anyway
	}
}

func (s *session) group(name string) (*group, error) {
	var r struct {
		Groups []group `json:"groups"`
	}
	if err := s.call(http.MethodGet, "/groups/"+url.PathEscape(name), nil, &r); err != nil {
		return nil, err
	}
	for i := range r.Groups {
		if r.Groups[i].Name == name {
			return &r.Groups[i], nil
		}
	}
	return nil, nil
}

// ensureGroup returns the id of the device's own group, creating it.
func (s *session) ensureGroup(ip string) (int, error) {
	name := groupName(ip)
	g, err := s.group(name)
	if err != nil {
		return 0, err
	}
	if g == nil {
		if err := s.call(http.MethodPost, "/groups", map[string]any{"name": name, "comment": ownComment, "enabled": true}, nil); err != nil {
			return 0, err
		}
		if g, err = s.group(name); err != nil {
			return 0, err
		}
		if g == nil {
			return 0, fmt.Errorf("group %s was not created", name)
		}
	}
	if !g.Enabled {
		return 0, fmt.Errorf("group %s is disabled in Pi-hole", name)
	}
	return g.ID, nil
}

func (s *session) clients() ([]client, error) {
	var r struct {
		Clients []client `json:"clients"`
	}
	err := s.call(http.MethodGet, "/clients", nil, &r)
	return r.Clients, err
}

func findClient(cs []client, ip string) *client {
	for i := range cs {
		if cs[i].Client == ip {
			return &cs[i]
		}
	}
	return nil
}

// inheritedGroups returns the groups ip gets today without a client entry
// of its own. Pi-hole prefers an IP entry over subnet, MAC, hostname and
// interface ones, so adding one must carry these over or the device would
// silently lose whatever filtering they give it.
func (s *session) inheritedGroups(cs []client, ip string) ([]int, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, err
	}
	var best *client
	bits := -1
	var macs []*client
	for i := range cs {
		c := &cs[i]
		if p, err := netip.ParsePrefix(c.Client); err == nil {
			if p.Contains(addr) && p.Bits() > bits {
				best, bits = c, p.Bits()
			}
			continue
		}
		if _, err := netip.ParseAddr(c.Client); err == nil {
			continue // another device
		}
		if len(c.Client) == 17 && strings.Count(c.Client, ":") == 5 {
			macs = append(macs, c)
			continue
		}
		return nil, fmt.Errorf("Pi-hole client %q is a hostname or interface, so it's unclear whether it covers %s; add %s as a client in Pi-hole first", c.Client, ip, ip)
	}
	if best != nil {
		return best.Groups, nil
	}
	if len(macs) > 0 {
		var r struct {
			Devices []struct {
				HWAddr string `json:"hwaddr"`
				IPs    []struct {
					IP string `json:"ip"`
				} `json:"ips"`
			} `json:"devices"`
		}
		if err := s.call(http.MethodGet, "/network/devices?max_devices=1000&max_addresses=100", nil, &r); err != nil {
			return nil, err
		}
		for _, d := range r.Devices {
			for _, a := range d.IPs {
				if a.IP != ip {
					continue
				}
				for _, c := range macs {
					if strings.EqualFold(c.Client, d.HWAddr) {
						return c.Groups, nil
					}
				}
			}
		}
	}
	return []int{0}, nil // Pi-hole's Default group
}

// ensureClient puts ip in group gid, keeping its other groups.
func (s *session) ensureClient(ip string, gid int) error {
	cs, err := s.clients()
	if err != nil {
		return err
	}
	c := findClient(cs, ip)
	if c != nil && slices.Contains(c.Groups, gid) {
		return nil
	}
	if c != nil {
		err = s.call(http.MethodPut, "/clients/"+url.PathEscape(ip), map[string]any{"comment": c.Comment, "groups": with(c.Groups, gid)}, nil)
	} else {
		var base []int
		if base, err = s.inheritedGroups(cs, ip); err != nil {
			return err
		}
		err = s.call(http.MethodPost, "/clients", map[string]any{"client": ip, "comment": ownComment, "groups": with(base, gid)}, nil)
	}
	if err != nil {
		return err
	}
	if cs, err = s.clients(); err != nil {
		return err
	}
	if c = findClient(cs, ip); c == nil || !slices.Contains(c.Groups, gid) {
		return fmt.Errorf("client %s was not added to its group", ip)
	}
	return nil
}

func (s *session) denied(name string) (*domain, error) {
	var r struct {
		Domains []domain `json:"domains"`
	}
	if err := s.call(http.MethodGet, "/domains/deny/exact/"+url.PathEscape(name), nil, &r); err != nil {
		return nil, err
	}
	for i := range r.Domains {
		if strings.EqualFold(r.Domains[i].Domain, name) {
			return &r.Domains[i], nil
		}
	}
	return nil, nil
}

func (s *session) putDomain(d *domain, groups []int) error {
	return s.call(http.MethodPut, "/domains/deny/exact/"+url.PathEscape(d.Domain),
		map[string]any{"type": "deny", "kind": "exact", "comment": d.Comment, "groups": groups, "enabled": d.Enabled}, nil)
}

// block denies exactly name for ip only, and reads the rule back.
func (s *session) block(ip, name string) error {
	gid, err := s.ensureGroup(ip)
	if err != nil {
		return err
	}
	if err := s.ensureClient(ip, gid); err != nil {
		return err
	}
	d, err := s.denied(name)
	if err != nil {
		return err
	}
	switch {
	case d == nil:
		err = s.call(http.MethodPost, "/domains/deny/exact", map[string]any{"domain": name, "comment": ownComment, "groups": []int{gid}, "enabled": true}, nil)
	case !d.Enabled: // enabling it could block it for other devices too
		return fmt.Errorf("a disabled rule for %s already exists in Pi-hole", name)
	case !slices.Contains(d.Groups, gid):
		err = s.putDomain(d, with(d.Groups, gid))
	}
	if err != nil {
		return err
	}
	if d, err = s.denied(name); err != nil {
		return err
	}
	if d == nil || !d.Enabled || !slices.Contains(d.Groups, gid) {
		return fmt.Errorf("the rule for %s was not saved", name)
	}
	return nil
}

// unblock takes ip's group off name's rule, and deletes the rule once no
// group uses it. Rules for other groups are left alone.
func (s *session) unblock(ip, name string) error {
	g, err := s.group(groupName(ip))
	if err != nil || g == nil {
		return err
	}
	d, err := s.denied(name)
	if err != nil || d == nil || !slices.Contains(d.Groups, g.ID) {
		return err
	}
	rest := slices.DeleteFunc(slices.Clone(d.Groups), func(id int) bool { return id == g.ID })
	if len(rest) == 0 {
		err = s.call(http.MethodDelete, "/domains/deny/exact/"+url.PathEscape(d.Domain), nil, nil)
	} else {
		err = s.putDomain(d, rest)
	}
	if err != nil {
		return err
	}
	if d, err = s.denied(name); err != nil {
		return err
	}
	if d != nil && slices.Contains(d.Groups, g.ID) {
		return fmt.Errorf("the rule for %s was not removed", name)
	}
	return nil
}

func with(groups []int, id int) []int {
	if slices.Contains(groups, id) {
		return groups
	}
	return append(slices.Clone(groups), id)
}
