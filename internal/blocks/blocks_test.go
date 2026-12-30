package blocks

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mehoggan/go_pihole_tree/internal/blocks/fakepihole"
)

const phone = "10.0.0.5"

func setup(t *testing.T, fakes ...*fakepihole.Server) *Manager {
	t.Helper()
	var targets []Target
	for i, f := range fakes {
		f.Password = "pw"
		srv := httptest.NewServer(f)
		t.Cleanup(srv.Close)
		targets = append(targets, Target{Name: "pi" + string(rune('1'+i)), BaseURL: srv.URL, Password: "pw"})
	}
	m, err := Open(filepath.Join(t.TempDir(), "blocks.db"), targets, []string{phone})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func set(t *testing.T, m *Manager, name string, block bool) string {
	t.Helper()
	p, err := m.Set(context.Background(), phone, name, "me@example.com", block)
	if err != nil {
		t.Fatalf("Set(%s, %v): %v", name, block, err)
	}
	return p
}

func TestBlockAndUnblock_OnEveryPihole(t *testing.T) {
	a, b := &fakepihole.Server{}, &fakepihole.Server{Groups: []fakepihole.Item{{ID: 1, Name: "kids", Enabled: true}}} // ids differ per Pi-hole
	m := setup(t, a, b)
	if p := set(t, m, "WWW.Example.com", true); p != "" {
		t.Fatal(p)
	}
	for i, f := range []*fakepihole.Server{a, b} {
		clients, domains, sessions := f.Snapshot()
		if len(domains) != 1 || domains[0].Domain != "www.example.com" || !slices.Equal(domains[0].Groups, []int{i + 1}) {
			t.Errorf("pi%d rules = %+v, want www.example.com for only the device's group", i+1, domains)
		}
		if len(clients) != 1 || !slices.Equal(clients[0].Groups, []int{0, i + 1}) {
			t.Errorf("pi%d clients = %+v, want Default kept", i+1, clients)
		}
		if sessions != 0 {
			t.Errorf("pi%d: %d sessions left open", i+1, sessions)
		}
	}
	if l, _ := m.List(phone); len(l) != 1 || l[0].Domain != "www.example.com" || l[0].By != "me@example.com" || l[0].Problem != "" {
		t.Errorf("list = %+v", l)
	}
	set(t, m, "www.example.com", true) // again: no duplicate, no error
	if p := set(t, m, "www.example.com", false); p != "" {
		t.Fatal(p)
	}
	for _, f := range []*fakepihole.Server{a, b} {
		if _, domains, _ := f.Snapshot(); len(domains) != 0 {
			t.Errorf("rules after unblock = %+v", domains)
		}
	}
	if l, _ := m.List(phone); len(l) != 0 {
		t.Errorf("list after unblock = %+v", l)
	}
}

func TestSharedRuleKeepsItsOtherGroups(t *testing.T) {
	note := "by hand"
	f := &fakepihole.Server{Groups: []fakepihole.Item{{ID: 1, Name: "kids", Enabled: true}},
		Domains: []fakepihole.Item{{ID: 1, Domain: "x.com", Comment: &note, Groups: []int{1}, Enabled: true}}}
	m := setup(t, f)
	set(t, m, "x.com", true)
	if _, d, _ := f.Snapshot(); !slices.Equal(d[0].Groups, []int{1, 2}) {
		t.Errorf("groups = %v, want the device added", d[0].Groups)
	}
	set(t, m, "x.com", false)
	if _, d, _ := f.Snapshot(); len(d) != 1 || !slices.Equal(d[0].Groups, []int{1}) || *d[0].Comment != note {
		t.Errorf("the hand-made rule changed: %+v", d)
	}
}

func TestNewClientKeepsGroupsItHadThroughMACOrSubnet(t *testing.T) {
	for name, tc := range map[string]struct {
		client string
		groups []int
	}{
		"mac":    {"AA:BB:CC:DD:EE:FF", []int{7, 9}},
		"subnet": {"10.0.0.0/24", []int{4}},
	} {
		f := &fakepihole.Server{Clients: []fakepihole.Item{{Client: tc.client, Groups: tc.groups}, {Client: "10.0.0.99", Groups: []int{3}}},
			Devices: map[string]string{phone: "aa:bb:cc:dd:ee:ff"}}
		m := setup(t, f)
		if p := set(t, m, "x.com", true); p != "" {
			t.Fatal(p)
		}
		clients, _, _ := f.Snapshot()
		if got := clients[2].Groups; !slices.Equal(got, append(tc.groups, 1)) {
			t.Errorf("%s: groups = %v, want %v kept", name, got, tc.groups)
		}
	}
	f := &fakepihole.Server{Clients: []fakepihole.Item{{Client: "phone.lan", Groups: []int{7}}}}
	if p := set(t, setup(t, f), "x.com", true); !strings.Contains(p, "phone.lan") {
		t.Errorf("a hostname client is ambiguous; want a problem, got %q", p)
	}
}

func TestPartialFailureStaysListedUntilRetried(t *testing.T) {
	a, b := &fakepihole.Server{}, &fakepihole.Server{ReadOnly: true}
	m := setup(t, a, b)
	p := set(t, m, "x.com", true)
	if !strings.Contains(p, "pi2") || strings.Contains(p, "pi1") {
		t.Errorf("problem = %q, want only pi2", p)
	}
	if l, _ := m.List(phone); len(l) != 1 || l[0].Problem != p {
		t.Errorf("list = %+v, want the problem recorded", l)
	}
	b.ReadOnly = false
	if p := set(t, m, "x.com", true); p != "" {
		t.Errorf("retry: %s", p)
	}
	a.ReadOnly = true
	if p := set(t, m, "x.com", false); !strings.Contains(p, "Could not unblock on pi1") {
		t.Errorf("problem = %q", p)
	}
	if l, _ := m.List(phone); len(l) != 1 {
		t.Error("still blocked on pi1: must stay listed")
	}
}

func TestSet_RefusesOtherDevicesAndBadNames(t *testing.T) {
	f := &fakepihole.Server{}
	m := setup(t, f)
	if _, err := m.Set(context.Background(), "10.0.0.6", "x.com", "me", true); err == nil {
		t.Error("another device was accepted")
	}
	for _, name := range []string{"", "com", "a b.com", "../../auth", "x.com/y", "-x.com", strings.Repeat("a.", 130) + "com"} {
		if _, err := m.Set(context.Background(), phone, name, "me", true); err == nil {
			t.Errorf("%q was accepted", name)
		}
	}
	if c, d, _ := f.Snapshot(); len(c)+len(d) != 0 {
		t.Error("a refused change reached the Pi-hole")
	}
}
