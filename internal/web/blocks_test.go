package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fmt"

	"github.com/mehoggan/go_pihole_tree/internal/access"
	"github.com/mehoggan/go_pihole_tree/internal/access/accesstest"
	"github.com/mehoggan/go_pihole_tree/internal/blocks"
	"github.com/mehoggan/go_pihole_tree/internal/blocks/fakepihole"
)

func TestManualBlocks(t *testing.T) {
	s, _, midnight := activityServer(t)
	pi := &fakepihole.Server{Password: "pw"}
	piSrv, iss := httptest.NewServer(pi), accesstest.New()
	issSrv := httptest.NewServer(iss)
	defer piSrv.Close()
	defer issSrv.Close()
	m, err := blocks.Open(filepath.Join(t.TempDir(), "blocks.db"), []blocks.Target{{Name: "pi1", BaseURL: piSrv.URL, Password: "pw"}}, []string{"10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s.Blocks, s.Access = m, &access.Verifier{TeamURL: issSrv.URL, Aud: "app", Admins: []string{"dad@example.com"}}
	token := iss.Token(map[string]any{"iss": issSrv.URL, "aud": []string{"app"}, "email": "dad@example.com", "exp": time.Now().Add(time.Hour).Unix()})

	do := func(method, path, tok, site string, form url.Values) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set(access.Header, tok)
		r.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	change := func(ip, domain, action string) url.Values {
		return url.Values{"ip": {ip}, "domain": {domain}, "action": {action}}
	}
	block := change("10.0.0.5", "example.com", "block")
	slice := fmt.Sprintf("/activity?ip=10.0.0.5&detail_ip=10.0.0.5&detail_ts=%d", midnight)
	const off, on = `aria-checked="false" aria-label="Block example.com"`, `aria-checked="true" aria-label="Block example.com"`

	// Refused: no sign-in (the LAN), another site, another device, GET.
	for name, got := range map[string]int{
		"LAN":          first(do("POST", "/activity/block", "", "same-origin", block)),
		"cross-site":   first(do("POST", "/activity/block", token, "cross-site", block)),
		"no origin":    first(do("POST", "/activity/block", token, "", block)),
		"other device": first(do("POST", "/activity/block", token, "same-origin", change("10.0.0.9", "example.com", "block"))),
		"bad action":   first(do("POST", "/activity/block", token, "same-origin", change("10.0.0.5", "example.com", "x"))),
		"GET":          first(do("GET", "/activity/block?ip=10.0.0.5&domain=example.com&action=block", token, "same-origin", nil)),
	} {
		if got < 400 {
			t.Errorf("%s: code %d, want refused", name, got)
		}
	}
	if _, d, _ := pi.Snapshot(); len(d) != 0 {
		t.Fatalf("a refused request blocked something: %+v", d)
	}

	if _, body := do("GET", slice, token, "", nil); !strings.Contains(body, off) || !strings.Contains(body, "Nothing is manually blocked") {
		t.Errorf("before: want an off toggle and an empty list:\n%s", body)
	}
	if code, body := do("POST", "/activity/block", token, "same-origin", block); code != 200 || !strings.Contains(body, `<tr data-domain="example.com">`) || strings.Contains(body, "<html") {
		t.Fatalf("block = %d, want just the refreshed list:\n%s", code, body)
	}
	if _, d, _ := pi.Snapshot(); len(d) != 1 {
		t.Errorf("Pi-hole rules = %+v", d)
	}
	// Every slice, and the list, shows it. Over the LAN it is view-only.
	if _, body := do("GET", slice, token, "", nil); !strings.Contains(body, on) || strings.Contains(body, " disabled></button>") {
		t.Errorf("after: want an enabled, on toggle:\n%s", body)
	}
	if _, body := do("GET", slice, "", "", nil); !strings.Contains(body, on) || !strings.Contains(body, " disabled></button>") || !strings.Contains(body, "View only") {
		t.Errorf("LAN: want a disabled toggle:\n%s", body)
	}
	// Other views have no toggles.
	for _, path := range []string{"/activity", fmt.Sprintf("/activity?ip=10.0.0.9&detail_ip=10.0.0.9&detail_ts=%d", midnight+900)} {
		if _, body := do("GET", path, token, "", nil); strings.Contains(body, `role="switch"`) || strings.Contains(body, `id="blocks"`) {
			t.Errorf("%s offers blocking", path)
		}
	}
	if code, body := do("POST", "/activity/block", token, "same-origin", change("10.0.0.5", "example.com", "unblock")); code != 200 || !strings.Contains(body, "Nothing is manually blocked") {
		t.Errorf("unblock = %d:\n%s", code, body)
	}
}

func first(code int, _ string) int { return code }

func TestManualBlocks_OffByDefault(t *testing.T) {
	s, _, _ := activityServer(t)
	if _, body := get(t, s, "/activity?ip=10.0.0.5"); strings.Contains(body, `id="blocks"`) {
		t.Error("blocking is shown without being configured")
	}
	r := httptest.NewRequest("POST", "/activity/block", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("code = %d, want 404", w.Code)
	}
}
