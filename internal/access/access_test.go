package access

import (
	"maps"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mehoggan/go_pihole_tree/internal/access/accesstest"
)

func TestAdmin(t *testing.T) {
	iss := accesstest.New()
	srv := httptest.NewServer(iss)
	defer srv.Close()
	v := &Verifier{TeamURL: srv.URL, Aud: "app", Admins: []string{"Dad@example.com"}}
	good := map[string]any{"iss": srv.URL, "aud": []string{"app"}, "email": "dad@example.com", "exp": time.Now().Add(time.Hour).Unix()}
	admin := func(token string) (string, error) {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set(Header, token)
		return v.Admin(r)
	}
	if who, err := admin(iss.Token(good)); err != nil || who != "dad@example.com" {
		t.Fatalf("good token: %q, %v", who, err)
	}
	for name, change := range map[string]map[string]any{
		"other person": {"email": "son@example.com"},
		"no email":     {"email": ""},
		"other app":    {"aud": []string{"other"}},
		"other team":   {"iss": "https://evil.example"},
		"expired":      {"exp": time.Now().Add(-time.Minute).Unix()},
		"no expiry":    {"exp": 0},
		"not yet":      {"nbf": time.Now().Add(time.Hour).Unix()},
	} {
		c := maps.Clone(good)
		maps.Copy(c, change)
		if _, err := admin(iss.Token(c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	tok := iss.Token(good)
	parts := strings.Split(tok, ".")
	for name, bad := range map[string]string{
		"none":         "",
		"garbage":      "a.b.c",
		"other signer": accesstest.New().Token(good),
		"unsigned":     "eyJhbGciOiJub25lIn0." + parts[1] + ".",
	} {
		if _, err := admin(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
