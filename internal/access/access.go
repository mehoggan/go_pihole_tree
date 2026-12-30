// Package access verifies the signed identity Cloudflare Access adds to
// requests that came through its login, so requests that reached the app
// some other way (e.g. straight over the LAN) can't make changes.
package access

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Header carries Cloudflare Access's signed token.
const Header = "Cf-Access-Jwt-Assertion"

// Verifier checks tokens for one Access application.
type Verifier struct {
	TeamURL string   // e.g. https://example.cloudflareaccess.com
	Aud     string   // the application's audience (AUD) tag
	Admins  []string // emails allowed to make changes

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

var client = &http.Client{Timeout: 5 * time.Second}

// Admin returns the verified email behind r if it may make changes.
func (v *Verifier) Admin(r *http.Request) (string, error) {
	token := r.Header.Get(Header)
	if token == "" {
		return "", errors.New("not signed in through Cloudflare")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed token")
	}
	var head struct{ Alg, Kid string }
	var claims struct {
		Iss, Email string
		Aud        []string
		Exp, Nbf   int64
	}
	if err := decode(parts[0], &head); err != nil {
		return "", err
	}
	if head.Alg != "RS256" {
		return "", fmt.Errorf("unexpected algorithm %q", head.Alg)
	}
	key, err := v.key(head.Kid)
	if err != nil {
		return "", err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("malformed signature")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return "", errors.New("bad signature")
	}
	if err := decode(parts[1], &claims); err != nil {
		return "", err
	}
	now := time.Now().Unix()
	switch {
	case v.Aud == "" || !slices.Contains(claims.Aud, v.Aud):
		return "", errors.New("token is for another application")
	case claims.Iss != strings.TrimRight(v.TeamURL, "/"):
		return "", errors.New("token is from another team")
	case now >= claims.Exp || now < claims.Nbf-60:
		return "", errors.New("token has expired")
	case claims.Email == "" || !slices.ContainsFunc(v.Admins, func(a string) bool { return strings.EqualFold(a, claims.Email) }):
		return "", errors.New("this account may not make changes")
	}
	return claims.Email, nil
}

func decode(part string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err == nil {
		err = json.Unmarshal(b, out)
	}
	if err != nil {
		return errors.New("malformed token")
	}
	return nil
}

// key returns the team's signing key kid. Keys rotate, so they are refetched
// hourly, or for an unknown kid at most every 30 seconds.
func (v *Verifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	age := time.Since(v.fetched)
	k := v.keys[kid]
	if k != nil && age < time.Hour {
		return k, nil
	}
	if age > 30*time.Second {
		v.fetched = time.Now()
		keys, err := v.fetch()
		if err != nil {
			return nil, fmt.Errorf("could not get Cloudflare's keys: %w", err)
		}
		v.keys = keys
		k = keys[kid]
	}
	if k == nil {
		return nil, errors.New("unknown signing key")
	}
	return k, nil
}

func (v *Verifier) fetch() (map[string]*rsa.PublicKey, error) {
	resp, err := client.Get(strings.TrimRight(v.TeamURL, "/") + "/cdn-cgi/access/certs")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct{ Kid, Kty, N, E string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if k.Kty != "RSA" || err1 != nil || err2 != nil {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	return out, nil
}
