// Package accesstest signs Cloudflare Access style tokens for tests.
package accesstest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
)

// Issuer stands in for Cloudflare Access in tests: it serves a signing
// key and signs tokens with it.
type Issuer struct{ key *rsa.PrivateKey }

// New makes an issuer with a fresh key.
func New() *Issuer {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &Issuer{k}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (i *Issuer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{ //nolint:errcheck
		"kid": "k1", "kty": "RSA", "n": b64(i.key.N.Bytes()), "e": b64(big.NewInt(int64(i.key.E)).Bytes())}}})
}

// Token signs claims.
func (i *Issuer) Token(claims map[string]any) string {
	c, _ := json.Marshal(claims)
	msg := b64([]byte(`{"alg":"RS256","kid":"k1"}`)) + "." + b64(c)
	sum := sha256.Sum256([]byte(msg))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return msg + "." + b64(sig)
}
