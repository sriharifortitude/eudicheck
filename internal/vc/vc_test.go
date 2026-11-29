package vc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/jose"
	"github.com/sriharifortitude/eudicheck/internal/sdjwt"
)

var exampleKey = map[string]any{
	"kty": "EC", "crv": "P-256",
	"x": "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
	"y": "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8",
}

func keys(t *testing.T) []Key {
	k, err := jose.ParseJWK(exampleKey)
	if err != nil {
		t.Fatal(err)
	}
	return []Key{{Kid: "doc-signer-05-25-2022", Key: k}}
}

// The examples of RFC 9901 Appendix A.3 and of the SD-JWT VC draft whose typ is dc+sd-jwt.
func TestExamples(t *testing.T) {
	n := 0
	for _, file := range []string{"../../testdata/rfc9901/examples.json", "../../testdata/sd-jwt-vc/examples.json"} {
		data, _ := os.ReadFile(file)
		var ex []struct{ Section, SDJWT string }
		json.Unmarshal(data, &ex)
		for _, e := range ex {
			s, _ := sdjwt.Parse(e.SDJWT)
			if s.IssuerJWT.Header["typ"] != "dc+sd-jwt" {
				continue
			}
			n++
			opt := Options{Now: time.Unix(1700000000, 0), Skew: time.Minute, Keys: keys(t)}
			if s.KB != nil {
				kb, _ := jose.ParseObject(s.KB.Payload)
				iat, _ := jose.NumericDate(kb["iat"])
				opt.Now = time.Unix(int64(iat), 0)
				opt.KB = &sdjwt.KBPolicy{Nonce: kb["nonce"].(string), Aud: kb["aud"].(string), Now: opt.Now, MaxAge: time.Minute, Skew: time.Minute}
			}
			r, err := Verify(e.SDJWT, opt)
			if err != nil {
				t.Errorf("%s %s: %v", file, e.Section, err)
				continue
			}
			if s.KB != nil && r.KB != "checked" {
				t.Errorf("%s %s: KB %s", file, e.Section, r.KB)
			}
		}
	}
	if n < 5 {
		t.Errorf("%d examples", n)
	}
}

// The EUDI development issuer's PID of December 2024 (testdata/eudi): typ vc+sd-jwt, an x5c
// chain whose CA is not published, so its signing certificate is trusted directly.
func TestEUDIDevelopmentPID(t *testing.T) {
	data, _ := os.ReadFile("../../testdata/eudi/pid-dev.txt")
	token := strings.TrimSpace(string(data))
	s, _ := sdjwt.Parse(token)
	der, _ := base64.StdEncoding.DecodeString(s.IssuerJWT.Header["x5c"].([]any)[0].(string))
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	opt := Options{Now: time.Date(2024, 12, 3, 0, 0, 0, 0, time.UTC), Skew: time.Minute, Roots: roots}

	if _, err := Verify(token, opt); err == nil || !strings.Contains(err.Error(), "vc+sd-jwt") {
		t.Errorf("without --legacy-typ: %v", err)
	}
	opt.LegacyTyp = true
	r, err := Verify(token, opt)
	if err != nil {
		t.Fatal(err)
	}
	if r.KeyFrom != "x5c" || r.Payload["vct"] != "urn:eu.europa.ec.eudi:pid:1" || r.Payload["family_name"] == nil {
		t.Errorf("%s %v", r.KeyFrom, r.Payload)
	}
	// After it expired on 1 January 2025.
	opt.Now = time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	if _, err := Verify(token, opt); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
}

type issuer struct {
	key  *ecdsa.PrivateKey
	x5c  []string
	kid  string
	typ  string
	cert *x509.Certificate
}

func newIssuer(t *testing.T, san string) *issuer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test issuer"},
		NotBefore: time.Unix(1600000000, 0), NotAfter: time.Unix(1900000000, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	if san != "" {
		u, _ := url.Parse(san)
		tpl.DNSNames = []string{u.Hostname()}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return &issuer{key: k, x5c: []string{base64.StdEncoding.EncodeToString(der)}, typ: "dc+sd-jwt", cert: c}
}

func (is *issuer) token(payload string, disclosures ...string) string {
	h := map[string]any{"alg": "ES256", "typ": is.typ}
	if is.x5c != nil {
		h["x5c"] = is.x5c
	}
	if is.kid != "" {
		h["kid"] = is.kid
	}
	hb, _ := json.Marshal(h)
	input := jose.B64Encode(hb) + "." + jose.B64Encode([]byte(payload))
	d := sha256.Sum256([]byte(input))
	r, s, _ := ecdsa.Sign(rand.Reader, is.key, d[:])
	return input + "." + jose.B64Encode(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)) + "~" + strings.Join(append(disclosures, ""), "~")
}

func (is *issuer) roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(is.cert)
	return p
}

func disc(array string) (string, string) {
	raw := jose.B64Encode([]byte(array))
	return raw, sdjwt.Digest(sha256.New, raw)
}

func TestRules(t *testing.T) {
	is := newIssuer(t, "https://issuer.example")
	now := time.Unix(1800000000, 0)
	opt := Options{Now: now, Skew: time.Minute, Roots: is.roots()}
	exp, dExp := disc(`["s1", "exp", 1900000000]`)
	cnf, dCnf := disc(`["s2", "cnf", {"jwk": {}}]`)
	vct, dVct := disc(`["s3", "vct", "urn:x"]`)
	name, dName := disc(`["s4", "given_name", "Erika"]`)
	for _, c := range []struct {
		name, payload string
		disclosures   []string
		change        func(*issuer, *Options)
		err           string
	}{
		{"good", `{"vct": "urn:x", "iss": "https://issuer.example", "_sd": ["` + dName + `"]}`, []string{name}, nil, ""},
		{"no vct", `{"iss": "https://issuer.example"}`, nil, nil, "no vct"},
		{"vct a number", `{"vct": 1}`, nil, nil, "no vct"},
		{"exp disclosed", `{"vct": "urn:x", "_sd": ["` + dExp + `"]}`, []string{exp}, nil, "exp was selectively disclosed"},
		{"cnf disclosed", `{"vct": "urn:x", "_sd": ["` + dCnf + `"]}`, []string{cnf}, nil, "cnf was selectively disclosed"},
		{"vct disclosed", `{"_sd": ["` + dVct + `"]}`, []string{vct}, nil, "vct was selectively disclosed"},
		{"aka_vcts with vct", `{"vct": "urn:x", "aka_vcts": ["urn:x"]}`, nil, nil, "vct value itself"},
		{"aka_vcts empty", `{"vct": "urn:x", "aka_vcts": []}`, nil, nil, "non-empty"},
		{"expired", `{"vct": "urn:x", "exp": 1700000000}`, nil, nil, "expired"},
		{"not yet valid", `{"vct": "urn:x", "nbf": 1850000000}`, nil, nil, "not valid before"},
		{"issued in the future", `{"vct": "urn:x", "iat": 1850000000}`, nil, nil, "after now"},
		{"typ JWT", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) { is.typ = "JWT" }, `typ is "JWT"`},
		{"x5c without trust anchors", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) { o.Roots = nil }, "--trust"},
		{"x5c to another anchor", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) { o.Roots = newIssuer(t, "").roots() }, "x5c certificate"},
		{"no x5c, no key", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) { is.x5c = nil }, "no way to find"},
		{"another key's kid", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) {
			is.x5c, is.kid = nil, "k2"
			o.Keys = []Key{{Kid: "k1", Key: &is.key.PublicKey}}
		}, `kid "k2"`},
		{"the Issuer's key by kid", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) {
			is.x5c, is.kid = nil, "k1"
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			o.Keys = []Key{{Kid: "k0", Key: &other.PublicKey}, {Kid: "k1", Key: &is.key.PublicKey}}
		}, ""},
		{"a key that did not sign", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) {
			is.x5c = nil
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			o.Keys = []Key{{Key: &other.PublicKey}}
		}, "Issuer's signature"},
		{"key binding required, none sent", `{"vct": "urn:x"}`, nil, func(is *issuer, o *Options) {
			o.KB = &sdjwt.KBPolicy{Nonce: "n", Aud: "a", Now: now, MaxAge: time.Minute}
		}, "no Key Binding JWT"},
	} {
		iss := newIssuer(t, "https://issuer.example")
		*is = *iss
		o := opt
		o.Roots = is.roots()
		if c.change != nil {
			c.change(is, &o)
		}
		_, err := Verify(is.token(c.payload, c.disclosures...), o)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: %v, want %q", c.name, err, c.err)
		}
	}
}

func TestIssBinding(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for iss, warn := range map[string]bool{"https://issuer.example": false, "https://other.example": true, "urn:issuer": true} {
		is := newIssuer(t, "https://issuer.example")
		r, err := Verify(is.token(`{"vct": "urn:x", "iss": "`+iss+`"}`), Options{Now: now, Roots: is.roots()})
		if err != nil {
			t.Fatal(err)
		}
		if got := len(r.Warnings) == 1 && strings.Contains(r.Warnings[0], "subject alternative names"); got != warn {
			t.Errorf("%s: %v", iss, r.Warnings)
		}
	}
}
