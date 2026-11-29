package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestThumbprint(t *testing.T) {
	// OpenID4VP 1.0 Appendix B.2.6 gives this JWK and its thumbprint, as the third element of
	// OpenID4VPHandoverInfo.
	data, err := os.ReadFile("../../testdata/oid4vp/handover.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		JWK        map[string]any `json:"jwk"`
		Thumbprint string         `json:"jwk_thumbprint"`
	}
	json.Unmarshal(data, &v)
	got, err := Thumbprint(v.JWK)
	if err != nil || hex.EncodeToString(got) != v.Thumbprint {
		t.Errorf("%x, %v; want %s", got, err, v.Thumbprint)
	}
	// RFC 7638 Section 3.1's RSA example.
	rsa := map[string]any{
		"kty": "RSA", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29",
		"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	}
	got, _ = Thumbprint(rsa)
	if B64Encode(got) != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Errorf("RFC 7638 example: %s", B64Encode(got))
	}
}

func TestParseJWK(t *testing.T) {
	good := map[string]any{"kty": "EC", "crv": "P-256", "x": "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ", "y": "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"}
	if _, err := ParseJWK(good); err != nil {
		t.Fatal(err)
	}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, c := range map[string]struct {
		jwk map[string]any
		err string
	}{
		"off the curve":      {with("y", "Yv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"), "not on the curve"},
		"short coordinate":   {with("x", "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNg"), "32 bytes"},
		"private":            {with("d", "AAAA"), "private key"},
		"secp256k1":          {with("crv", "secp256k1"), "secp256k1"},
		"padded":             {with("x", "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ="), "x"},
		"no y":               {with("y", nil), "no y"},
		"symmetric":          {map[string]any{"kty": "oct", "k": "AAAA"}, "oct"},
		"rsa exponent 1":     {map[string]any{"kty": "RSA", "n": "AQAB", "e": "AQ"}, "exponent"},
		"rsa exponent even":  {map[string]any{"kty": "RSA", "n": "AQAB", "e": "BA"}, "exponent"},
		"ed448":              {map[string]any{"kty": "OKP", "crv": "Ed448", "x": "AAAA"}, "Ed448"},
		"ed25519 wrong size": {map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}, "32 bytes"},
	} {
		if _, err := ParseJWK(c.jwk); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}

func TestParseJSON(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1,"a":1}`:         "twice",
		`{"a":{"b":1,"b":2}}`:   "twice",
		`[{"x":1,"x":1}]`:       "twice",
		`{"a":1} {"b":2}`:       "after",
		`{"a":`:                 "EOF",
		strings.Repeat("[", 70): "nested",
	} {
		if _, err := ParseJSON([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.30s: %v, want %q", in, err, want)
		}
	}
	v, err := ParseJSON([]byte(`{"n": 1.5e3, "a": [true, null, "x"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := NumericDate(v.(map[string]any)["n"]); !ok || f != 1500 {
		t.Errorf("number: %v", f)
	}
	if _, ok := NumericDate("1500"); ok {
		t.Error("a string read as a NumericDate")
	}
}

func TestAlgorithms(t *testing.T) {
	data := []byte("header.payload")
	ec := func(c elliptic.Curve, h crypto.Hash) (crypto.PublicKey, []byte) {
		k, _ := ecdsa.GenerateKey(c, rand.Reader)
		hh := h.New()
		hh.Write(data)
		r, s, _ := ecdsa.Sign(rand.Reader, k, hh.Sum(nil))
		size := (c.Params().BitSize + 7) / 8
		return &k.PublicKey, append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	digest := sha256.Sum256(data)
	pkcs1, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	pss, _ := rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	k256, s256 := ec(elliptic.P256(), crypto.SHA256)
	k384, s384 := ec(elliptic.P384(), crypto.SHA384)
	k521, s521 := ec(elliptic.P521(), crypto.SHA512)
	cases := []struct {
		alg string
		key crypto.PublicKey
		sig []byte
	}{
		{"ES256", k256, s256}, {"ES384", k384, s384}, {"ES512", k521, s521},
		{"RS256", &rsaKey.PublicKey, pkcs1}, {"PS256", &rsaKey.PublicKey, pss},
		{"EdDSA", edPub, ed25519.Sign(edPriv, data)}, {"Ed25519", edPub, ed25519.Sign(edPriv, data)},
	}
	// Algorithms that share a key here.
	family := map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "RS256": "RSA", "PS256": "RSA", "EdDSA": "Ed25519", "Ed25519": "Ed25519"}
	for _, c := range cases {
		if err := VerifySignature(c.alg, c.key, data, c.sig); err != nil {
			t.Errorf("%s: %v", c.alg, err)
		}
		if err := VerifySignature(c.alg, c.key, []byte("other"), c.sig); err == nil {
			t.Errorf("%s: verified other data", c.alg)
		}
		// Each algorithm refuses the other algorithms' keys.
		for _, o := range cases {
			if family[o.alg] != family[c.alg] {
				if err := VerifySignature(c.alg, o.key, data, c.sig); err == nil {
					t.Errorf("%s verified with a %s key", c.alg, o.alg)
				}
			}
		}
	}
	// PKCS #1 v1.5 is not PSS, and the reverse.
	if VerifySignature("PS256", &rsaKey.PublicKey, data, pkcs1) == nil || VerifySignature("RS256", &rsaKey.PublicKey, data, pss) == nil {
		t.Error("RS256 and PS256 confused")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	sig, _ := rsa.SignPKCS1v15(rand.Reader, small, crypto.SHA256, digest[:])
	if err := VerifySignature("RS256", &small.PublicKey, data, sig); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("1024-bit RSA: %v", err)
	}
	for _, alg := range []string{"HS256", "none", "ES256K", ""} {
		if err := VerifySignature(alg, k256, data, s256); err == nil {
			t.Errorf("%q accepted", alg)
		}
	}
}

func TestB64(t *testing.T) {
	for _, bad := range []string{"YQ==", "YR", "Y+E", "Y/E", "a b"} {
		if _, err := B64(bad); err == nil {
			t.Errorf("%q decoded", bad)
		}
	}
	if b, err := B64("YQ"); err != nil || string(b) != "a" {
		t.Errorf("YQ: %q %v", b, err)
	}
}
