package sdjwt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/jose"
)

// A test Issuer: it signs a payload as written, so that each test can put into it exactly
// the digests, decoys and mistakes it needs.
type issuer struct {
	key *ecdsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &issuer{k}
}

func jwkOf(k *ecdsa.PublicKey) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": jose.B64Encode(k.X.FillBytes(make([]byte, 32))), "y": jose.B64Encode(k.Y.FillBytes(make([]byte, 32)))}
}

func signES256(k *ecdsa.PrivateKey, header map[string]any, payload []byte) string {
	h, _ := json.Marshal(header)
	input := jose.B64Encode(h) + "." + jose.B64Encode(payload)
	d := sha256.Sum256([]byte(input))
	r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + jose.B64Encode(sig)
}

func (is *issuer) jwt(payload string) string {
	return signES256(is.key, map[string]any{"alg": "ES256", "typ": "example+sd-jwt"}, []byte(payload))
}

// disclosure encodes a Disclosure from its JSON array, as written.
func disclosure(array string) (raw, digest string) {
	raw = jose.B64Encode([]byte(array))
	return raw, Digest(sha256.New, raw)
}

func process(t *testing.T, is *issuer, payload string, disclosures ...string) (*Processed, error) {
	t.Helper()
	s, err := Parse(is.jwt(payload) + "~" + strings.Join(append(disclosures, ""), "~"))
	if err != nil {
		return nil, err
	}
	if err := s.IssuerJWT.Verify(&is.key.PublicKey); err != nil {
		t.Fatal(err)
	}
	return s.Process()
}

func TestProcessingRules(t *testing.T) {
	is := newIssuer(t)
	name, dName := disclosure(`["salt1", "given_name", "Erika"]`)
	other, _ := disclosure(`["salt2", "family_name", "Mustermann"]`)
	elem, dElem := disclosure(`["salt3", "DE"]`)
	sdName, dSdName := disclosure(`["salt4", "_sd", "x"]`)
	dots, dDots := disclosure(`["salt5", "...", "x"]`)
	again, dAgain := disclosure(`["salt6", "given_name", "Erika"]`)
	four, dFour := disclosure(`["salt7", "a", "b", "c"]`)
	inner, dInner := disclosure(`["salt8", "locality", "Berlin"]`)
	outer, dOuter := disclosure(`["salt9", "address", {"_sd": ["` + dInner + `"]}]`)
	decoy, decoy2 := Digest(sha256.New, "decoy"), Digest(sha256.New, "decoy 2")

	for _, c := range []struct {
		name, payload string
		disclosures   []string
		err           string // "" for a payload that processes
	}{
		{"one claim disclosed", `{"_sd": ["` + dName + `"]}`, []string{name}, ""},
		{"decoys are ignored", `{"_sd": ["` + decoy + `", "` + dName + `"], "a": [{"...": "` + decoy2 + `"}]}`, []string{name}, ""},
		{"an undisclosed array element is removed", `{"n": ["FR", {"...": "` + dElem + `"}]}`, nil, ""},
		{"recursive", `{"_sd": ["` + dOuter + `"]}`, []string{outer, inner}, ""},
		{"a digest twice in _sd", `{"_sd": ["` + dName + `", "` + dName + `"]}`, []string{name}, "appears more than once"},
		{"a digest in an array and _sd", `{"_sd": ["` + dElem + `"], "a": [{"...": "` + dElem + `"}]}`, []string{elem}, "appears more than once"},
		{"a decoy repeated", `{"_sd": ["` + decoy + `", "` + decoy + `"]}`, nil, "appears more than once"},
		{"a Disclosure nothing refers to", `{"_sd": ["` + dName + `"]}`, []string{name, other}, "not referenced"},
		{"a Disclosure inside one not sent", `{"_sd": ["` + dOuter + `"]}`, []string{inner}, "not referenced"},
		{"the same Disclosure twice", `{"_sd": ["` + dName + `"]}`, []string{name, name}, "same Disclosure"},
		{"an array element's Disclosure in _sd", `{"_sd": ["` + dElem + `"]}`, []string{elem}, "for an array element"},
		{"a claim's Disclosure in an array", `{"a": [{"...": "` + dName + `"}]}`, []string{name}, `for claim "given_name"`},
		{"claim name _sd", `{"_sd": ["` + dSdName + `"]}`, []string{sdName}, `claim name "_sd"`},
		{"claim name ...", `{"_sd": ["` + dDots + `"]}`, []string{dots}, `claim name "..."`},
		{"a claim that is already plain", `{"given_name": "Max", "_sd": ["` + dName + `"]}`, []string{name}, "already in the object"},
		{"two Disclosures of one claim", `{"_sd": ["` + dName + `", "` + dAgain + `"]}`, []string{name, again}, "already in the object"},
		{"a Disclosure of four elements", `{"_sd": ["` + dFour + `"]}`, []string{four}, "two or three elements"},
		{"_sd not an array", `{"_sd": "` + dName + `"}`, []string{name}, "_sd is not an array"},
		{"_sd holding a number", `{"_sd": [1]}`, nil, "digest strings"},
		{"... outside an array", `{"a": {"...": "` + dName + `"}}`, []string{name}, `member "..."`},
		{"... with another member", `{"a": [{"...": "` + dName + `", "b": 1}]}`, []string{name}, `member "..."`},
		{"_sd_alg nested", `{"a": {"_sd_alg": "sha-256"}}`, nil, "only allowed at the top level"},
		{"_sd_alg unknown", `{"_sd_alg": "md5"}`, nil, `"md5"`},
		{"_sd_alg not a string", `{"_sd_alg": 256}`, nil, "not a string"},
		{"a member twice", `{"a": 1, "a": 2}`, nil, `member "a" twice`},
	} {
		p, err := process(t, is, c.payload, c.disclosures...)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.err != "" && err == nil:
			out, _ := json.Marshal(p.Payload)
			t.Errorf("%s: accepted as %s", c.name, out)
		case c.err != "" && !strings.Contains(err.Error(), c.err):
			t.Errorf("%s: %v, want %q", c.name, err, c.err)
		}
	}

	// What the payloads that process become.
	for payload, want := range map[string]string{
		`{"_sd": ["` + dOuter + `"]}`:                               `{"address":{"locality":"Berlin"}}`,
		`{"n": ["FR", {"...": "` + dElem + `"}]}`:                   `{"n":["FR"]}`,
		`{"_sd_alg": "sha-256", "_sd": ["` + decoy + `"], "x": {}}`: `{"x":{}}`,
	} {
		disc := []string{}
		if strings.Contains(payload, dOuter) {
			disc = []string{outer, inner}
		}
		p, err := process(t, is, payload, disc...)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(p.Payload); string(got) != want {
			t.Errorf("%s: %s, want %s", payload, got, want)
		}
	}
	p, _ := process(t, is, `{"n": [{"...": "`+dElem+`"}]}`, elem)
	if got, _ := json.Marshal(p.Payload); string(got) != `{"n":["DE"]}` {
		t.Errorf("array element: %s", got)
	}
}

func TestOtherHashes(t *testing.T) {
	is := newIssuer(t)
	for _, alg := range []string{"sha-384", "sha-512", "sha3-256", "sha3-384", "sha3-512"} {
		h, _ := Hash(alg)
		raw := jose.B64Encode([]byte(`["s", "a", 1]`))
		p, err := process(t, is, `{"_sd_alg": "`+alg+`", "_sd": ["`+Digest(h, raw)+`"]}`, raw)
		if err != nil || p.Payload["a"] == nil || p.HashName != alg {
			t.Errorf("%s: %v %v", alg, err, p)
		}
		// The SHA-256 digest of the same Disclosure does not match under another _sd_alg.
		if _, err := process(t, is, `{"_sd_alg": "`+alg+`", "_sd": ["`+Digest(sha256.New, raw)+`"]}`, raw); err == nil {
			t.Errorf("%s: a SHA-256 digest matched", alg)
		}
	}
}

func TestParseErrors(t *testing.T) {
	is := newIssuer(t)
	jwt := is.jwt(`{}`)
	for in, want := range map[string]string{
		jwt:                        `followed by "~"`,
		jwt + "~~":                 "empty",
		jwt + "~WyJhIiwgImIiXQ==~": "not base64url",
		jwt + "~" + jose.B64Encode([]byte(`{"a":1}`)) + "~":     "two or three elements",
		jwt + "~" + jose.B64Encode([]byte(`[1, "a", 2]`)) + "~": "salt is not a string",
		jwt + "~" + jose.B64Encode([]byte(`["s", 1, 2]`)) + "~": "claim name is not a string",
		"a.b~":           "three parts",
		jwt + "~notajwt": "Key Binding JWT",
		signES256(is.key, map[string]any{"alg": "none"}, []byte(`{}`)) + "~":                           "unsigned",
		signES256(is.key, map[string]any{"typ": "x"}, []byte(`{}`)) + "~":                              "no alg",
		signES256(is.key, map[string]any{"alg": "ES256", "crit": []string{"exp"}}, []byte(`{}`)) + "~": "critical",
	} {
		if _, err := Parse(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.60s: %v, want %q", in, err, want)
		}
	}
	// A header with a member twice.
	h := jose.B64Encode([]byte(`{"alg":"ES256","alg":"none"}`))
	if _, err := Parse(h + "." + jose.B64Encode([]byte("{}")) + ".AA~"); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate header member: %v", err)
	}
}

func TestSignatureChecks(t *testing.T) {
	is, other := newIssuer(t), newIssuer(t)
	s, _ := Parse(is.jwt(`{}`) + "~")
	if err := s.IssuerJWT.Verify(&other.key.PublicKey); err == nil {
		t.Error("verified with another key")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err := s.IssuerJWT.Verify(&p384.PublicKey); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("ES256 with a P-384 key: %v", err)
	}
	// A DER signature, or r and s of the wrong length, is not a JOSE ECDSA signature.
	parts := strings.Split(is.jwt(`{}`), ".")
	sig, _ := jose.B64(parts[2])
	for _, bad := range [][]byte{sig[:63], append(sig, 0)} {
		s, _ := Parse(parts[0] + "." + parts[1] + "." + jose.B64Encode(bad) + "~")
		if err := s.IssuerJWT.Verify(&is.key.PublicKey); err == nil {
			t.Errorf("a %d-byte signature verified", len(bad))
		}
	}
	// The payload changed after signing.
	s, _ = Parse(parts[0] + "." + jose.B64Encode([]byte(`{"a":1}`)) + "." + parts[2] + "~")
	if err := s.IssuerJWT.Verify(&is.key.PublicKey); err == nil {
		t.Error("a changed payload verified")
	}
	// A signature whose s starts with a zero byte, sent without it: s reads as the same
	// number, but JOSE fixes the length, so the short form must be refused.
	for i := 0; i < 5000; i++ {
		jwt := is.jwt(`{}`)
		p := strings.Split(jwt, ".")
		sg, _ := jose.B64(p[2])
		if sg[32] != 0 {
			continue
		}
		short := append(append([]byte(nil), sg[:32]...), sg[33:]...)
		s, _ := Parse(p[0] + "." + p[1] + "." + jose.B64Encode(short) + "~")
		if err := s.IssuerJWT.Verify(&is.key.PublicKey); err == nil {
			t.Error("a 63-byte signature with s's leading zero dropped verified")
		}
		break
	}
	// High-s: ECDSA signatures are malleable, and (r, n-s) verifies too; JOSE does not forbid it.
	r, sv := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	sv.Sub(elliptic.P256().Params().N, sv)
	flipped := append(r.FillBytes(make([]byte, 32)), sv.FillBytes(make([]byte, 32))...)
	s, _ = Parse(parts[0] + "." + parts[1] + "." + jose.B64Encode(flipped) + "~")
	if err := s.IssuerJWT.Verify(&is.key.PublicKey); err != nil {
		t.Errorf("(r, n-s): %v", err)
	}
}

// present issues an SD-JWT bound to holder and presents it with a KB-JWT that signer signs.
func present(t *testing.T, is *issuer, holder, signer *ecdsa.PrivateKey, kbHeader map[string]any, kb map[string]any, disclosures ...string) *SDJWT {
	t.Helper()
	cnf, _ := json.Marshal(map[string]any{"jwk": jwkOf(&holder.PublicKey)})
	sd := []string{}
	for _, d := range disclosures {
		sd = append(sd, `"`+Digest(sha256.New, d)+`"`)
	}
	payload := `{"cnf": ` + string(cnf) + `, "_sd": [` + strings.Join(sd, ",") + `]}`
	presented := is.jwt(payload) + "~" + strings.Join(append(disclosures, ""), "~")
	if _, ok := kb["sd_hash"]; !ok {
		kb["sd_hash"] = Digest(sha256.New, presented)
	}
	body, _ := json.Marshal(kb)
	s, err := Parse(presented + signES256(signer, kbHeader, body))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKeyBinding(t *testing.T) {
	is := newIssuer(t)
	holder, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	pol := KBPolicy{Nonce: "n-0S6_WzA2Mj", Aud: "x509_san_dns:verifier.example", Now: now, MaxAge: 5 * time.Minute, Skew: time.Minute}
	d1, _ := disclosure(`["s1", "given_name", "Erika"]`)
	d2, _ := disclosure(`["s2", "family_name", "Mustermann"]`)
	header := map[string]any{"alg": "ES256", "typ": "kb+jwt"}
	good := func() map[string]any {
		return map[string]any{"nonce": pol.Nonce, "aud": pol.Aud, "iat": now.Unix() - 10}
	}
	with := func(k string, v any) map[string]any { m := good(); m[k] = v; return m }
	without := func(k string) map[string]any { m := good(); delete(m, k); return m }

	for _, c := range []struct {
		name string
		s    *SDJWT
		err  string
	}{
		{"good", present(t, is, holder, holder, header, good(), d1, d2), ""},
		{"good, no Disclosures", present(t, is, holder, holder, header, good()), ""},
		{"typ jwt", present(t, is, holder, holder, map[string]any{"alg": "ES256", "typ": "JWT"}, good(), d1), "typ"},
		{"no typ", present(t, is, holder, holder, map[string]any{"alg": "ES256"}, good(), d1), "typ"},
		{"signed by another key", present(t, is, holder, stranger, header, good(), d1), "signature"},
		{"another nonce", present(t, is, holder, holder, header, with("nonce", "replayed"), d1), "nonce"},
		{"no nonce", present(t, is, holder, holder, header, without("nonce"), d1), "nonce"},
		{"another audience", present(t, is, holder, holder, header, with("aud", "https://attacker.example"), d1), "aud"},
		{"audience as an array", present(t, is, holder, holder, header, with("aud", []string{pol.Aud}), d1), "single string"},
		{"made an hour ago", present(t, is, holder, holder, header, with("iat", now.Unix()-3600), d1), "before now"},
		{"made in the future", present(t, is, holder, holder, header, with("iat", now.Unix()+3600), d1), "after now"},
		{"no iat", present(t, is, holder, holder, header, without("iat"), d1), "no iat"},
		{"expired", present(t, is, holder, holder, header, with("exp", now.Unix()-120), d1), "expired"},
		{"wrong sd_hash", present(t, is, holder, holder, header, with("sd_hash", Digest(sha256.New, "x")), d1), "sd_hash"},
	} {
		p, err := c.s.Process()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		err = c.s.VerifyKB(p, pol)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: %v, want %q", c.name, err, c.err)
		}
	}

	// Disclosures removed or reordered after the KB-JWT was made no longer match sd_hash.
	s := present(t, is, holder, holder, header, good(), d1, d2)
	kb := s.KB.Raw
	presented := strings.TrimSuffix(s.Presented, "~")
	parts := strings.Split(presented, "~")
	for _, changed := range []string{
		parts[0] + "~" + parts[2] + "~" + parts[1] + "~" + kb,
		parts[0] + "~" + parts[1] + "~" + kb,
	} {
		s2, _ := Parse(changed)
		p, err := s2.Process()
		if err != nil {
			t.Fatal(err)
		}
		if err := s2.VerifyKB(p, pol); err == nil || !strings.Contains(err.Error(), "sd_hash") {
			t.Errorf("changed presentation: %v", err)
		}
	}

	// No KB-JWT where one is required; no cnf to check one with.
	noKB, _ := Parse(presented + "~")
	p, _ := noKB.Process()
	if err := noKB.VerifyKB(p, pol); err == nil || !strings.Contains(err.Error(), "no Key Binding JWT") {
		t.Errorf("missing KB-JWT: %v", err)
	}
	unbound, _ := Parse(is.jwt(`{}`) + "~" + s.KB.Raw)
	p, _ = unbound.Process()
	if err := unbound.VerifyKB(p, pol); err == nil || !strings.Contains(err.Error(), "no cnf") {
		t.Errorf("no cnf: %v", err)
	}
}
