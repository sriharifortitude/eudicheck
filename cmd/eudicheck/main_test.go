package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sriharifortitude/eudicheck/internal/jose"
)

const demo = "../../testdata/demo/"

func cli(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

var vcArgs = []string{"verify", "--issuer-key", demo + "jwt-vc-issuer.json", "--nonce", "1234567890", "--aud", "https://example.com/verifier", "--time", "2026-11-16T10:45:00Z"}

func TestSDJWTVC(t *testing.T) {
	code, out, _ := cli(append(vcArgs, demo+"presentation.txt")...)
	if code != 0 || !strings.Contains(out, "valid SD-JWT VC") || !strings.Contains(out, "holder binding: checked") || !strings.Contains(out, `address.locality: "Anytown"`) {
		t.Errorf("exit %d\n%s", code, out)
	}
	for name, args := range map[string][]string{
		"another nonce":        {"--nonce", "0000"},
		"another audience":     {"--aud", "https://attacker.example"},
		"an hour later":        {"--time", "2026-11-16T11:45:00Z"},
		"a KB-JWT of the past": {"--kb-max-age", "10s"},
	} {
		a := append(append([]string{}, vcArgs...), args...)
		if code, out, _ := cli(append(a, demo+"presentation.txt")...); code != 1 || !strings.Contains(out, "refused") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
	// Key binding is required unless the verifier says otherwise, and needs both values.
	for _, given := range [][]string{nil, {"--nonce", "1234567890"}, {"--aud", "https://example.com/verifier"}} {
		a := append(append([]string{"verify", "--issuer-key", demo + "jwt-vc-issuer.json"}, given...), demo+"presentation.txt")
		if code, _, errOut := cli(a...); code != 2 || !strings.Contains(errOut, "--nonce") {
			t.Errorf("only %v: exit %d %s", given, code, errOut)
		}
	}
	code, out, _ = cli("verify", "--issuer-key", demo+"jwt-vc-issuer.json", "--no-key-binding", "--time", "2026-11-16T10:45:00Z", demo+"presentation.txt")
	if code != 0 || !strings.Contains(out, "present, not checked") {
		t.Errorf("--no-key-binding: exit %d\n%s", code, out)
	}
	// Without any way to trust the Issuer.
	if code, out, _ := cli("verify", "--no-key-binding", demo+"presentation.txt"); code != 1 || !strings.Contains(out, "no way to find the Issuer's key") {
		t.Errorf("no trust: exit %d %s", code, out)
	}
}

func TestJSON(t *testing.T) {
	code, out, _ := cli(append(append([]string{}, vcArgs...), "--format", "json", demo+"presentation.txt")...)
	var r struct {
		Valid  bool
		Type   string
		Holder string `json:"holder_binding"`
		Claims map[string]any
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != 0 || !r.Valid || r.Holder != "checked" || r.Claims["is_over_65"] != true {
		t.Errorf("exit %d %v\n%s", code, err, out)
	}
	code, out, _ = cli("verify", "--format", "json", "--no-key-binding", demo+"presentation.txt")
	var bad struct {
		Valid bool
		Error string
	}
	if json.Unmarshal([]byte(out), &bad); code != 1 || bad.Valid || bad.Error == "" {
		t.Errorf("refused: exit %d %s", code, out)
	}
}

var mdocArgs = []string{"verify", "--trust", demo + "annex-d-ds.pem", "--time", "2020-10-15T00:00:00Z"}

func TestMdoc(t *testing.T) {
	args := append(append([]string{}, mdocArgs...), "--session-transcript", demo+"annex-d-transcript.hex", "--reader-key", demo+"annex-d-reader-key.pem", demo+"annex-d-response.hex")
	code, out, _ := cli(args...)
	if code != 0 || !strings.Contains(out, "device MAC checked") || !strings.Contains(out, `family_name: "Doe"`) {
		t.Errorf("exit %d\n%s", code, out)
	}
	// The same response as binary CBOR and as base64url, as a vp_token carries it.
	hexText, _ := os.ReadFile(demo + "annex-d-response.hex")
	var raw []byte
	for i := 0; i+1 < len(strings.TrimSpace(string(hexText))); i += 2 {
		var b byte
		for _, c := range string(hexText[i : i+2]) {
			b = b<<4 | byte(strings.IndexRune("0123456789abcdef", c))
		}
		raw = append(raw, b)
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{"response.cbor": raw, "response.b64": []byte(jose.B64Encode(raw))} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, data, 0o644)
		a := append(append([]string{}, args[:len(args)-1]...), p)
		if code, out, _ := cli(a...); code != 0 {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
	// OpenID4VP parameters give another transcript, which the MAC does not match.
	a := append(append([]string{}, mdocArgs...), "--client-id", "x509_san_dns:verifier.example", "--nonce", "n", "--response-uri", "https://verifier.example/post", "--reader-key", demo+"annex-d-reader-key.pem", demo+"annex-d-response.hex")
	if code, out, _ := cli(a...); code != 1 || !strings.Contains(out, "MAC does not verify") {
		t.Errorf("another transcript: exit %d\n%s", code, out)
	}
	// No transcript, no trust anchors.
	if code, _, errOut := cli(append(append([]string{}, mdocArgs...), demo+"annex-d-response.hex")...); code != 2 || !strings.Contains(errOut, "session transcript") {
		t.Errorf("no transcript: exit %d %s", code, errOut)
	}
	if code, _, errOut := cli("verify", "--no-key-binding", demo+"annex-d-response.hex"); code != 2 || !strings.Contains(errOut, "--trust") {
		t.Errorf("no trust: exit %d %s", code, errOut)
	}
	code, out, _ = cli(append(append([]string{}, mdocArgs...), "--no-key-binding", demo+"annex-d-response.hex")...)
	if code != 0 || !strings.Contains(out, "not checked (--no-key-binding)") {
		t.Errorf("issuer only: exit %d\n%s", code, out)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"verify"}, {"frobnicate"}, {"verify", "--format", "xml", "x"}, {"verify", "--time", "soon", "--no-key-binding", demo + "presentation.txt"}, {"verify", "missing-file"}} {
		if code, _, _ := cli(args...); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
	p := filepath.Join(t.TempDir(), "junk")
	os.WriteFile(p, []byte("hello"), 0o644)
	if code, _, errOut := cli("verify", "--no-key-binding", p); code != 2 || !strings.Contains(errOut, "neither") {
		t.Errorf("junk: exit %d %s", code, errOut)
	}
	if code, out, _ := cli("version"); code != 0 || !strings.HasPrefix(out, "eudicheck ") {
		t.Errorf("version: %d %s", code, out)
	}
}

// A claim value is the Issuer's text; a terminal must not act on it.
func TestTextIsEscaped(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwk, _ := json.Marshal(map[string]any{"kty": "EC", "crv": "P-256", "x": jose.B64Encode(k.X.FillBytes(make([]byte, 32))), "y": jose.B64Encode(k.Y.FillBytes(make([]byte, 32)))})
	h := jose.B64Encode([]byte(`{"alg":"ES256","typ":"dc+sd-jwt"}`))
	p := jose.B64Encode([]byte(`{"vct":"urn:x","given_name":"Erika\u001b[2J\u202e"}`))
	d := sha256.Sum256([]byte(h + "." + p))
	r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
	token := h + "." + p + "." + jose.B64Encode(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)) + "~"
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "key.json"), jwk, 0o644)
	os.WriteFile(filepath.Join(dir, "vc.txt"), []byte(token), 0o644)
	code, out, _ := cli("verify", "--issuer-key", filepath.Join(dir, "key.json"), "--no-key-binding", filepath.Join(dir, "vc.txt"))
	if code != 0 || strings.ContainsAny(out, "\x1b\u202e") {
		t.Errorf("exit %d, raw control characters in %q", code, out)
	}
}
