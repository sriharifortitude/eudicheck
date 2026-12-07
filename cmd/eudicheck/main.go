// Command eudicheck verifies a credential presented from an EU Digital Identity Wallet: an
// SD-JWT VC (with its Key Binding JWT) or an ISO/IEC 18013-5 mdoc DeviceResponse.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
	"github.com/sriharifortitude/eudicheck/internal/jose"
	"github.com/sriharifortitude/eudicheck/internal/mdoc"
	"github.com/sriharifortitude/eudicheck/internal/oid4vp"
	"github.com/sriharifortitude/eudicheck/internal/sdjwt"
	"github.com/sriharifortitude/eudicheck/internal/vc"
)

var version = "dev"

const usage = `eudicheck verifies a credential presented from an EU Digital Identity Wallet.

  eudicheck verify [flags] FILE     FILE holds an SD-JWT VC, or an mdoc DeviceResponse
                                    (CBOR, hex, or base64url as in a vp_token); - reads stdin
  eudicheck version

Trust (one is needed):
  --trust FILE          PEM certificates an x5c or x5chain must lead to (IACA, PID provider CA)
  --issuer-key FILE     the Issuer's key: a JWK, a JWK Set, or JWT VC Issuer Metadata

Key binding and device authentication (required unless --no-key-binding):
  --nonce N             the nonce of the request
  --aud A               SD-JWT VC: the KB-JWT's audience (the Client Identifier, or origin:ORIGIN)
  --client-id ID        mdoc over redirects: client_id, with --response-uri and --nonce
  --response-uri URI
  --origin ORIGIN       mdoc over the Digital Credentials API: the request's origin, with --nonce
  --enc-thumbprint HEX  mdoc: the SHA-256 thumbprint of the verifier's encryption key, if the
                        response was encrypted
  --session-transcript FILE  mdoc: the SessionTranscript itself (CBOR or hex)
  --reader-key FILE     mdoc: the reader's ephemeral private key (PEM), to check a deviceMac
  --no-key-binding      check only the issuer's data, not that its holder presented it

Other:
  --time RFC3339        verify as of this time (default: now)
  --skew DURATION       clock difference allowed (default 1m)
  --kb-max-age DURATION how old a KB-JWT may be (default 5m)
  --legacy-typ          accept typ vc+sd-jwt (SD-JWT VC drafts before 06)
  --format text|json

Exit status: 0 valid, 1 refused, 2 usage error or unreadable input.
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

type strings_ []string

func (s *strings_) String() string     { return strings.Join(*s, ",") }
func (s *strings_) Set(v string) error { *s = append(*s, v); return nil }

type config struct {
	format                                           string
	trust, issuerKey                                 strings_
	nonce, aud, clientID, responseURI, origin, encTP string
	transcript, readerKey                            string
	noKB, legacyTyp                                  bool
	at                                               string
	skew, kbMaxAge                                   time.Duration
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "eudicheck %s\n", versionString())
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "verify":
	default:
		fmt.Fprintf(stderr, "eudicheck: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	var c config
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.format, "format", "text", "")
	fs.Var(&c.trust, "trust", "")
	fs.Var(&c.issuerKey, "issuer-key", "")
	fs.StringVar(&c.nonce, "nonce", "", "")
	fs.StringVar(&c.aud, "aud", "", "")
	fs.StringVar(&c.clientID, "client-id", "", "")
	fs.StringVar(&c.responseURI, "response-uri", "", "")
	fs.StringVar(&c.origin, "origin", "", "")
	fs.StringVar(&c.encTP, "enc-thumbprint", "", "")
	fs.StringVar(&c.transcript, "session-transcript", "", "")
	fs.StringVar(&c.readerKey, "reader-key", "", "")
	fs.BoolVar(&c.noKB, "no-key-binding", false, "")
	fs.BoolVar(&c.legacyTyp, "legacy-typ", false, "")
	fs.StringVar(&c.at, "time", "", "")
	fs.DurationVar(&c.skew, "skew", time.Minute, "")
	fs.DurationVar(&c.kbMaxAge, "kb-max-age", 5*time.Minute, "")
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 1 || (c.format != "text" && c.format != "json") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	input, err := readInput(fs.Arg(0), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "eudicheck: %v\n", err)
		return 2
	}
	rep, err := verify(input, &c)
	var usageErr usageError
	if errors.As(err, &usageErr) {
		fmt.Fprintf(stderr, "eudicheck: %v\n", err)
		return 2
	}
	if err != nil {
		rep = &report{Valid: false, Error: err.Error()}
	}
	if c.format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	} else {
		rep.text(stdout)
	}
	if !rep.Valid {
		return 1
	}
	return 0
}

// usageError is a problem with what eudicheck was asked, not with the credential.
type usageError struct{ error }

func usagef(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

func readInput(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(stdin, 16<<20))
	}
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if info.Size() > 16<<20 {
		return nil, fmt.Errorf("%s is larger than 16 MiB", name)
	}
	return os.ReadFile(name)
}

type report struct {
	Valid      bool                      `json:"valid"`
	Error      string                    `json:"error,omitempty"`
	Format     string                    `json:"format,omitempty"`
	Type       string                    `json:"type,omitempty"`
	Issuer     string                    `json:"issuer,omitempty"`
	IssuerKey  string                    `json:"issuer_key,omitempty"`
	Chain      []string                  `json:"chain,omitempty"`
	Holder     string                    `json:"holder_binding,omitempty"`
	ValidFrom  string                    `json:"valid_from,omitempty"`
	ValidUntil string                    `json:"valid_until,omitempty"`
	Claims     any                       `json:"claims,omitempty"`
	Documents  []*report                 `json:"documents,omitempty"`
	Warnings   []string                  `json:"warnings,omitempty"`
	elements   map[string]map[string]any // mdoc, for the text output
}

func verify(input []byte, c *config) (*report, error) {
	now := time.Now().UTC()
	if c.at != "" {
		t, err := time.Parse(time.RFC3339, c.at)
		if err != nil {
			return nil, usagef("--time %q is not an RFC 3339 time", c.at)
		}
		now = t
	}
	roots, err := loadRoots(c.trust)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(input))
	if strings.HasPrefix(text, "ey") && strings.Contains(text, "~") {
		return verifyVC(text, c, now, roots)
	}
	data, err := decodeBinary(input)
	if err != nil {
		return nil, usagef("the input is neither an SD-JWT (with ~) nor an mdoc DeviceResponse: %v", err)
	}
	return verifyMdoc(data, c, now, roots)
}

func loadRoots(files []string) (*x509.CertPool, error) {
	if len(files) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, usagef("--trust: %v", err)
		}
		n := 0
		for {
			var b *pem.Block
			b, data = pem.Decode(data)
			if b == nil {
				break
			}
			if b.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, usagef("--trust %s: %v", f, err)
			}
			pool.AddCert(cert)
			n++
		}
		if n == 0 {
			return nil, usagef("--trust %s holds no PEM certificate", f)
		}
	}
	return pool, nil
}

// issuerKeys reads a JWK, a JWK Set ({"keys": [...]}) or JWT VC Issuer Metadata
// ({"issuer": ..., "jwks": {"keys": [...]}}).
func issuerKeys(files []string) ([]vc.Key, error) {
	var out []vc.Key
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, usagef("--issuer-key: %v", err)
		}
		o, err := jose.ParseObject(data)
		if err != nil {
			return nil, usagef("--issuer-key %s: %v", f, err)
		}
		if j, ok := o["jwks"].(map[string]any); ok {
			o = j
		}
		list := []any{o}
		if keys, ok := o["keys"].([]any); ok {
			list = keys
		}
		for _, k := range list {
			m, ok := k.(map[string]any)
			if !ok {
				return nil, usagef("--issuer-key %s: a key is not a JSON object", f)
			}
			key, err := jose.ParseJWK(m)
			if err != nil {
				return nil, usagef("--issuer-key %s: %v", f, err)
			}
			kid, _ := m["kid"].(string)
			out = append(out, vc.Key{Kid: kid, Key: key})
		}
	}
	return out, nil
}

func verifyVC(token string, c *config, now time.Time, roots *x509.CertPool) (*report, error) {
	keys, err := issuerKeys(c.issuerKey)
	if err != nil {
		return nil, err
	}
	opt := vc.Options{Now: now, Skew: c.skew, Roots: roots, Keys: keys, LegacyTyp: c.legacyTyp}
	if !c.noKB {
		if c.nonce == "" || c.aud == "" {
			return nil, usagef("Key Binding is required: give the request's --nonce and the --aud the KB-JWT must name (or --no-key-binding)")
		}
		opt.KB = &sdjwt.KBPolicy{Nonce: c.nonce, Aud: c.aud, Now: now, MaxAge: c.kbMaxAge, Skew: c.skew}
	}
	r, err := vc.Verify(token, opt)
	if err != nil {
		return nil, err
	}
	rep := &report{Valid: true, Format: "SD-JWT VC", Issuer: r.Issuer, Holder: r.KB, Claims: r.Payload, Warnings: r.Warnings}
	rep.Type, _ = r.Payload["vct"].(string)
	rep.IssuerKey = r.KeyFrom
	for _, cert := range r.Chain {
		rep.Chain = append(rep.Chain, cert.Subject.String())
	}
	if exp, ok := jose.NumericDate(r.Payload["exp"]); ok {
		rep.ValidUntil = time.Unix(int64(exp), 0).UTC().Format(time.RFC3339)
	}
	return rep, nil
}

func verifyMdoc(data []byte, c *config, now time.Time, roots *x509.CertPool) (*report, error) {
	if roots == nil {
		return nil, usagef("an mdoc's document signer certificate must lead to a trust anchor: give --trust (the IACA certificates)")
	}
	opt := mdoc.Options{Now: now, Roots: roots, Skew: c.skew, IssuerOnly: c.noKB}
	if !c.noKB {
		st, err := transcript(c)
		if err != nil {
			return nil, err
		}
		opt.SessionTranscript = st
		if c.readerKey != "" {
			k, err := readerKey(c.readerKey)
			if err != nil {
				return nil, err
			}
			opt.ReaderKey = k
		}
	}
	docs, err := mdoc.Verify(data, opt)
	if err != nil {
		return nil, err
	}
	rep := &report{Valid: true, Format: "mdoc"}
	for _, d := range docs {
		r := &report{Valid: true, Type: d.DocType, Issuer: d.Signer.Subject.String(), IssuerKey: "x5chain",
			ValidFrom: d.ValidFrom.Format(time.RFC3339), ValidUntil: d.ValidUntil.Format(time.RFC3339), Warnings: d.Warnings}
		for _, cert := range d.Chain {
			r.Chain = append(r.Chain, cert.Subject.String())
		}
		r.Holder = "device " + d.DeviceAuth + " checked"
		if d.DeviceAuth == "" {
			r.Holder = "not checked (--no-key-binding)"
		}
		r.elements = map[string]map[string]any{}
		for ns, els := range d.Elements {
			r.elements[ns] = map[string]any{}
			for k, v := range els {
				r.elements[ns][k] = plain(v)
			}
		}
		r.Claims = r.elements
		rep.Documents = append(rep.Documents, r)
	}
	return rep, nil
}

func transcript(c *config) ([]byte, error) {
	var tp []byte
	if c.encTP != "" {
		var err error
		if tp, err = hex.DecodeString(c.encTP); err != nil || len(tp) != 32 {
			return nil, usagef("--enc-thumbprint is 32 bytes of hex")
		}
	}
	switch {
	case c.transcript != "":
		data, err := os.ReadFile(c.transcript)
		if err != nil {
			return nil, usagef("--session-transcript: %v", err)
		}
		b, err := decodeBinary(data)
		if err != nil {
			return nil, usagef("--session-transcript: %v", err)
		}
		// Accept SessionTranscriptBytes (24(bstr)) too, and use the item inside.
		if it, err := cbor.Decode(b); err == nil {
			if inner, err := it.Embedded(); err == nil {
				return inner.Raw, nil
			}
		}
		return b, nil
	case c.origin != "" && c.nonce != "":
		return oid4vp.DCAPI(c.origin, c.nonce, tp), nil
	case c.clientID != "" && c.nonce != "" && c.responseURI != "":
		return oid4vp.Redirect(c.clientID, c.nonce, tp, c.responseURI), nil
	}
	return nil, usagef("the device's authentication is checked over the session transcript: give --client-id, --nonce and --response-uri (OpenID4VP), --origin and --nonce (Digital Credentials API), or --session-transcript (or --no-key-binding)")
}

func readerKey(file string) (*ecdh.PrivateKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, usagef("--reader-key: %v", err)
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, usagef("--reader-key %s is not PEM", file)
	}
	k, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		pk, err2 := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err2 != nil {
			return nil, usagef("--reader-key %s: %v", file, err)
		}
		e, ok := pk.(interface {
			ECDH() (*ecdh.PrivateKey, error)
		})
		if !ok {
			return nil, usagef("--reader-key %s is not an EC key", file)
		}
		return e.ECDH()
	}
	return k.ECDH()
}

// decodeBinary takes CBOR as it is, or written as hex or base64url.
func decodeBinary(data []byte) ([]byte, error) {
	text := strings.TrimSpace(string(data))
	if b, err := hex.DecodeString(text); err == nil && len(b) > 0 {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(text, "=")); err == nil && len(b) > 0 && b[0] >= 0xa0 && b[0] <= 0xbb {
		return b, nil
	}
	if len(data) > 0 && data[0] >= 0xa0 && data[0] <= 0xbb {
		return data, nil // a CBOR map
	}
	return nil, errors.New("not CBOR, hex or base64url")
}

// plain turns a CBOR value into what JSON can hold: dates and text as strings, byte strings
// as base64.
func plain(it *cbor.Item) any {
	switch it.Major {
	case cbor.Uint, cbor.Neg:
		if n, ok := it.Int(); ok {
			return n
		}
		return it.String()
	case cbor.Text:
		return it.Text
	case cbor.Bytes:
		return map[string]any{"bytes": base64.StdEncoding.EncodeToString(it.Bytes)}
	case cbor.Array:
		out := []any{}
		for _, e := range it.Array {
			out = append(out, plain(e))
		}
		return out
	case cbor.Map:
		out := map[string]any{}
		for _, p := range it.Map {
			key := p.Key.String()
			if p.Key.IsText() {
				key = p.Key.Text
			}
			out[key] = plain(p.Value)
		}
		return out
	case cbor.Tag:
		if (it.Tag == 0 || it.Tag == 1004) && it.Inner.IsText() {
			return it.Inner.Text // tdate, full-date
		}
		return map[string]any{"tag": it.Tag, "value": plain(it.Inner)}
	}
	if b, ok := it.Bool(); ok {
		return b
	}
	if it.IsNull() {
		return nil
	}
	return it.String()
}

func (r *report) text(w io.Writer) {
	out := &bytes.Buffer{}
	if !r.Valid {
		fmt.Fprintf(out, "eudicheck: refused: %s\n", r.Error)
	} else if r.Format == "mdoc" {
		fmt.Fprintf(out, "eudicheck: valid mdoc response, %d document(s)\n", len(r.Documents))
		for _, d := range r.Documents {
			d.summary(out)
			for _, ns := range sortedKeys(d.elements) {
				fmt.Fprintf(out, "  %s\n", ns)
				for _, k := range sortedKeys(d.elements[ns]) {
					fmt.Fprintf(out, "    %s: %s\n", k, short(d.elements[ns][k]))
				}
			}
		}
	} else {
		fmt.Fprintln(out, "eudicheck: valid SD-JWT VC")
		r.summary(out)
		flatten(out, "", r.Claims)
	}
	for _, line := range strings.SplitAfter(out.String(), "\n") {
		io.WriteString(w, safe(line))
	}
}

func (r *report) summary(out io.Writer) {
	fmt.Fprintf(out, "  type:           %s\n", r.Type)
	from := r.IssuerKey
	if from == "issuer key" {
		from = "--issuer-key"
	}
	fmt.Fprintf(out, "  issuer:         %s (key from %s)\n", r.Issuer, from)
	if len(r.Chain) > 1 {
		fmt.Fprintf(out, "  trust anchor:   %s\n", r.Chain[len(r.Chain)-1])
	}
	if r.ValidUntil != "" {
		fmt.Fprintf(out, "  valid until:    %s\n", r.ValidUntil)
	}
	fmt.Fprintf(out, "  holder binding: %s\n", r.Holder)
	for _, w := range r.Warnings {
		fmt.Fprintf(out, "  warning:        %s\n", w)
	}
}

// flatten writes the SD-JWT VC's claims as path: value lines.
func flatten(out io.Writer, prefix string, v any) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(x) {
			if prefix == "" && (k == "cnf" || k == "vct") {
				continue // shown above, or a key
			}
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			flatten(out, p, x[k])
		}
	case []any:
		for i, e := range x {
			flatten(out, fmt.Sprintf("%s[%d]", prefix, i), e)
		}
	default:
		fmt.Fprintf(out, "  %s: %s\n", prefix, short(v))
	}
}

func short(v any) string {
	if m, ok := v.(map[string]any); ok && len(m) == 1 {
		if b64, ok := m["bytes"].(string); ok {
			n, _ := base64.StdEncoding.DecodeString(b64)
			return fmt.Sprintf("<%d bytes>", len(n))
		}
	}
	b, _ := json.Marshal(v)
	s := string(b)
	if len(s) > 100 {
		s = s[:97] + "..."
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// safe escapes what a terminal would act on: credentials carry text from their issuer.
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\n' && (unicode.IsControl(r) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)) {
			fmt.Fprintf(&b, "\\u%04x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// versionString is the version set when linking, or else the one Go recorded for the module
// the binary was built from: "v0.1.1" for go install ...@v0.1.1, or one made from the
// repository's history for a local build.
func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}
