// Package sdjwt verifies SD-JWTs and SD-JWT+KBs as RFC 9901 defines them: it checks the
// Issuer-signed JWT's form, processes the Disclosures into the Processed SD-JWT Payload
// (Section 7.1) and checks a Key Binding JWT (Section 7.3). Finding the Issuer's key is the
// caller's: RFC 9901 leaves it to the application, and SD-JWT VC defines it.
package sdjwt

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"sort"
	"strings"

	"github.com/sriharifortitude/eudicheck/internal/jose"
)

// MaxDisclosures is the most Disclosures one SD-JWT may carry. The PID examples hold about
// 30; the limit only stops input built to make processing slow.
const MaxDisclosures = 10000

// SDJWT is a compact SD-JWT or SD-JWT+KB, split into its parts.
type SDJWT struct {
	IssuerJWT   *jose.JWS
	Disclosures []Disclosure
	KB          *jose.JWS // nil for an SD-JWT without Key Binding
	// Presented is the SD-JWT without its KB-JWT: the Issuer-signed JWT and the Disclosures,
	// each followed by "~". The KB-JWT's sd_hash is over these bytes.
	Presented string
}

// Disclosure is one Disclosure, as received and decoded.
type Disclosure struct {
	Raw   string
	Salt  string
	Name  string // empty for an array element
	Value any
	Array bool // two elements (salt, value): a Disclosure for an array element
}

// Parse splits a compact SD-JWT or SD-JWT+KB (RFC 9901 Section 4) and decodes its parts.
// The Issuer-signed JWT's signature is not checked here.
func Parse(s string) (*SDJWT, error) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, "~")
	if len(parts) < 2 {
		return nil, errors.New(`an SD-JWT is the Issuer-signed JWT followed by "~"`)
	}
	if len(parts)-2 > MaxDisclosures {
		return nil, fmt.Errorf("more than %d Disclosures", MaxDisclosures)
	}
	jwt, err := jose.ParseJWS(parts[0])
	if err != nil {
		return nil, fmt.Errorf("the Issuer-signed JWT: %v", err)
	}
	out := &SDJWT{IssuerJWT: jwt, Presented: s[:strings.LastIndexByte(s, '~')+1]}
	for i, raw := range parts[1 : len(parts)-1] {
		d, err := parseDisclosure(raw)
		if err != nil {
			return nil, fmt.Errorf("Disclosure %d: %v", i+1, err)
		}
		out.Disclosures = append(out.Disclosures, d)
	}
	if last := parts[len(parts)-1]; last != "" {
		kb, err := jose.ParseJWS(last)
		if err != nil {
			return nil, fmt.Errorf("the Key Binding JWT: %v", err)
		}
		out.KB = kb
	}
	return out, nil
}

func parseDisclosure(raw string) (Disclosure, error) {
	if raw == "" {
		return Disclosure{}, errors.New(`it is empty ("~~")`)
	}
	b, err := jose.B64(raw)
	if err != nil {
		return Disclosure{}, fmt.Errorf("not base64url: %v", err)
	}
	v, err := jose.ParseJSON(b)
	if err != nil {
		return Disclosure{}, fmt.Errorf("not JSON: %v", err)
	}
	a, ok := v.([]any)
	if !ok || (len(a) != 2 && len(a) != 3) {
		return Disclosure{}, errors.New("not a JSON array of two or three elements")
	}
	salt, ok := a[0].(string)
	if !ok {
		return Disclosure{}, errors.New("the salt is not a string")
	}
	if len(a) == 2 {
		return Disclosure{Raw: raw, Salt: salt, Value: a[1], Array: true}, nil
	}
	name, ok := a[1].(string)
	if !ok {
		return Disclosure{}, errors.New("the claim name is not a string")
	}
	return Disclosure{Raw: raw, Salt: salt, Name: name, Value: a[2]}, nil
}

// Hash returns the hash function an _sd_alg value names: the SHA-2 and SHA-3 functions of the
// Named Information registry. RFC 9901 requires sha-256; the EUDI reference issuers have
// used sha3-256.
func Hash(alg string) (func() hash.Hash, error) {
	switch alg {
	case "sha-256":
		return sha256.New, nil
	case "sha-384":
		return sha512.New384, nil
	case "sha-512":
		return sha512.New, nil
	case "sha3-256":
		return func() hash.Hash { return sha3.New256() }, nil
	case "sha3-384":
		return func() hash.Hash { return sha3.New384() }, nil
	case "sha3-512":
		return func() hash.Hash { return sha3.New512() }, nil
	}
	return nil, fmt.Errorf("the hash algorithm %q (_sd_alg) is not sha-256, sha-384, sha-512, sha3-256, sha3-384 or sha3-512", alg)
}

// Digest is the base64url digest of s's US-ASCII bytes (RFC 9901 Section 4.2.3).
func Digest(h func() hash.Hash, s string) string {
	d := h()
	d.Write([]byte(s))
	return jose.B64Encode(d.Sum(nil))
}

// Processed is the result of Section 7.1.
type Processed struct {
	Payload map[string]any
	// Disclosed lists, for each Disclosure, where its claim ended up, as a path from the
	// top of the payload: ["address", "locality"] or ["nationalities", 1].
	Disclosed [][]any
	Hash      func() hash.Hash
	HashName  string
}

// Process applies the Disclosures to the Issuer-signed JWT's payload (RFC 9901 Section 7.1,
// steps 3 to 5), returning the Processed SD-JWT Payload.
func (s *SDJWT) Process() (*Processed, error) {
	payload, err := jose.ParseObject(s.IssuerJWT.Payload)
	if err != nil {
		return nil, fmt.Errorf("the Issuer-signed JWT's payload: %v", err)
	}
	alg := "sha-256"
	if v, ok := payload["_sd_alg"]; ok {
		if alg, ok = v.(string); !ok {
			return nil, errors.New("_sd_alg is not a string")
		}
		delete(payload, "_sd_alg")
	}
	h, err := Hash(alg)
	if err != nil {
		return nil, err
	}
	p := &processor{h: h, byDigest: map[string]int{}, used: make([]bool, len(s.Disclosures)), seen: map[string]bool{}}
	for i, d := range s.Disclosures {
		dg := Digest(h, d.Raw)
		if j, dup := p.byDigest[dg]; dup {
			return nil, fmt.Errorf("the same Disclosure is sent twice (Disclosures %d and %d)", j+1, i+1)
		}
		p.byDigest[dg] = i
	}
	p.disclosures = s.Disclosures
	out, err := p.object(payload, nil)
	if err != nil {
		return nil, err
	}
	for i, used := range p.used {
		if !used {
			return nil, fmt.Errorf("Disclosure %d (%s) is not referenced by any digest in the SD-JWT", i+1, describe(s.Disclosures[i]))
		}
	}
	return &Processed{Payload: out, Disclosed: p.paths, Hash: h, HashName: alg}, nil
}

func describe(d Disclosure) string {
	if d.Array {
		return "an array element"
	}
	return fmt.Sprintf("claim %q", d.Name)
}

type processor struct {
	h           func() hash.Hash
	disclosures []Disclosure
	byDigest    map[string]int
	used        []bool
	seen        map[string]bool // digests met so far: none may appear twice (step 4)
	paths       [][]any
}

func (p *processor) take(digest string) (int, bool, error) {
	if p.seen[digest] {
		return 0, false, fmt.Errorf("the digest %s appears more than once in the SD-JWT", digest)
	}
	p.seen[digest] = true
	i, ok := p.byDigest[digest]
	if ok {
		p.used[i] = true
	}
	return i, ok, nil
}

func extend(path []any, k any) []any {
	return append(append(make([]any, 0, len(path)+1), path...), k)
}

func (p *processor) object(o map[string]any, path []any) (map[string]any, error) {
	if _, ok := o["..."]; ok {
		return nil, fmt.Errorf("%s: an object has the member \"...\", which only an array element's digest may have", where(path))
	}
	if path != nil {
		if _, ok := o["_sd_alg"]; ok {
			return nil, fmt.Errorf("%s: _sd_alg is only allowed at the top level", where(path))
		}
	}
	out := make(map[string]any, len(o))
	// In name order, so that errors and paths do not depend on Go's map order.
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "_sd" {
			continue
		}
		pv, err := p.value(o[k], extend(path, k))
		if err != nil {
			return nil, err
		}
		out[k] = pv
	}
	sd, ok := o["_sd"]
	if !ok {
		return out, nil
	}
	list, ok := sd.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: _sd is not an array", where(path))
	}
	for _, e := range list {
		digest, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%s: _sd holds something other than digest strings", where(path))
		}
		i, found, err := p.take(digest)
		if err != nil {
			return nil, err
		}
		if !found {
			continue // a decoy, or a claim not disclosed
		}
		d := p.disclosures[i]
		switch {
		case d.Array:
			return nil, fmt.Errorf("%s: Disclosure %d is for an array element, but its digest is in an object's _sd", where(path), i+1)
		case d.Name == "_sd" || d.Name == "...":
			return nil, fmt.Errorf("Disclosure %d has the claim name %q", i+1, d.Name)
		}
		if _, exists := out[d.Name]; exists {
			return nil, fmt.Errorf("%s: Disclosure %d's claim %q is already in the object", where(path), i+1, d.Name)
		}
		at := extend(path, d.Name)
		pv, err := p.value(d.Value, at)
		if err != nil {
			return nil, err
		}
		out[d.Name] = pv
		p.paths = append(p.paths, at)
	}
	return out, nil
}

func (p *processor) value(v any, path []any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		return p.object(x, path)
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			if digest, ok := arrayDigest(e); ok {
				i, found, err := p.take(digest)
				if err != nil {
					return nil, err
				}
				if !found {
					continue // removed (step 3.d)
				}
				d := p.disclosures[i]
				if !d.Array {
					return nil, fmt.Errorf("%s: Disclosure %d is for claim %q, but its digest is an array element", where(path), i+1, d.Name)
				}
				at := extend(path, len(out))
				pv, err := p.value(d.Value, at)
				if err != nil {
					return nil, err
				}
				out = append(out, pv)
				p.paths = append(p.paths, at)
				continue
			}
			pv, err := p.value(e, extend(path, len(out)))
			if err != nil {
				return nil, err
			}
			out = append(out, pv)
		}
		return out, nil
	}
	return v, nil
}

// arrayDigest reports whether an array element is {"...": "<digest>"}.
func arrayDigest(e any) (string, bool) {
	o, ok := e.(map[string]any)
	if !ok || len(o) != 1 {
		return "", false
	}
	d, ok := o["..."].(string)
	return d, ok
}

func where(path []any) string {
	if len(path) == 0 {
		return "the payload"
	}
	var b strings.Builder
	for _, k := range path {
		switch k := k.(type) {
		case string:
			b.WriteString("." + k)
		case int:
			fmt.Fprintf(&b, "[%d]", k)
		}
	}
	return b.String()[1:]
}
