// Package vc verifies SD-JWT VCs (draft-ietf-oauth-sd-jwt-vc-27): an SD-JWT whose typ is
// dc+sd-jwt, with a vct, whose Issuer's key is found by a mechanism the verifier allows (an
// x5c chain to a trust anchor, or keys the verifier holds for the Issuer), and whose
// registered claims are not selectively disclosed.
package vc

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/jose"
	"github.com/sriharifortitude/eudicheck/internal/sdjwt"
)

// Key is a verification key the verifier holds for an Issuer, with its kid if it has one.
type Key struct {
	Kid string
	Key crypto.PublicKey
}

type Options struct {
	Now  time.Time
	Skew time.Duration
	// Roots are the trust anchors an x5c chain must lead to. A certificate in x5c is never
	// trusted for being there (Section 2.5).
	Roots *x509.CertPool
	// Keys are keys the verifier already holds for the Issuer: from its JWT VC Issuer
	// Metadata, or configured.
	Keys []Key
	// KB is the Key Binding the verifier requires, or nil if it requires none.
	KB *sdjwt.KBPolicy
	// LegacyTyp accepts typ vc+sd-jwt, which drafts before 06 used and some issuers still do.
	LegacyTyp bool
}

// Result is a verified SD-JWT VC.
type Result struct {
	Payload   map[string]any
	Disclosed [][]any
	Issuer    string // the end-entity certificate's subject, or the iss claim
	KeyFrom   string // "x5c" or "issuer key"
	Chain     []*x509.Certificate
	KB        string // "checked", or why it was not
	Warnings  []string
}

// NotDisclosable are the registered claims Section 2.2.2.3 says MUST NOT be selectively
// disclosed, with any claim beneath them.
var NotDisclosable = []string{"iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status"}

// Verify checks a presented SD-JWT VC.
func Verify(token string, opt Options) (*Result, error) {
	s, err := sdjwt.Parse(token)
	if err != nil {
		return nil, err
	}
	r := &Result{}
	switch typ, _ := s.IssuerJWT.Header["typ"].(string); {
	case typ == "dc+sd-jwt":
	case typ == "vc+sd-jwt" && opt.LegacyTyp:
		r.Warnings = append(r.Warnings, "typ is vc+sd-jwt; draft 27 requires dc+sd-jwt")
	case typ == "vc+sd-jwt":
		return nil, errors.New("typ is vc+sd-jwt, the media type of drafts before 06; an SD-JWT VC now has typ dc+sd-jwt (--legacy-typ accepts the old one)")
	default:
		return nil, fmt.Errorf("typ is %q; an SD-JWT VC has typ dc+sd-jwt", typ)
	}
	key, err := r.issuerKey(s.IssuerJWT, opt)
	if err != nil {
		return nil, err
	}
	if err := s.IssuerJWT.Verify(key); err != nil {
		return nil, fmt.Errorf("the Issuer's signature: %v", err)
	}
	p, err := s.Process()
	if err != nil {
		return nil, err
	}
	r.Payload, r.Disclosed = p.Payload, p.Disclosed
	if err := claims(p, opt, r); err != nil {
		return nil, err
	}
	if r.KeyFrom == "x5c" {
		r.bindIss(p.Payload)
	} else if iss, ok := p.Payload["iss"].(string); ok {
		r.Issuer = iss
	}
	switch {
	case opt.KB != nil:
		if err := s.VerifyKB(p, *opt.KB); err != nil {
			return nil, err
		}
		r.KB = "checked"
	case s.KB != nil:
		r.KB = "present, not checked: no nonce and audience were given"
	default:
		r.KB = "none, and none required"
	}
	if _, ok := p.Payload["status"]; ok {
		r.Warnings = append(r.Warnings, "the credential has a status claim; its status list was not checked")
	}
	return r, nil
}

func (r *Result) issuerKey(jwt *jose.JWS, opt Options) (crypto.PublicKey, error) {
	x5c, hasX5c := jwt.Header["x5c"]
	if hasX5c && opt.Roots != nil {
		chain, err := x5cChain(x5c)
		if err != nil {
			return nil, err
		}
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		verified, err := chain[0].Verify(x509.VerifyOptions{Roots: opt.Roots, Intermediates: inter, CurrentTime: opt.Now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if err != nil {
			return nil, fmt.Errorf("the x5c certificate (%s): %v", chain[0].Subject, err)
		}
		if ku := chain[0].KeyUsage; ku != 0 && ku&x509.KeyUsageDigitalSignature == 0 {
			return nil, fmt.Errorf("the x5c certificate (%s) is not for digital signatures", chain[0].Subject)
		}
		r.Chain, r.KeyFrom, r.Issuer = verified[0], "x5c", chain[0].Subject.String()
		return chain[0].PublicKey, nil
	}
	if len(opt.Keys) > 0 {
		kid, _ := jwt.Header["kid"].(string)
		var match []Key
		for _, k := range opt.Keys {
			if kid == "" || k.Kid == "" || k.Kid == kid {
				match = append(match, k)
			}
		}
		switch {
		case len(match) == 0:
			return nil, fmt.Errorf("none of the Issuer's keys has kid %q", kid)
		case len(match) > 1 && kid == "":
			return nil, errors.New("the Issuer has several keys and the SD-JWT names none (no kid)")
		}
		r.KeyFrom = "issuer key"
		return match[0].Key, nil
	}
	if hasX5c {
		return nil, errors.New("the SD-JWT carries an x5c chain; give the trust anchors it must lead to (--trust)")
	}
	return nil, errors.New("there is no way to find the Issuer's key: give its key (--issuer-key) or, for an x5c chain, trust anchors (--trust)")
}

// x5cChain decodes an x5c header: standard base64 (not base64url) DER certificates, leaf
// first (RFC 7515 Section 4.1.6).
func x5cChain(v any) ([]*x509.Certificate, error) {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil, errors.New("x5c is not a non-empty array")
	}
	var out []*x509.Certificate
	for i, e := range list {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("x5c entry %d is not a string", i+1)
		}
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("x5c entry %d is not base64: %v", i+1, err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("x5c entry %d: %v", i+1, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// claims checks what draft 27 asks of the processed payload.
func claims(p *sdjwt.Processed, opt Options, r *Result) error {
	vct, ok := p.Payload["vct"].(string)
	if !ok || vct == "" {
		return errors.New("there is no vct claim (the credential's type)")
	}
	if v, ok := p.Payload["aka_vcts"]; ok {
		list, ok := v.([]any)
		if !ok || len(list) == 0 {
			return errors.New("aka_vcts is not a non-empty array")
		}
		for _, e := range list {
			s, ok := e.(string)
			if !ok {
				return errors.New("aka_vcts holds something other than strings")
			}
			if s == vct {
				return errors.New("aka_vcts holds the vct value itself")
			}
		}
	}
	for _, path := range p.Disclosed {
		for _, name := range NotDisclosable {
			if path[0] == name {
				return fmt.Errorf("%s was selectively disclosed; SD-JWT VC does not allow it to be", pathString(path))
			}
		}
	}
	if err := sdjwt.TimeClaims(p.Payload, opt.Now, opt.Skew); err != nil {
		return err
	}
	if v, ok := p.Payload["iat"]; ok {
		iat, ok := jose.NumericDate(v)
		if !ok {
			return errors.New("iat is not a number")
		}
		if t := time.Unix(int64(iat), 0); t.After(opt.Now.Add(opt.Skew)) {
			return fmt.Errorf("the credential was issued at %s, after now", t.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// bindIss notes an iss the end-entity certificate does not vouch for: Section 2.5 lets a
// verifier reject it, and asks Issuers not to send one.
func (r *Result) bindIss(payload map[string]any) {
	iss, ok := payload["iss"].(string)
	if !ok {
		return
	}
	leaf := r.Chain[0]
	for _, u := range leaf.URIs {
		if u.String() == iss {
			return
		}
	}
	if u, err := url.Parse(iss); err == nil && u.Scheme == "https" {
		for _, d := range leaf.DNSNames {
			if strings.EqualFold(d, u.Hostname()) {
				return
			}
		}
	}
	r.Warnings = append(r.Warnings, fmt.Sprintf("iss %q is not in the certificate's subject alternative names, so the certificate does not vouch for it", iss))
}

func pathString(path []any) string {
	var b strings.Builder
	for i, k := range path {
		switch k := k.(type) {
		case string:
			if i > 0 {
				b.WriteString(".")
			}
			b.WriteString(k)
		case int:
			fmt.Fprintf(&b, "[%d]", k)
		}
	}
	return b.String()
}
