package sdjwt

import (
	"crypto"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/jose"
)

// KBPolicy is what a Key Binding JWT must match: the transaction's nonce and audience (in
// OpenID4VP, the request's nonce and the Client Identifier, or "origin:" and the Origin over
// the Digital Credentials API), and how old it may be.
type KBPolicy struct {
	Nonce  string
	Aud    string
	Now    time.Time
	MaxAge time.Duration // how long before Now the KB-JWT may have been made
	Skew   time.Duration // how far after Now its iat may be, for clocks that differ
}

// HolderKey is the key the Issuer bound the credential to: cnf.jwk (RFC 7800 Section 3.2).
// Other confirmation methods (jwe, jku, kid) cannot be resolved from the SD-JWT alone.
func HolderKey(payload map[string]any) (crypto.PublicKey, error) {
	cnf, ok := payload["cnf"].(map[string]any)
	if !ok {
		return nil, errors.New("the SD-JWT has no cnf claim, so it is not bound to a key")
	}
	jwk, ok := cnf["jwk"].(map[string]any)
	if !ok {
		return nil, errors.New("the cnf claim has no jwk; eudicheck reads only the jwk confirmation method")
	}
	k, err := jose.ParseJWK(jwk)
	if err != nil {
		return nil, fmt.Errorf("cnf.jwk: %v", err)
	}
	return k, nil
}

// VerifyKB checks the Key Binding JWT (RFC 9901 Section 7.3, step 5) against the holder's key
// and the policy.
func (s *SDJWT) VerifyKB(p *Processed, pol KBPolicy) error {
	if s.KB == nil {
		return errors.New("the presentation has no Key Binding JWT, and Key Binding is required")
	}
	if typ, _ := s.KB.Header["typ"].(string); typ != "kb+jwt" {
		return fmt.Errorf("the Key Binding JWT's typ is %q, not kb+jwt", typ)
	}
	key, err := HolderKey(p.Payload)
	if err != nil {
		return err
	}
	if err := s.KB.Verify(key); err != nil {
		return fmt.Errorf("the Key Binding JWT's signature, with the key in cnf: %v", err)
	}
	claims, err := jose.ParseObject(s.KB.Payload)
	if err != nil {
		return fmt.Errorf("the Key Binding JWT's payload: %v", err)
	}
	iat, ok := jose.NumericDate(claims["iat"])
	if !ok {
		return errors.New("the Key Binding JWT has no iat")
	}
	made := unix(iat)
	switch {
	case made.After(pol.Now.Add(pol.Skew)):
		return fmt.Errorf("the Key Binding JWT was made at %s, after now (%s)", made.Format(time.RFC3339), pol.Now.Format(time.RFC3339))
	case made.Before(pol.Now.Add(-pol.MaxAge)):
		return fmt.Errorf("the Key Binding JWT was made at %s, more than %s before now (%s)", made.Format(time.RFC3339), pol.MaxAge, pol.Now.Format(time.RFC3339))
	}
	if err := timeClaims(claims, pol.Now, pol.Skew, "the Key Binding JWT"); err != nil {
		return err
	}
	nonce, ok := claims["nonce"].(string)
	switch {
	case !ok:
		return errors.New("the Key Binding JWT has no nonce string")
	case nonce != pol.Nonce:
		return fmt.Errorf("the Key Binding JWT's nonce is %q, not the transaction's %q", nonce, pol.Nonce)
	}
	aud, ok := claims["aud"].(string)
	switch {
	case !ok:
		return errors.New("the Key Binding JWT's aud is not a single string")
	case aud != pol.Aud:
		return fmt.Errorf("the Key Binding JWT's aud is %q, not this verifier's %q", aud, pol.Aud)
	}
	want := Digest(p.Hash, s.Presented)
	if got, _ := claims["sd_hash"].(string); got != want {
		return fmt.Errorf("the Key Binding JWT's sd_hash is %q; the SD-JWT and Disclosures presented hash to %q", got, want)
	}
	return nil
}

// timeClaims checks exp and nbf if they are there (RFC 7519 Sections 4.1.4 and 4.1.5).
func timeClaims(claims map[string]any, now time.Time, skew time.Duration, what string) error {
	if v, ok := claims["exp"]; ok {
		exp, ok := jose.NumericDate(v)
		if !ok {
			return fmt.Errorf("%s's exp is not a number", what)
		}
		if t := unix(exp); !now.Before(t.Add(skew)) {
			return fmt.Errorf("%s expired at %s", what, t.Format(time.RFC3339))
		}
	}
	if v, ok := claims["nbf"]; ok {
		nbf, ok := jose.NumericDate(v)
		if !ok {
			return fmt.Errorf("%s's nbf is not a number", what)
		}
		if t := unix(nbf); now.Add(skew).Before(t) {
			return fmt.Errorf("%s is not valid before %s", what, t.Format(time.RFC3339))
		}
	}
	return nil
}

// TimeClaims checks a payload's exp and nbf.
func TimeClaims(claims map[string]any, now time.Time, skew time.Duration) error {
	return timeClaims(claims, now, skew, "the credential")
}

// unix reads a NumericDate, clamped to the range time.Unix can hold in nanoseconds (years
// 1678 to 2262): a larger number would otherwise wrap round and become a date in the past.
func unix(f float64) time.Time {
	const limit = math.MaxInt64 / 1e9
	switch {
	case f > limit:
		f = limit
	case f < -limit:
		f = -limit
	}
	return time.Unix(0, int64(f*1e9)).UTC()
}
