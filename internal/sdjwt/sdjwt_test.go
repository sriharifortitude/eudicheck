package sdjwt

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/jose"
)

type example struct {
	Section   string         `json:"section"`
	SDJWT     string         `json:"sdjwt"`
	KB        map[string]any `json:"kb"`
	Processed map[string]any `json:"processed"`
}

func examples(t *testing.T, file string) []example {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []example
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The key RFC 9901 Appendix A.5 gives for the Issuer of every example; the SD-JWT VC draft
// uses it too (its Figure 14, kid doc-signer-05-25-2022).
var issuerJWK = map[string]any{
	"kty": "EC", "crv": "P-256",
	"x": "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
	"y": "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8",
}

// normal turns JSON numbers into float64 so that two decoded documents compare equal.
func normal(v any) any {
	b, _ := json.Marshal(v)
	var out any
	json.Unmarshal(b, &out)
	return out
}

func TestExamples(t *testing.T) {
	key, err := jose.ParseJWK(issuerJWK)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, file := range []string{"../../testdata/rfc9901/examples.json", "../../testdata/sd-jwt-vc/examples.json"} {
		for _, e := range examples(t, file) {
			n++
			s, err := Parse(e.SDJWT)
			if err != nil {
				t.Errorf("%s %s: %v", file, e.Section, err)
				continue
			}
			if err := s.IssuerJWT.Verify(key); err != nil {
				t.Errorf("%s %s: issuer signature: %v", file, e.Section, err)
				continue
			}
			p, err := s.Process()
			if err != nil {
				t.Errorf("%s %s: %v", file, e.Section, err)
				continue
			}
			if e.Processed != nil && !reflect.DeepEqual(normal(p.Payload), normal(e.Processed)) {
				got, _ := json.MarshalIndent(normal(p.Payload), "", " ")
				t.Errorf("%s %s: processed payload differs:\n%s", file, e.Section, got)
			}
			if s.KB == nil {
				continue
			}
			kb, _ := jose.ParseObject(s.KB.Payload)
			iat, _ := jose.NumericDate(kb["iat"])
			pol := KBPolicy{Nonce: kb["nonce"].(string), Aud: kb["aud"].(string), Now: time.Unix(int64(iat), 0), MaxAge: 5 * time.Minute, Skew: time.Minute}
			if err := s.VerifyKB(p, pol); err != nil {
				t.Errorf("%s %s: key binding: %v", file, e.Section, err)
			}
		}
	}
	if n != 13 {
		t.Errorf("%d examples", n)
	}
}
