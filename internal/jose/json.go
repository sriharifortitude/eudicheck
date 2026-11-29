// Package jose reads JWS compact serializations, JWKs and JSON as the SD-JWT specifications
// need them: base64url without padding, JSON objects with no member twice, and signature
// algorithms tied to the key types they are defined for.
package jose

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// B64 decodes base64url without padding, refusing padding, other alphabets and
// non-canonical trailing bits.
func B64(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// B64Encode encodes base64url without padding.
func B64Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// MaxDepth is how deeply JSON may nest.
const MaxDepth = 64

// ParseJSON reads one JSON value. Objects become map[string]any, arrays []any, numbers
// json.Number. A member name repeated in an object is an error, as RFC 8725 Section 3.4
// advises for JWTs: two readers of the same object must not see different claims.
func ParseJSON(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, err := value(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON value")
	}
	return v, nil
}

// ParseObject reads a JSON object.
func ParseObject(data []byte) (map[string]any, error) {
	v, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("not a JSON object")
	}
	return o, nil
}

func value(d *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("JSON nested more than %d deep", MaxDepth)
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t := t.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := map[string]any{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return nil, err
				}
				name := k.(string)
				if _, dup := o[name]; dup {
					return nil, fmt.Errorf("JSON object has the member %q twice", name)
				}
				v, err := value(d, depth+1)
				if err != nil {
					return nil, err
				}
				o[name] = v
			}
			_, err := d.Token()
			return o, err
		case '[':
			a := []any{}
			for d.More() {
				v, err := value(d, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			_, err := d.Token()
			return a, err
		}
		return nil, fmt.Errorf("unexpected %v", t)
	}
	return t, nil
}

// NumericDate reads a JWT NumericDate (seconds since 1970, possibly with a fraction).
func NumericDate(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}
