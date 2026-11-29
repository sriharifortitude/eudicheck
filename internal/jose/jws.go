package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// JWS is a JWS compact serialization, parsed but not yet verified.
type JWS struct {
	Raw       string // the three parts, as received
	Header    map[string]any
	Payload   []byte
	Signature []byte
	Alg       string
}

// ParseJWS splits and decodes a JWS compact serialization. The header must be a JSON object
// with a string alg that is not "none".
func ParseJWS(s string) (*JWS, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("a JWS has three parts separated by dots, not %d", len(parts))
	}
	hb, err := B64(parts[0])
	if err != nil {
		return nil, fmt.Errorf("JWS header: %v", err)
	}
	h, err := ParseObject(hb)
	if err != nil {
		return nil, fmt.Errorf("JWS header: %v", err)
	}
	payload, err := B64(parts[1])
	if err != nil {
		return nil, fmt.Errorf("JWS payload: %v", err)
	}
	sig, err := B64(parts[2])
	if err != nil {
		return nil, fmt.Errorf("JWS signature: %v", err)
	}
	alg, _ := h["alg"].(string)
	switch {
	case alg == "":
		return nil, errors.New("the JWS header has no alg")
	case strings.EqualFold(alg, "none"):
		return nil, errors.New(`the JWS is unsigned (alg "none")`)
	}
	if crit, ok := h["crit"]; ok {
		return nil, fmt.Errorf("the JWS header lists critical parameters %v, which eudicheck does not process", crit)
	}
	return &JWS{Raw: s, Header: h, Payload: payload, Signature: sig, Alg: alg}, nil
}

// SigningInput is what the signature covers: the first two parts and the dot between them.
func (j *JWS) SigningInput() []byte {
	return []byte(j.Raw[:strings.LastIndexByte(j.Raw, '.')])
}

// Algorithms eudicheck verifies. ES* need the matching NIST curve, EdDSA and Ed25519 an
// Ed25519 key, RS* and PS* an RSA key of at least 2048 bits.
var Algorithms = []string{"ES256", "ES384", "ES512", "EdDSA", "Ed25519", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}

// Verify checks the signature with key, which must be of the type alg is defined for.
func (j *JWS) Verify(key crypto.PublicKey) error {
	return VerifySignature(j.Alg, key, j.SigningInput(), j.Signature)
}

// VerifySignature checks a JOSE signature over data.
func VerifySignature(alg string, key crypto.PublicKey, data, sig []byte) error {
	switch alg {
	case "ES256", "ES384", "ES512":
		curve, h := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg],
			map[string]crypto.Hash{"ES256": crypto.SHA256, "ES384": crypto.SHA384, "ES512": crypto.SHA512}[alg]
		k, ok := key.(*ecdsa.PublicKey)
		if !ok || k.Curve != curve {
			return fmt.Errorf("%s needs a key on %s", alg, curve.Params().Name)
		}
		return VerifyECDSA(k, h, data, sig)
	case "EdDSA", "Ed25519":
		k, ok := key.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("%s needs an Ed25519 key", alg)
		}
		if !ed25519.Verify(k, data, sig) {
			return errors.New("the signature does not verify")
		}
		return nil
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		k, ok := key.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s needs an RSA key", alg)
		}
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("the RSA key has %d bits; at least 2048 are needed", k.N.BitLen())
		}
		h := map[byte]crypto.Hash{'2': crypto.SHA256, '3': crypto.SHA384, '5': crypto.SHA512}[alg[2]]
		digest := hash(h, data)
		var err error
		if alg[0] == 'R' {
			err = rsa.VerifyPKCS1v15(k, h, digest, sig)
		} else {
			err = rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		if err != nil {
			return errors.New("the signature does not verify")
		}
		return nil
	}
	return fmt.Errorf("the signature algorithm %q is not one eudicheck accepts (%s)", alg, strings.Join(Algorithms, ", "))
}

// VerifyECDSA checks a signature in the form JOSE and COSE use: r and s, each as long as the
// curve's order, one after the other.
func VerifyECDSA(k *ecdsa.PublicKey, h crypto.Hash, data, sig []byte) error {
	size := (k.Curve.Params().BitSize + 7) / 8
	if len(sig) != 2*size {
		return fmt.Errorf("an ECDSA signature on %s is %d bytes, not %d", k.Curve.Params().Name, 2*size, len(sig))
	}
	r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
	if !ecdsa.Verify(k, hash(h, data), r, s) {
		return errors.New("the signature does not verify")
	}
	return nil
}

func hash(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA256:
		d := sha256.Sum256(data)
		return d[:]
	case crypto.SHA384:
		d := sha512.Sum384(data)
		return d[:]
	}
	d := sha512.Sum512(data)
	return d[:]
}
