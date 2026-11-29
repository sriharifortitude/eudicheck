package jose

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// ParseJWK reads a public JWK (RFC 7517): EC on P-256, P-384 or P-521, OKP Ed25519, or RSA.
// A JWK holding a private key is refused, since nothing here needs one and a verifier should
// not be handed one by accident.
func ParseJWK(m map[string]any) (crypto.PublicKey, error) {
	if _, ok := m["d"]; ok {
		return nil, errors.New("the JWK holds a private key")
	}
	str := func(k string) (string, error) {
		v, ok := m[k].(string)
		if !ok {
			return "", fmt.Errorf("the JWK has no %s", k)
		}
		return v, nil
	}
	b := func(k string) ([]byte, error) {
		s, err := str(k)
		if err != nil {
			return nil, err
		}
		v, err := B64(s)
		if err != nil {
			return nil, fmt.Errorf("the JWK's %s: %v", k, err)
		}
		return v, nil
	}
	kty, err := str("kty")
	if err != nil {
		return nil, err
	}
	switch kty {
	case "EC":
		crv, err := str("crv")
		if err != nil {
			return nil, err
		}
		curve, ok := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[crv]
		if !ok {
			return nil, fmt.Errorf("the JWK's curve %q is not P-256, P-384 or P-521", crv)
		}
		x, err := b("x")
		if err != nil {
			return nil, err
		}
		y, err := b("y")
		if err != nil {
			return nil, err
		}
		return ECPoint(curve, x, y)
	case "OKP":
		crv, err := str("crv")
		if err != nil {
			return nil, err
		}
		if crv != "Ed25519" {
			return nil, fmt.Errorf("the JWK's curve %q is not Ed25519", crv)
		}
		x, err := b("x")
		if err != nil {
			return nil, err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("an Ed25519 key is 32 bytes")
		}
		return ed25519.PublicKey(x), nil
	case "RSA":
		n, err := b("n")
		if err != nil {
			return nil, err
		}
		e, err := b("e")
		if err != nil {
			return nil, err
		}
		if len(e) == 0 || len(e) > 4 {
			return nil, errors.New("the RSA exponent is not 1 to 4 bytes")
		}
		ev := int(new(big.Int).SetBytes(e).Int64())
		if ev < 3 || ev%2 == 0 {
			return nil, errors.New("the RSA exponent is not an odd number of at least 3")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ev}, nil
	}
	return nil, fmt.Errorf("the JWK's key type %q is not EC, OKP or RSA", kty)
}

// ECPoint makes a public key from coordinates, refusing a point that is not on the curve.
// The coordinates must be exactly the curve's size, as RFC 7518 and RFC 9053 require.
func ECPoint(curve elliptic.Curve, x, y []byte) (*ecdsa.PublicKey, error) {
	size := (curve.Params().BitSize + 7) / 8
	if len(x) != size || len(y) != size {
		return nil, fmt.Errorf("a %s coordinate is %d bytes", curve.Params().Name, size)
	}
	// crypto/ecdh checks that the point is on the curve.
	raw := append(append([]byte{4}, x...), y...)
	var err error
	switch curve {
	case elliptic.P256():
		_, err = ecdh.P256().NewPublicKey(raw)
	case elliptic.P384():
		_, err = ecdh.P384().NewPublicKey(raw)
	default:
		_, err = ecdh.P521().NewPublicKey(raw)
	}
	if err != nil {
		return nil, errors.New("the point is not on the curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint of a public JWK: the hash of its required
// members, in lexical order, with no white space.
func Thumbprint(m map[string]any) ([]byte, error) {
	kty, _ := m["kty"].(string)
	var names []string
	switch kty {
	case "EC":
		names = []string{"crv", "kty", "x", "y"}
	case "OKP":
		names = []string{"crv", "kty", "x"}
	case "RSA":
		names = []string{"e", "kty", "n"}
	default:
		return nil, fmt.Errorf("no thumbprint for key type %q", kty)
	}
	buf := []byte{'{'}
	for i, n := range names {
		v, ok := m[n].(string)
		if !ok {
			return nil, fmt.Errorf("the JWK has no %s", n)
		}
		if i > 0 {
			buf = append(buf, ',')
		}
		k, _ := json.Marshal(n)
		val, _ := json.Marshal(v)
		buf = append(append(append(buf, k...), ':'), val...)
	}
	buf = append(buf, '}')
	d := sha256.Sum256(buf)
	return d[:], nil
}
