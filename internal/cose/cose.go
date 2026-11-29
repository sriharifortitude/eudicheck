// Package cose verifies the COSE structures of ISO/IEC 18013-5: COSE_Sign1 (RFC 9052
// Section 4.2) for the issuer's and the device's signatures, COSE_Mac0 (Section 6.2) for the
// device's MAC, and COSE_Key (Section 7) for the device key.
package cose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
	"github.com/sriharifortitude/eudicheck/internal/jose"
)

// Header labels (RFC 9052 Section 3.1, RFC 9360 Section 2).
const (
	labelAlg     = 1
	labelCrit    = 2
	labelX5Chain = 33
)

// Alg is a signature algorithm, as COSE numbers it.
type Alg struct {
	ID         int64
	Name       string
	Curve      elliptic.Curve // nil for EdDSA
	Hash       crypto.Hash
	Deprecated bool // polymorphic identifiers RFC 9864 deprecates (the curve is not fixed by them)
}

// Algorithms eudicheck verifies. ES256 (-7) is the one ISO/IEC 18013-5 names; RFC 9864 has
// since deprecated it for the fully specified ESP256 (-9). Both are accepted, and both are
// held to their curve.
var Algorithms = map[int64]Alg{
	-7:  {-7, "ES256", elliptic.P256(), crypto.SHA256, true},
	-35: {-35, "ES384", elliptic.P384(), crypto.SHA384, true},
	-36: {-36, "ES512", elliptic.P521(), crypto.SHA512, true},
	-9:  {-9, "ESP256", elliptic.P256(), crypto.SHA256, false},
	-51: {-51, "ESP384", elliptic.P384(), crypto.SHA384, false},
	-52: {-52, "ESP512", elliptic.P521(), crypto.SHA512, false},
	-8:  {-8, "EdDSA", nil, 0, true},
	-19: {-19, "Ed25519", nil, 0, false},
}

// HMAC256 is HMAC with SHA-256, the MAC ISO/IEC 18013-5 uses for DeviceMac.
const HMAC256 = 5

// Message is a COSE_Sign1 or COSE_Mac0, parsed.
type Message struct {
	Protected   []byte // the protected header as received: a byte string's content
	Header      *cbor.Item
	Unprotected *cbor.Item
	Payload     []byte // nil for a detached payload
	Tag         []byte // the signature or the MAC
	AlgID       int64
}

// Parse reads [protected, unprotected, payload, signature-or-tag], with or without its COSE
// tag (18 for Sign1, 17 for Mac0). The algorithm must be in the protected header.
func Parse(it *cbor.Item, coseTag uint64) (*Message, error) {
	if it.Major == cbor.Tag {
		if it.Tag != coseTag {
			return nil, fmt.Errorf("tagged %d, not %d", it.Tag, coseTag)
		}
		it = it.Inner
	}
	if it.Major != cbor.Array || len(it.Array) != 4 {
		return nil, errors.New("not an array of four items")
	}
	prot, unprot, payload, tag := it.Array[0], it.Array[1], it.Array[2], it.Array[3]
	if !prot.IsBytes() || unprot.Major != cbor.Map || !tag.IsBytes() || (!payload.IsBytes() && !payload.IsNull()) {
		return nil, errors.New("the items are not a protected header, an unprotected header, a payload and a signature")
	}
	m := &Message{Protected: prot.Bytes, Unprotected: unprot, Tag: tag.Bytes}
	if payload.IsBytes() {
		m.Payload = payload.Bytes
	}
	if len(prot.Bytes) > 0 {
		h, err := cbor.Decode(prot.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the protected header: %v", err)
		}
		if h.Major != cbor.Map {
			return nil, errors.New("the protected header is not a map")
		}
		m.Header = h
	}
	if m.Header.GetInt(labelCrit) != nil {
		return nil, errors.New("the protected header lists critical parameters, which eudicheck does not process")
	}
	alg, ok := m.Header.GetInt(labelAlg).Int()
	if !ok {
		if unprot.GetInt(labelAlg) != nil {
			return nil, errors.New("the algorithm is in the unprotected header; it must be protected")
		}
		return nil, errors.New("the protected header has no algorithm")
	}
	m.AlgID = alg
	return m, nil
}

// X5Chain returns the certificates of an x5chain header (RFC 9360), leaf first. ISO/IEC
// 18013-5 puts it in the unprotected header; it is read from either.
func (m *Message) X5Chain() ([]*x509.Certificate, error) {
	h := m.Header.GetInt(labelX5Chain)
	if h == nil {
		h = m.Unprotected.GetInt(labelX5Chain)
	}
	if h == nil {
		return nil, errors.New("no x5chain header")
	}
	var ders [][]byte
	switch {
	case h.IsBytes():
		ders = [][]byte{h.Bytes}
	case h.Major == cbor.Array && len(h.Array) > 0:
		for _, c := range h.Array {
			if !c.IsBytes() {
				return nil, errors.New("x5chain holds something other than certificates")
			}
			ders = append(ders, c.Bytes)
		}
	default:
		return nil, errors.New("x5chain is not a certificate or an array of them")
	}
	var out []*x509.Certificate
	for i, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("x5chain certificate %d: %v", i+1, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// toBeSigned is Sig_structure (RFC 9052 Section 4.4) for COSE_Sign1, or MAC_structure
// (Section 6.3) for COSE_Mac0, with no external AAD.
func (m *Message) toBeSigned(context string, payload []byte) []byte {
	return cbor.EncodeArray(cbor.EncodeText(context), cbor.EncodeBytes(m.Protected), cbor.EncodeBytes(nil), cbor.EncodeBytes(payload))
}

// VerifySign1 checks a COSE_Sign1's signature with key. A detached payload is given as
// detached; an attached one must not be.
func (m *Message) VerifySign1(key crypto.PublicKey, detached []byte) (Alg, error) {
	alg, ok := Algorithms[m.AlgID]
	if !ok {
		return Alg{}, fmt.Errorf("the signature algorithm %d is not one eudicheck accepts", m.AlgID)
	}
	payload := m.Payload
	if detached != nil {
		if payload != nil {
			return alg, errors.New("the payload is attached, where it should be detached")
		}
		payload = detached
	}
	if payload == nil {
		return alg, errors.New("no payload")
	}
	data := m.toBeSigned("Signature1", payload)
	if alg.Curve == nil {
		k, ok := key.(ed25519.PublicKey)
		if !ok {
			return alg, fmt.Errorf("%s needs an Ed25519 key", alg.Name)
		}
		if !ed25519.Verify(k, data, m.Tag) {
			return alg, errors.New("the signature does not verify")
		}
		return alg, nil
	}
	k, ok := key.(*ecdsa.PublicKey)
	if !ok || k.Curve != alg.Curve {
		return alg, fmt.Errorf("%s needs a key on %s", alg.Name, alg.Curve.Params().Name)
	}
	return alg, jose.VerifyECDSA(k, alg.Hash, data, m.Tag)
}

// VerifyMac0 checks a COSE_Mac0's tag (HMAC 256/256) with key, over a detached payload.
func (m *Message) VerifyMac0(key, detached []byte) error {
	if m.AlgID != HMAC256 {
		return fmt.Errorf("the MAC algorithm %d is not HMAC 256/256 (5)", m.AlgID)
	}
	if m.Payload != nil {
		return errors.New("the payload is attached, where it should be detached")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(m.toBeSigned("MAC0", detached))
	if !hmac.Equal(mac.Sum(nil), m.Tag) {
		return errors.New("the MAC does not verify")
	}
	return nil
}

// Key reads a public COSE_Key: EC2 on P-256, P-384 or P-521 (kty 2, crv 1 to 3), or OKP
// Ed25519 (kty 1, crv 6). A key with its private part (d, label -4) is refused.
func Key(it *cbor.Item) (crypto.PublicKey, error) {
	if it == nil || it.Major != cbor.Map {
		return nil, errors.New("the COSE_Key is not a map")
	}
	if it.GetInt(-4) != nil {
		return nil, errors.New("the COSE_Key holds a private key")
	}
	kty, _ := it.GetInt(1).Int()
	crv, _ := it.GetInt(-1).Int()
	x := it.GetInt(-2)
	switch kty {
	case 2:
		curve, ok := map[int64]elliptic.Curve{1: elliptic.P256(), 2: elliptic.P384(), 3: elliptic.P521()}[crv]
		if !ok {
			return nil, fmt.Errorf("the EC2 key's curve %d is not P-256, P-384 or P-521", crv)
		}
		y := it.GetInt(-3)
		if !x.IsBytes() || !y.IsBytes() {
			// A compressed point (y a boolean) is allowed by RFC 9053 but not used by mdocs.
			return nil, errors.New("the EC2 key's x and y are not byte strings")
		}
		return jose.ECPoint(curve, x.Bytes, y.Bytes)
	case 1:
		if crv != 6 {
			return nil, fmt.Errorf("the OKP key's curve %d is not Ed25519 (6)", crv)
		}
		if !x.IsBytes() || len(x.Bytes) != ed25519.PublicKeySize {
			return nil, errors.New("the Ed25519 key is not 32 bytes")
		}
		return ed25519.PublicKey(x.Bytes), nil
	}
	return nil, fmt.Errorf("the COSE_Key type %d is not EC2 (2) or OKP (1)", kty)
}
