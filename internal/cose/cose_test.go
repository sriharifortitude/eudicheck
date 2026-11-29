package cose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
)

func protected(alg int64) []byte { return cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(alg)) }

func signP256(t *testing.T, k *ecdsa.PrivateKey, prot, payload []byte) []byte {
	tbs := cbor.EncodeArray(cbor.EncodeText("Signature1"), cbor.EncodeBytes(prot), cbor.EncodeBytes(nil), cbor.EncodeBytes(payload))
	d := sha256.Sum256(tbs)
	r, s, err := ecdsa.Sign(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

func sign1(prot, unprot, payload, sig []byte) []byte {
	p := cbor.Null
	if payload != nil {
		p = cbor.EncodeBytes(payload)
	}
	return cbor.EncodeArray(cbor.EncodeBytes(prot), unprot, p, cbor.EncodeBytes(sig))
}

func parse(t *testing.T, b []byte, tag uint64) (*Message, error) {
	t.Helper()
	it, err := cbor.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return Parse(it, tag)
}

func TestSign1(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	payload := []byte("the MSO")
	for _, alg := range []int64{-7, -9} {
		prot := protected(alg)
		msg, err := parse(t, cbor.EncodeTag(18, sign1(prot, cbor.EncodeMap(), payload, signP256(t, k, prot, payload))), 18)
		if err != nil {
			t.Fatal(err)
		}
		a, err := msg.VerifySign1(&k.PublicKey, nil)
		if err != nil {
			t.Errorf("%d: %v", alg, err)
		}
		if a.Deprecated != (alg == -7) {
			t.Errorf("%d: deprecated %v", alg, a.Deprecated)
		}
		// Detached: the signature is over a payload sent separately.
		det, _ := parse(t, sign1(prot, cbor.EncodeMap(), nil, signP256(t, k, prot, payload)), 18)
		if _, err := det.VerifySign1(&k.PublicKey, payload); err != nil {
			t.Errorf("%d detached: %v", alg, err)
		}
		if _, err := det.VerifySign1(&k.PublicKey, []byte("another")); err == nil {
			t.Errorf("%d: another detached payload verified", alg)
		}
		if _, err := msg.VerifySign1(&k.PublicKey, payload); err == nil || !strings.Contains(err.Error(), "attached") {
			t.Errorf("%d: attached given as detached: %v", alg, err)
		}
	}
}

func TestEd25519(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	for _, alg := range []int64{-8, -19} {
		prot := protected(alg)
		tbs := cbor.EncodeArray(cbor.EncodeText("Signature1"), cbor.EncodeBytes(prot), cbor.EncodeBytes(nil), cbor.EncodeBytes([]byte("x")))
		msg, _ := parse(t, sign1(prot, cbor.EncodeMap(), []byte("x"), ed25519.Sign(priv, tbs)), 18)
		if _, err := msg.VerifySign1(pub, nil); err != nil {
			t.Errorf("%d: %v", alg, err)
		}
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if _, err := msg.VerifySign1(&k.PublicKey, nil); err == nil || !strings.Contains(err.Error(), "Ed25519") {
			t.Errorf("%d with an EC key: %v", alg, err)
		}
	}
}

func TestAlgorithmAndCurve(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	payload := []byte("p")
	for name, c := range map[string]struct {
		alg int64
		key *ecdsa.PublicKey
		err string
	}{
		"ES384 with a P-256 signature": {-35, &k.PublicKey, "P-384"},
		"ES256 with a P-384 key":       {-7, &k384.PublicKey, "P-256"},
		"RS256":                        {-257, &k.PublicKey, "-257"},
		"HMAC as a signature":          {5, &k.PublicKey, "5"},
	} {
		prot := protected(c.alg)
		msg, _ := parse(t, sign1(prot, cbor.EncodeMap(), payload, signP256(t, k, prot, payload)), 18)
		if _, err := msg.VerifySign1(c.key, nil); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}

func TestParseRefusals(t *testing.T) {
	sig := make([]byte, 64)
	for name, c := range map[string]struct {
		b   []byte
		err string
	}{
		"tagged Mac0":                {cbor.EncodeTag(17, sign1(protected(-7), cbor.EncodeMap(), []byte("p"), sig)), "tagged 17"},
		"three items":                {cbor.EncodeArray(cbor.EncodeBytes(protected(-7)), cbor.EncodeMap(), cbor.EncodeBytes(nil)), "four items"},
		"a map, not an array":        {cbor.EncodeMap(), "four items"},
		"protected as a map":         {cbor.EncodeArray(protected(-7), cbor.EncodeMap(), cbor.EncodeBytes(nil), cbor.EncodeBytes(sig)), "protected header"},
		"no algorithm":               {sign1(cbor.EncodeMap(), cbor.EncodeMap(), []byte("p"), sig), "no algorithm"},
		"the algorithm unprotected":  {sign1(cbor.EncodeMap(), protected(-7), []byte("p"), sig), "unprotected"},
		"critical headers":           {sign1(cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(-7), cbor.EncodeInt(2), cbor.EncodeArray(cbor.EncodeInt(33))), cbor.EncodeMap(), []byte("p"), sig), "critical"},
		"a protected header list":    {sign1(cbor.EncodeArray(), cbor.EncodeMap(), []byte("p"), sig), "not a map"},
		"a payload that is a string": {cbor.EncodeArray(cbor.EncodeBytes(protected(-7)), cbor.EncodeMap(), cbor.EncodeText("p"), cbor.EncodeBytes(sig)), "payload"},
	} {
		if _, err := parse(t, c.b, 18); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}

func TestX5Chain(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	for name, c := range map[string]struct {
		unprot []byte
		n      int
		err    string
	}{
		"one certificate":   {cbor.EncodeMap(cbor.EncodeInt(33), cbor.EncodeBytes(der)), 1, ""},
		"an array":          {cbor.EncodeMap(cbor.EncodeInt(33), cbor.EncodeArray(cbor.EncodeBytes(der), cbor.EncodeBytes(der))), 2, ""},
		"none":              {cbor.EncodeMap(), 0, "no x5chain"},
		"an empty array":    {cbor.EncodeMap(cbor.EncodeInt(33), cbor.EncodeArray()), 0, "not a certificate"},
		"text":              {cbor.EncodeMap(cbor.EncodeInt(33), cbor.EncodeText("x")), 0, "not a certificate"},
		"not a certificate": {cbor.EncodeMap(cbor.EncodeInt(33), cbor.EncodeBytes([]byte{1, 2})), 0, "certificate 1"},
	} {
		msg, err := parse(t, sign1(protected(-7), c.unprot, []byte("p"), make([]byte, 64)), 18)
		if err != nil {
			t.Fatal(err)
		}
		certs, err := msg.X5Chain()
		switch {
		case c.err == "" && (err != nil || len(certs) != c.n):
			t.Errorf("%s: %d, %v", name, len(certs), err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}

func TestMac0(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	prot := protected(HMAC256)
	payload := []byte("DeviceAuthenticationBytes")
	mac := hmac.New(sha256.New, key)
	mac.Write(cbor.EncodeArray(cbor.EncodeText("MAC0"), cbor.EncodeBytes(prot), cbor.EncodeBytes(nil), cbor.EncodeBytes(payload)))
	tag := mac.Sum(nil)
	msg, _ := parse(t, cbor.EncodeTag(17, sign1(prot, cbor.EncodeMap(), nil, tag)), 17)
	if err := msg.VerifyMac0(key, payload); err != nil {
		t.Fatal(err)
	}
	if err := msg.VerifyMac0([]byte("another key"), payload); err == nil {
		t.Error("another key")
	}
	if err := msg.VerifyMac0(key, []byte("another payload")); err == nil {
		t.Error("another payload")
	}
	other, _ := parse(t, sign1(protected(-7), cbor.EncodeMap(), nil, tag), 17)
	if err := other.VerifyMac0(key, payload); err == nil || !strings.Contains(err.Error(), "HMAC") {
		t.Errorf("ES256 as a MAC: %v", err)
	}
	attached, _ := parse(t, sign1(prot, cbor.EncodeMap(), payload, tag), 17)
	if err := attached.VerifyMac0(key, payload); err == nil || !strings.Contains(err.Error(), "attached") {
		t.Errorf("attached: %v", err)
	}
}

func TestKey(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	x, y := k.X.FillBytes(make([]byte, 32)), k.Y.FillBytes(make([]byte, 32))
	ec := func(extra ...[]byte) *cbor.Item {
		kv := append([][]byte{cbor.EncodeInt(1), cbor.EncodeInt(2), cbor.EncodeInt(-1), cbor.EncodeInt(1), cbor.EncodeInt(-2), cbor.EncodeBytes(x), cbor.EncodeInt(-3), cbor.EncodeBytes(y)}, extra...)
		it, err := cbor.Decode(cbor.EncodeMap(kv...))
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	pub, err := Key(ec())
	if err != nil || !pub.(*ecdsa.PublicKey).Equal(&k.PublicKey) {
		t.Fatalf("%v", err)
	}
	if _, err := Key(ec(cbor.EncodeInt(-4), cbor.EncodeBytes(make([]byte, 32)))); err == nil || !strings.Contains(err.Error(), "private") {
		t.Errorf("private: %v", err)
	}
	dec := func(b []byte) *cbor.Item { it, _ := cbor.Decode(b); return it }
	for name, c := range map[string]struct {
		b   []byte
		err string
	}{
		"secp256k1":     {cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(2), cbor.EncodeInt(-1), cbor.EncodeInt(8), cbor.EncodeInt(-2), cbor.EncodeBytes(x), cbor.EncodeInt(-3), cbor.EncodeBytes(y)), "curve 8"},
		"compressed":    {cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(2), cbor.EncodeInt(-1), cbor.EncodeInt(1), cbor.EncodeInt(-2), cbor.EncodeBytes(x), cbor.EncodeInt(-3), []byte{0xf5}), "byte strings"},
		"off the curve": {cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(2), cbor.EncodeInt(-1), cbor.EncodeInt(1), cbor.EncodeInt(-2), cbor.EncodeBytes(x), cbor.EncodeInt(-3), cbor.EncodeBytes(x)), "not on the curve"},
		"X25519":        {cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(1), cbor.EncodeInt(-1), cbor.EncodeInt(4), cbor.EncodeInt(-2), cbor.EncodeBytes(x)), "curve 4"},
		"symmetric":     {cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(4), cbor.EncodeInt(-1), cbor.EncodeBytes(x)), "type 4"},
		"not a map":     {cbor.EncodeArray(), "not a map"},
	} {
		if _, err := Key(dec(c.b)); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}
