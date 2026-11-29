package mdoc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
)

// A test issuer of mdocs: an IACA, optionally an intermediate, a document signer, and what
// it signs. Each field can be changed before build to make one thing wrong.
type builder struct {
	t           *testing.T
	iaca        *x509.Certificate
	iacaKey     *ecdsa.PrivateKey
	chain       [][]byte // x5chain, leaf first
	dsKey       *ecdsa.PrivateKey
	device      crypto.Signer
	msoDevice   crypto.PublicKey // the device key the MSO holds, if not device's
	docType     string
	msoDocType  string
	digestAlg   string
	signed      time.Time
	validFrom   time.Time
	validUntil  time.Time
	items       [][]byte // IssuerSignedItemBytes as encoded
	digests     map[uint64][]byte
	deviceNS    []byte // DeviceNameSpaces, encoded
	keyAuth     []byte // keyAuthorizations, encoded, or nil
	transcript  []byte
	algInHeader bool // put alg in the protected header (as it must be)
}

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func cert(t *testing.T, cn string, pub crypto.PublicKey, parent *x509.Certificate, parentKey crypto.Signer, ca bool, eku []asn1.ObjectIdentifier, from, to time.Time) *x509.Certificate {
	t.Helper()
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: cn, Country: []string{"UT"}},
		NotBefore: from, NotAfter: to, BasicConstraintsValid: true, IsCA: ca,
		UnknownExtKeyUsage: eku,
	}
	if ca {
		tpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	if parent == nil {
		parent = tpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func newBuilder(t *testing.T) *builder {
	iacaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	device, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	iaca := cert(t, "test IACA", &iacaKey.PublicKey, nil, iacaKey, true, nil, now.AddDate(-5, 0, 0), now.AddDate(5, 0, 0))
	ds := cert(t, "test DS", &dsKey.PublicKey, iaca, iacaKey, false, []asn1.ObjectIdentifier{OIDDocumentSigner}, now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0))
	b := &builder{
		t: t, iaca: iaca, iacaKey: iacaKey, chain: [][]byte{ds.Raw}, dsKey: dsKey, device: device,
		docType: "eu.europa.ec.eudi.pid.1", msoDocType: "eu.europa.ec.eudi.pid.1", digestAlg: "SHA-256",
		signed: now.AddDate(0, -1, 0), validFrom: now.AddDate(0, -1, 0), validUntil: now.AddDate(0, 11, 0),
		digests:     map[uint64][]byte{},
		deviceNS:    cbor.EncodeMap(),
		transcript:  cbor.EncodeArray(cbor.Null, cbor.Null, cbor.EncodeArray(cbor.EncodeText("test"), cbor.EncodeBytes([]byte{1, 2, 3}))),
		algInHeader: true,
	}
	b.add(0, "family_name", cbor.EncodeText("Mustermann"))
	b.add(1, "given_name", cbor.EncodeText("Erika"))
	b.add(2, "birth_date", cbor.EncodeTag(1004, cbor.EncodeText("1984-01-26")))
	return b
}

// add discloses an element, with its digest in the MSO.
func (b *builder) add(id uint64, name string, value []byte) {
	item := cbor.EncodeTag24(cbor.EncodeMap(
		cbor.EncodeText("digestID"), cbor.EncodeInt(int64(id)),
		cbor.EncodeText("random"), cbor.EncodeBytes(make([]byte, 16)),
		cbor.EncodeText("elementIdentifier"), cbor.EncodeText(name),
		cbor.EncodeText("elementValue"), value,
	))
	b.items = append(b.items, item)
	d := sha256.Sum256(item)
	b.digests[id] = d[:]
}

func tdateOf(t time.Time) []byte {
	return cbor.EncodeTag(0, cbor.EncodeText(t.UTC().Format(time.RFC3339)))
}

func coseKey(k crypto.PublicKey) []byte {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		return cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(2), cbor.EncodeInt(-1), cbor.EncodeInt(1),
			cbor.EncodeInt(-2), cbor.EncodeBytes(k.X.FillBytes(make([]byte, 32))), cbor.EncodeInt(-3), cbor.EncodeBytes(k.Y.FillBytes(make([]byte, 32))))
	case ed25519.PublicKey:
		return cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(1), cbor.EncodeInt(-1), cbor.EncodeInt(6), cbor.EncodeInt(-2), cbor.EncodeBytes(k))
	}
	panic("key type")
}

// sign1 makes a COSE_Sign1; payload nil makes it detached over detached.
func sign1(key crypto.Signer, alg int64, unprotected []byte, payload, detached []byte, algInHeader bool) []byte {
	prot := cbor.EncodeMap()
	if algInHeader {
		prot = cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(alg))
	} else {
		unprotected = cbor.EncodeMap(cbor.EncodeInt(1), cbor.EncodeInt(alg))
	}
	content := payload
	if content == nil {
		content = detached
	}
	tbs := cbor.EncodeArray(cbor.EncodeText("Signature1"), cbor.EncodeBytes(prot), cbor.EncodeBytes(nil), cbor.EncodeBytes(content))
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		d := sha256.Sum256(tbs)
		r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, tbs)
	}
	p := cbor.Null
	if payload != nil {
		p = cbor.EncodeBytes(payload)
	}
	return cbor.EncodeArray(cbor.EncodeBytes(prot), unprotected, p, cbor.EncodeBytes(sig))
}

func (b *builder) build() []byte {
	var digestMap [][]byte
	for id := uint64(0); id < 64; id++ {
		if d, ok := b.digests[id]; ok {
			digestMap = append(digestMap, cbor.EncodeInt(int64(id)), cbor.EncodeBytes(d))
		}
	}
	inMSO := b.msoDevice
	if inMSO == nil {
		inMSO = b.device.Public()
	}
	dki := [][]byte{cbor.EncodeText("deviceKey"), coseKey(inMSO)}
	if b.keyAuth != nil {
		dki = append(dki, cbor.EncodeText("keyAuthorizations"), b.keyAuth)
	}
	mso := cbor.EncodeMap(
		cbor.EncodeText("version"), cbor.EncodeText("1.0"),
		cbor.EncodeText("digestAlgorithm"), cbor.EncodeText(b.digestAlg),
		cbor.EncodeText("valueDigests"), cbor.EncodeMap(cbor.EncodeText("eu.europa.ec.eudi.pid.1"), cbor.EncodeMap(digestMap...)),
		cbor.EncodeText("deviceKeyInfo"), cbor.EncodeMap(dki...),
		cbor.EncodeText("docType"), cbor.EncodeText(b.msoDocType),
		cbor.EncodeText("validityInfo"), cbor.EncodeMap(
			cbor.EncodeText("signed"), tdateOf(b.signed),
			cbor.EncodeText("validFrom"), tdateOf(b.validFrom),
			cbor.EncodeText("validUntil"), tdateOf(b.validUntil)),
	)
	var chain []byte
	if len(b.chain) == 1 {
		chain = cbor.EncodeBytes(b.chain[0])
	} else {
		var certs [][]byte
		for _, c := range b.chain {
			certs = append(certs, cbor.EncodeBytes(c))
		}
		chain = cbor.EncodeArray(certs...)
	}
	issuerAuth := sign1(b.dsKey, -7, cbor.EncodeMap(cbor.EncodeInt(33), chain), cbor.EncodeTag24(mso), nil, b.algInHeader)
	nsBytes := cbor.EncodeTag24(b.deviceNS)
	docType := cbor.EncodeText(b.docType)
	da := cbor.EncodeTag24(cbor.EncodeArray(cbor.EncodeText("DeviceAuthentication"), b.transcript, docType, nsBytes))
	alg := int64(-7)
	if _, ok := b.device.(ed25519.PrivateKey); ok {
		alg = -19
	}
	deviceSig := sign1(b.device, alg, cbor.EncodeMap(), nil, da, true)
	doc := cbor.EncodeMap(
		cbor.EncodeText("docType"), docType,
		cbor.EncodeText("issuerSigned"), cbor.EncodeMap(
			cbor.EncodeText("nameSpaces"), cbor.EncodeMap(cbor.EncodeText("eu.europa.ec.eudi.pid.1"), cbor.EncodeArray(b.items...)),
			cbor.EncodeText("issuerAuth"), issuerAuth),
		cbor.EncodeText("deviceSigned"), cbor.EncodeMap(
			cbor.EncodeText("nameSpaces"), nsBytes,
			cbor.EncodeText("deviceAuth"), cbor.EncodeMap(cbor.EncodeText("deviceSignature"), deviceSig)),
	)
	return cbor.EncodeMap(
		cbor.EncodeText("version"), cbor.EncodeText("1.0"),
		cbor.EncodeText("documents"), cbor.EncodeArray(doc),
		cbor.EncodeText("status"), cbor.EncodeInt(0))
}

func (b *builder) options() Options {
	roots := x509.NewCertPool()
	roots.AddCert(b.iaca)
	return Options{Now: now, Roots: roots, SessionTranscript: b.transcript, Skew: time.Minute}
}
