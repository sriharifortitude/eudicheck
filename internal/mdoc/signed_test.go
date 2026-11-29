package mdoc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
)

func TestDeviceSignature(t *testing.T) {
	b := newBuilder(t)
	docs, err := Verify(b.build(), b.options())
	if err != nil {
		t.Fatal(err)
	}
	d := docs[0]
	if d.DeviceAuth != "signature" || len(d.Elements["eu.europa.ec.eudi.pid.1"]) != 3 || len(d.Warnings) != 1 {
		t.Errorf("%s %v %v", d.DeviceAuth, d.Elements, d.Warnings)
	}
	// The one warning is for ES256 (-7), which RFC 9864 deprecates.
	if !strings.Contains(d.Warnings[0], "RFC 9864") {
		t.Errorf("warnings: %v", d.Warnings)
	}
	if bd := d.Elements["eu.europa.ec.eudi.pid.1"]["birth_date"]; bd.Tag != 1004 || bd.Inner.Text != "1984-01-26" {
		t.Errorf("birth_date: %v", bd)
	}
}

func TestEd25519DeviceKey(t *testing.T) {
	b := newBuilder(t)
	_, b.device, _ = ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(b.build(), b.options()); err != nil {
		t.Fatal(err)
	}
}

func TestIntermediate(t *testing.T) {
	b := newBuilder(t)
	midKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mid := cert(t, "test intermediate", &midKey.PublicKey, b.iaca, b.iacaKey, true, nil, now.AddDate(-2, 0, 0), now.AddDate(2, 0, 0))
	ds := cert(t, "test DS", &b.dsKey.PublicKey, mid, midKey, false, []asn1.ObjectIdentifier{OIDDocumentSigner}, now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0))
	b.chain = [][]byte{ds.Raw, mid.Raw}
	docs, err := Verify(b.build(), b.options())
	if err != nil {
		t.Fatal(err)
	}
	if len(docs[0].Chain) != 3 {
		t.Errorf("chain of %d", len(docs[0].Chain))
	}
}

func TestRefusals(t *testing.T) {
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, c := range map[string]struct {
		change func(*builder)
		opt    func(*builder, Options) Options
		err    string
	}{
		"the MSO for another docType":  {func(b *builder) { b.msoDocType = "org.iso.18013.5.1.mDL" }, nil, "docType"},
		"a digest that does not match": {func(b *builder) { b.digests[1][0] ^= 1 }, nil, `"given_name" does not match`},
		"an element with no digest":    {func(b *builder) { delete(b.digests, 2) }, nil, "no digest 2"},
		"a digestID used twice": {func(b *builder) {
			// A second item with digestID 1; the MSO keeps given_name's digest for it.
			kept := b.digests[1]
			b.add(1, "nationality", cbor.EncodeText("DE"))
			b.digests[1] = kept
		}, nil, "digestID 1 is used twice"},
		"an element disclosed twice": {func(b *builder) { b.add(7, "given_name", cbor.EncodeText("Max")) }, nil, `"given_name" is disclosed twice`},
		"MD5":                        {func(b *builder) { b.digestAlg = "MD5" }, nil, `"MD5"`},
		"expired":                    {func(b *builder) { b.validUntil = now.Add(-time.Hour) }, nil, "expired"},
		"not yet valid":              {func(b *builder) { b.validFrom = now.Add(time.Hour) }, nil, "not valid before"},
		"valid until before from": {func(b *builder) {
			b.validFrom, b.validUntil = now.Add(-time.Hour), now.Add(-2*time.Hour)
		}, nil, "valid until before"},
		"signed after the DS certificate expired": {func(b *builder) { b.signed = now.AddDate(2, 0, 0) }, nil, "outside the document signer"},
		"signed by another key":                   {func(b *builder) { b.dsKey = other }, nil, "issuer's signature"},
		"the device signing with another key":     {func(b *builder) { b.msoDevice = &other.PublicKey }, nil, "device's signature"},
		"another session transcript": {nil, func(b *builder, o Options) Options {
			o.SessionTranscript = cbor.EncodeArray(cbor.Null, cbor.Null, cbor.Null)
			return o
		}, "device's signature"},
		"the algorithm unprotected": {func(b *builder) { b.algInHeader = false }, nil, "unprotected"},
		"an unknown CA":             {nil, func(b *builder, o Options) Options { o.Roots = x509.NewCertPool(); return o }, "certificate"},
		"a device-signed element with no authorization": {func(b *builder) {
			b.deviceNS = cbor.EncodeMap(cbor.EncodeText("eu.europa.ec.eudi.pid.1"), cbor.EncodeMap(cbor.EncodeText("given_name"), cbor.EncodeText("Max")))
		}, nil, "not authorized"},
	} {
		b := newBuilder(t)
		if c.change != nil {
			c.change(b)
		}
		o := b.options()
		if c.opt != nil {
			o = c.opt(b, o)
		}
		_, err := Verify(b.build(), o)
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}

func TestAuthorizedDeviceElements(t *testing.T) {
	for name, auth := range map[string][]byte{
		"the namespace": cbor.EncodeMap(cbor.EncodeText("nameSpaces"), cbor.EncodeArray(cbor.EncodeText("eu.europa.ec.eudi.pid.1"))),
		"the element": cbor.EncodeMap(cbor.EncodeText("dataElements"), cbor.EncodeMap(
			cbor.EncodeText("eu.europa.ec.eudi.pid.1"), cbor.EncodeArray(cbor.EncodeText("given_name")))),
	} {
		b := newBuilder(t)
		b.keyAuth = auth
		b.deviceNS = cbor.EncodeMap(cbor.EncodeText("eu.europa.ec.eudi.pid.1"), cbor.EncodeMap(cbor.EncodeText("given_name"), cbor.EncodeText("Max")))
		if _, err := Verify(b.build(), b.options()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDocumentSignerEKU(t *testing.T) {
	b := newBuilder(t)
	ds := cert(t, "test DS without EKU", &b.dsKey.PublicKey, b.iaca, b.iacaKey, false, nil, now.AddDate(-1, 0, 0), now.AddDate(1, 0, 0))
	b.chain = [][]byte{ds.Raw}
	docs, err := Verify(b.build(), b.options())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range docs[0].Warnings {
		found = found || strings.Contains(w, "1.0.18013.5.1.2")
	}
	if !found {
		t.Errorf("no warning: %v", docs[0].Warnings)
	}
}
