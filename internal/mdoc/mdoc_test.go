package mdoc

import (
	"crypto/ecdh"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
)

// annexD reads the ISO/IEC 18013-5 Annex D vectors (testdata/iso18013-5, from Multipaz).
func annexD(t *testing.T) map[string][]byte {
	t.Helper()
	data, err := os.ReadFile("../../testdata/iso18013-5/annex-d.json")
	if err != nil {
		t.Fatal(err)
	}
	var hexes map[string]string
	json.Unmarshal(data, &hexes)
	out := map[string][]byte{}
	for k, v := range hexes {
		b, err := hex.DecodeString(v)
		if err != nil {
			t.Fatal(k, err)
		}
		out[k] = b
	}
	return out
}

// annexDOptions trusts the document signer certificate directly: the IACA certificate that
// issued it is not among the published vectors.
func annexDOptions(t *testing.T, v map[string][]byte) Options {
	t.Helper()
	ds, err := x509.ParseCertificate(v["ds_cert"])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ds)
	st, err := cbor.Decode(v["session_transcript_bytes"])
	if err != nil {
		t.Fatal(err)
	}
	inner, err := st.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	reader, err := ecdh.P256().NewPrivateKey(v["ephemeral_reader_key_d"])
	if err != nil {
		t.Fatal(err)
	}
	return Options{
		Now:               time.Date(2020, 10, 15, 0, 0, 0, 0, time.UTC),
		Roots:             roots,
		SessionTranscript: inner.Raw,
		ReaderKey:         reader,
		Skew:              time.Minute,
	}
}

func TestAnnexD(t *testing.T) {
	v := annexD(t)
	docs, err := Verify(v["device_response"], annexDOptions(t, v))
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 1 {
		t.Fatalf("%d documents", len(docs))
	}
	d := docs[0]
	if d.DocType != "org.iso.18013.5.1.mDL" || d.DeviceAuth != "MAC" || d.Alg.Name != "ES256" {
		t.Errorf("%s %s %s", d.DocType, d.DeviceAuth, d.Alg.Name)
	}
	mdl := d.Elements["org.iso.18013.5.1"]
	var names []string
	for k := range mdl {
		names = append(names, k)
	}
	if len(mdl) != 6 || mdl["family_name"].Text != "Doe" || mdl["document_number"].Text != "123456789" {
		t.Errorf("elements: %v", names)
	}
	if s := d.Signed.Format(time.RFC3339); s != "2020-10-01T13:30:02Z" {
		t.Errorf("signed %s", s)
	}
}

func TestAnnexDRefusals(t *testing.T) {
	v := annexD(t)
	resp := v["device_response"]
	at := func(old string) int {
		b, _ := hex.DecodeString(old)
		i := strings.Index(string(resp), string(b))
		if i < 0 {
			t.Fatalf("%s is not in the response", old)
		}
		return i
	}
	flip := func(i int) []byte {
		b := append([]byte(nil), resp...)
		b[i] ^= 1
		return b
	}
	opt := annexDOptions(t, v)
	for name, c := range map[string]struct {
		data []byte
		opt  func(Options) Options
		err  string
	}{
		// "Doe" is the family name's value; changing it breaks its digest.
		"a changed element":       {flip(at("63446f65") + 1), nil, `"family_name" does not match its digest`},
		"after the MSO expired":   {resp, func(o Options) Options { o.Now = time.Date(2021, 11, 1, 0, 0, 0, 0, time.UTC); return o }, "expired"},
		"before the MSO is valid": {resp, func(o Options) Options { o.Now = time.Date(2020, 9, 1, 0, 0, 0, 0, time.UTC); return o }, "certificate"},
		"an untrusted signer":     {resp, func(o Options) Options { o.Roots = x509.NewCertPool(); return o }, "certificate"},
		"another transcript": {resp, func(o Options) Options {
			o.SessionTranscript = cbor.EncodeArray(cbor.Null, cbor.Null, cbor.Null)
			return o
		}, "MAC does not verify"},
		"another reader key": {resp, func(o Options) Options {
			k, _ := ecdh.P256().NewPrivateKey(v["ephemeral_device_key_d"])
			o.ReaderKey = k
			return o
		}, "MAC does not verify"},
		"no reader key":  {resp, func(o Options) Options { o.ReaderKey = nil; return o }, "reader's ephemeral private key"},
		"no transcript":  {resp, func(o Options) Options { o.SessionTranscript = nil; return o }, "session transcript"},
		"trailing bytes": {append(append([]byte(nil), resp...), 0), nil, "after the CBOR item"},
		"truncated":      {resp[:len(resp)-1], nil, "end"},
	} {
		o := opt
		if c.opt != nil {
			o = c.opt(o)
		}
		_, err := Verify(c.data, o)
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want %q", name, err, c.err)
		}
	}
}
