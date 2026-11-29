// Package mdoc verifies an ISO/IEC 18013-5 DeviceResponse: for each document, the issuer's
// signature over the Mobile Security Object and the document signer's certificate chain,
// the digests of the data elements disclosed, the validity period, and the device's
// signature or MAC over the session transcript.
//
// ISO/IEC 18013-5 is not freely available. The structures here follow its CDDL as
// reproduced in OpenID4VP 1.0 Appendix B and in open implementations, and are tested on the
// standard's Annex D worked example.
package mdoc

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"time"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
	"github.com/sriharifortitude/eudicheck/internal/cose"
)

// OIDs of ISO/IEC 18013-5 Annex B: the extended key usage of a document signer certificate.
var OIDDocumentSigner = asn1.ObjectIdentifier{1, 0, 18013, 5, 1, 2}

// Options is what verifying a response needs from the verifier.
type Options struct {
	Now   time.Time
	Roots *x509.CertPool // IACA certificates, or document signer certificates trusted directly
	// SessionTranscript is the SessionTranscript item's encoding (not wrapped in tag 24).
	SessionTranscript []byte
	// ReaderKey is the reader's ephemeral private key, needed only to check a deviceMac.
	ReaderKey *ecdh.PrivateKey
	Skew      time.Duration
	// IssuerOnly skips the device's authentication: the data is then known to be the
	// issuer's, but not to be presented by the device it was issued to.
	IssuerOnly bool
}

// Document is what was verified of one document.
type Document struct {
	DocType    string
	Signer     *x509.Certificate
	Chain      []*x509.Certificate // as verified, leaf to anchor
	Alg        cose.Alg
	Signed     time.Time
	ValidFrom  time.Time
	ValidUntil time.Time
	DeviceAuth string // "signature", "MAC", or "" if not checked
	// Elements are the issuer-signed data elements, by namespace and identifier.
	Elements map[string]map[string]*cbor.Item
	Warnings []string
}

// Verify checks every document of a DeviceResponse. It stops at the first document that
// fails, since a response is accepted or refused as a whole.
func Verify(data []byte, opt Options) ([]*Document, error) {
	resp, err := cbor.Decode(data)
	if err != nil {
		return nil, fmt.Errorf("the DeviceResponse: %v", err)
	}
	if resp.Major != cbor.Map {
		return nil, errors.New("the DeviceResponse is not a map")
	}
	if v := resp.Get("version"); !v.IsText() || v.Text != "1.0" {
		return nil, fmt.Errorf("the DeviceResponse version is %v, not \"1.0\"", v)
	}
	if st, ok := resp.Get("status").Int(); !ok || st != 0 {
		return nil, fmt.Errorf("the DeviceResponse status is %v, not 0 (OK)", resp.Get("status"))
	}
	docs := resp.Get("documents")
	if docs == nil || docs.Major != cbor.Array || len(docs.Array) == 0 {
		return nil, errors.New("the DeviceResponse has no documents")
	}
	var out []*Document
	for i, d := range docs.Array {
		doc, err := verifyDocument(d, opt)
		if err != nil {
			return nil, fmt.Errorf("document %d: %v", i+1, err)
		}
		out = append(out, doc)
	}
	return out, nil
}

func verifyDocument(d *cbor.Item, opt Options) (*Document, error) {
	docType := d.Get("docType")
	if !docType.IsText() {
		return nil, errors.New("no docType")
	}
	doc := &Document{DocType: docType.Text}
	issuerSigned := d.Get("issuerSigned")
	if issuerSigned == nil {
		return nil, errors.New("no issuerSigned")
	}
	mso, deviceKey, err := doc.issuer(issuerSigned, opt)
	if err != nil {
		return nil, err
	}
	if err := doc.elements(issuerSigned.Get("nameSpaces"), mso); err != nil {
		return nil, err
	}
	if opt.IssuerOnly {
		return doc, nil
	}
	if err := doc.device(d.Get("deviceSigned"), docType, deviceKey, mso, opt); err != nil {
		return nil, err
	}
	return doc, nil
}

// issuer verifies issuerAuth: the document signer's chain, its signature over the MSO, and
// the MSO's docType and validity.
func (doc *Document) issuer(issuerSigned *cbor.Item, opt Options) (*cbor.Item, crypto.PublicKey, error) {
	auth := issuerSigned.Get("issuerAuth")
	if auth == nil {
		return nil, nil, errors.New("no issuerAuth")
	}
	msg, err := cose.Parse(auth, 18)
	if err != nil {
		return nil, nil, fmt.Errorf("issuerAuth: %v", err)
	}
	certs, err := msg.X5Chain()
	if err != nil {
		return nil, nil, fmt.Errorf("issuerAuth: %v", err)
	}
	doc.Signer = certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	chains, err := doc.Signer.Verify(x509.VerifyOptions{
		Roots: opt.Roots, Intermediates: inter, CurrentTime: opt.Now,
		// The document signer's EKU is ISO's own, which crypto/x509 does not know; it is
		// checked below.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("the document signer certificate (%s): %v", doc.Signer.Subject, err)
	}
	doc.Chain = chains[0]
	if !hasEKU(doc.Signer, OIDDocumentSigner) {
		doc.Warnings = append(doc.Warnings, "the document signer certificate does not have the extended key usage 1.0.18013.5.1.2 (mdoc document signer)")
	}
	if msg.Payload == nil {
		return nil, nil, errors.New("issuerAuth has no payload (the MSO)")
	}
	alg, err := msg.VerifySign1(doc.Signer.PublicKey, nil)
	doc.Alg = alg
	if err != nil {
		return nil, nil, fmt.Errorf("the issuer's signature: %v", err)
	}
	if alg.Deprecated {
		doc.Warnings = append(doc.Warnings, fmt.Sprintf("issuerAuth uses %s (%d), which RFC 9864 deprecates", alg.Name, alg.ID))
	}
	wrapped, err := cbor.Decode(msg.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("the MSO: %v", err)
	}
	mso, err := wrapped.Embedded()
	if err != nil {
		return nil, nil, fmt.Errorf("the MSO: %v", err)
	}
	if v := mso.Get("version"); !v.IsText() || v.Text != "1.0" {
		return nil, nil, fmt.Errorf("the MSO version is %v, not \"1.0\"", v)
	}
	if dt := mso.Get("docType"); !dt.IsText() || dt.Text != doc.DocType {
		return nil, nil, fmt.Errorf("the MSO is for docType %v, the document is %q", dt, doc.DocType)
	}
	vi := mso.Get("validityInfo")
	for _, f := range []struct {
		name string
		t    *time.Time
	}{{"signed", &doc.Signed}, {"validFrom", &doc.ValidFrom}, {"validUntil", &doc.ValidUntil}} {
		*f.t, err = tdate(vi.Get(f.name))
		if err != nil {
			return nil, nil, fmt.Errorf("the MSO's validityInfo.%s: %v", f.name, err)
		}
	}
	switch {
	case doc.ValidUntil.Before(doc.ValidFrom):
		return nil, nil, errors.New("the MSO is valid until before it is valid from")
	case opt.Now.Add(opt.Skew).Before(doc.ValidFrom):
		return nil, nil, fmt.Errorf("the MSO is not valid before %s", doc.ValidFrom.Format(time.RFC3339))
	case !opt.Now.Add(-opt.Skew).Before(doc.ValidUntil):
		return nil, nil, fmt.Errorf("the MSO expired at %s", doc.ValidUntil.Format(time.RFC3339))
	case doc.Signed.Before(doc.Signer.NotBefore) || doc.Signed.After(doc.Signer.NotAfter):
		return nil, nil, fmt.Errorf("the MSO was signed at %s, outside the document signer certificate's validity (%s to %s)",
			doc.Signed.Format(time.RFC3339), doc.Signer.NotBefore.Format(time.RFC3339), doc.Signer.NotAfter.Format(time.RFC3339))
	}
	dki := mso.Get("deviceKeyInfo")
	key, err := cose.Key(dki.Get("deviceKey"))
	if err != nil {
		return nil, nil, fmt.Errorf("the MSO's deviceKey: %v", err)
	}
	return mso, key, nil
}

func hasEKU(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, u := range c.UnknownExtKeyUsage {
		if u.Equal(oid) {
			return true
		}
	}
	return false
}

// tdate reads tag 0 (an RFC 3339 date-time), as the MSO's validity uses.
func tdate(it *cbor.Item) (time.Time, error) {
	if it == nil || it.Major != cbor.Tag || it.Tag != 0 || !it.Inner.IsText() {
		return time.Time{}, errors.New("not a date-time (tag 0)")
	}
	t, err := time.Parse(time.RFC3339Nano, it.Inner.Text)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not an RFC 3339 date-time", it.Inner.Text)
	}
	return t, nil
}

func digester(name string) (func() hash.Hash, error) {
	switch name {
	case "SHA-256":
		return sha256.New, nil
	case "SHA-384":
		return sha512.New384, nil
	case "SHA-512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("the MSO's digestAlgorithm %q is not SHA-256, SHA-384 or SHA-512", name)
}

// elements checks each disclosed IssuerSignedItem against the MSO's valueDigests: the
// digest is over the item's tag-24 encoding as received.
func (doc *Document) elements(nameSpaces, mso *cbor.Item) error {
	alg := mso.Get("digestAlgorithm")
	if !alg.IsText() {
		return errors.New("the MSO has no digestAlgorithm")
	}
	h, err := digester(alg.Text)
	if err != nil {
		return err
	}
	digests := mso.Get("valueDigests")
	if digests == nil || digests.Major != cbor.Map {
		return errors.New("the MSO has no valueDigests")
	}
	doc.Elements = map[string]map[string]*cbor.Item{}
	if nameSpaces == nil {
		return nil // nothing disclosed by the issuer
	}
	if nameSpaces.Major != cbor.Map {
		return errors.New("issuerSigned.nameSpaces is not a map")
	}
	for _, ns := range nameSpaces.Map {
		if !ns.Key.IsText() || ns.Value.Major != cbor.Array {
			return errors.New("issuerSigned.nameSpaces is not a map of namespaces to arrays")
		}
		name := ns.Key.Text
		nsDigests := digests.Get(name)
		if nsDigests == nil {
			return fmt.Errorf("the MSO has no digests for namespace %q", name)
		}
		seenID, out := map[uint64]bool{}, map[string]*cbor.Item{}
		for _, b := range ns.Value.Array {
			item, err := b.Embedded()
			if err != nil {
				return fmt.Errorf("namespace %q: an IssuerSignedItemBytes is %v", name, err)
			}
			id := item.Get("digestID")
			elem := item.Get("elementIdentifier")
			random := item.Get("random")
			value := item.Get("elementValue")
			if id == nil || id.Major != cbor.Uint || !elem.IsText() || !random.IsBytes() || value == nil {
				return fmt.Errorf("namespace %q: an IssuerSignedItem lacks digestID, random, elementIdentifier or elementValue", name)
			}
			if seenID[id.Uint] {
				return fmt.Errorf("namespace %q: digestID %d is used twice", name, id.Uint)
			}
			seenID[id.Uint] = true
			if _, dup := out[elem.Text]; dup {
				return fmt.Errorf("namespace %q: element %q is disclosed twice", name, elem.Text)
			}
			var want *cbor.Item
			for _, p := range nsDigests.Map {
				if p.Key.Major == cbor.Uint && p.Key.Uint == id.Uint {
					want = p.Value
				}
			}
			if !want.IsBytes() {
				return fmt.Errorf("namespace %q: the MSO has no digest %d (element %q)", name, id.Uint, elem.Text)
			}
			d := h()
			d.Write(b.Raw)
			if !hmac.Equal(d.Sum(nil), want.Bytes) {
				return fmt.Errorf("namespace %q: element %q does not match its digest in the MSO", name, elem.Text)
			}
			if len(random.Bytes) < 16 {
				doc.Warnings = append(doc.Warnings, fmt.Sprintf("element %q of %q has a random value of %d bytes; ISO/IEC 18013-5 asks for at least 16", elem.Text, name, len(random.Bytes)))
			}
			out[elem.Text] = value
		}
		doc.Elements[name] = out
	}
	return nil
}

// device checks deviceAuth over DeviceAuthenticationBytes:
// 24(bstr .cbor ["DeviceAuthentication", SessionTranscript, DocType, DeviceNameSpacesBytes]).
func (doc *Document) device(deviceSigned, docType *cbor.Item, key crypto.PublicKey, mso *cbor.Item, opt Options) error {
	if deviceSigned == nil {
		return errors.New("no deviceSigned")
	}
	if opt.SessionTranscript == nil {
		return errors.New("checking the device's authentication needs the session transcript")
	}
	nsBytes := deviceSigned.Get("nameSpaces")
	deviceNS, err := nsBytes.Embedded()
	if err != nil {
		return fmt.Errorf("deviceSigned.nameSpaces: %v", err)
	}
	if err := authorized(deviceNS, mso.Get("deviceKeyInfo").Get("keyAuthorizations")); err != nil {
		return err
	}
	if _, err := cbor.Decode(opt.SessionTranscript); err != nil {
		return fmt.Errorf("the session transcript: %v", err)
	}
	da := cbor.EncodeArray(cbor.EncodeText("DeviceAuthentication"), opt.SessionTranscript, docType.Raw, nsBytes.Raw)
	daBytes := cbor.EncodeTag24(da)
	auth := deviceSigned.Get("deviceAuth")
	if sig := auth.Get("deviceSignature"); sig != nil {
		msg, err := cose.Parse(sig, 18)
		if err != nil {
			return fmt.Errorf("deviceSignature: %v", err)
		}
		if _, err := msg.VerifySign1(key, daBytes); err != nil {
			return fmt.Errorf("the device's signature: %v", err)
		}
		doc.DeviceAuth = "signature"
		return nil
	}
	if mac := auth.Get("deviceMac"); mac != nil {
		msg, err := cose.Parse(mac, 17)
		if err != nil {
			return fmt.Errorf("deviceMac: %v", err)
		}
		if opt.ReaderKey == nil {
			return errors.New("the device authenticated with a MAC; checking it needs the reader's ephemeral private key")
		}
		emac, err := macKey(opt.ReaderKey, key, opt.SessionTranscript)
		if err != nil {
			return err
		}
		if err := msg.VerifyMac0(emac, daBytes); err != nil {
			return fmt.Errorf("the device's MAC: %v", err)
		}
		doc.DeviceAuth = "MAC"
		return nil
	}
	return errors.New("deviceAuth has neither deviceSignature nor deviceMac")
}

// macKey derives EMacKey: HKDF-SHA-256 over the ECDH secret of the reader's ephemeral key and
// the device key, salted with SHA-256 of SessionTranscriptBytes (24(bstr .cbor
// SessionTranscript)), info "EMacKey", 32 bytes.
func macKey(reader *ecdh.PrivateKey, device crypto.PublicKey, transcript []byte) ([]byte, error) {
	dk, ok := device.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("a deviceMac needs an EC device key")
	}
	pub, err := dk.ECDH()
	if err != nil {
		return nil, fmt.Errorf("the device key: %v", err)
	}
	if pub.Curve() != reader.Curve() {
		return nil, errors.New("the reader's key and the device key are on different curves")
	}
	secret, err := reader.ECDH(pub)
	if err != nil {
		return nil, err
	}
	salt := sha256.Sum256(cbor.EncodeTag24(transcript))
	return hkdf.Key(sha256.New, secret, salt[:], "EMacKey", 32)
}

// authorized checks that each device-signed element is allowed by keyAuthorizations: its
// whole namespace, or the element by name (ISO/IEC 18013-5 Section 9.1.2.4).
func authorized(deviceNS, auth *cbor.Item) error {
	if deviceNS.Major != cbor.Map {
		return errors.New("DeviceNameSpaces is not a map")
	}
	for _, ns := range deviceNS.Map {
		if ns.Value.Major != cbor.Map {
			return errors.New("DeviceNameSpaces is not a map of namespaces to maps")
		}
		whole := false
		for _, n := range auth.Get("nameSpaces").Elements() {
			whole = whole || (n.IsText() && n.Text == ns.Key.Text)
		}
		for _, e := range ns.Value.Map {
			ok := whole
			for _, n := range auth.Get("dataElements").Get(ns.Key.Text).Elements() {
				ok = ok || (n.IsText() && e.Key.IsText() && n.Text == e.Key.Text)
			}
			if !ok {
				return fmt.Errorf("the device signed element %s of %s, which its key is not authorized for", e.Key, ns.Key)
			}
		}
	}
	return nil
}
