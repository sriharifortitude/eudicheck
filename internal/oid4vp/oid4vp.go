// Package oid4vp builds the SessionTranscript an mdoc signs when it is presented with
// OpenID for Verifiable Presentations 1.0 (Appendix B.2.6): over redirects, or over the
// Digital Credentials API.
package oid4vp

import (
	"crypto/sha256"

	"github.com/sriharifortitude/eudicheck/internal/cbor"
)

// Redirect is the SessionTranscript of a presentation invoked by redirects (B.2.6.1):
// [null, null, ["OpenID4VPHandover", sha-256(OpenID4VPHandoverInfo)]], with
// OpenID4VPHandoverInfo = [client_id, nonce, jwkThumbprint or null, response_uri or
// redirect_uri]. thumbprint is that of the verifier's encryption key, for an encrypted
// response, or nil.
func Redirect(clientID, nonce string, thumbprint []byte, responseURI string) []byte {
	info := cbor.EncodeArray(cbor.EncodeText(clientID), cbor.EncodeText(nonce), bytesOrNull(thumbprint), cbor.EncodeText(responseURI))
	return transcript("OpenID4VPHandover", info)
}

// DCAPI is the SessionTranscript of a presentation over the Digital Credentials API (B.2.6.2):
// the same, with OpenID4VPDCAPIHandoverInfo = [origin, nonce, jwkThumbprint or null].
func DCAPI(origin, nonce string, thumbprint []byte) []byte {
	info := cbor.EncodeArray(cbor.EncodeText(origin), cbor.EncodeText(nonce), bytesOrNull(thumbprint))
	return transcript("OpenID4VPDCAPIHandover", info)
}

func transcript(name string, info []byte) []byte {
	h := sha256.Sum256(info)
	handover := cbor.EncodeArray(cbor.EncodeText(name), cbor.EncodeBytes(h[:]))
	return cbor.EncodeArray(cbor.Null, cbor.Null, handover)
}

func bytesOrNull(b []byte) []byte {
	if b == nil {
		return cbor.Null
	}
	return cbor.EncodeBytes(b)
}
