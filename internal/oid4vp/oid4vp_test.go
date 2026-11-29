package oid4vp

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The examples of OpenID4VP 1.0 Appendix B.2.6.1 and B.2.6.2 (testdata/oid4vp/handover.json).
func TestTranscripts(t *testing.T) {
	data, err := os.ReadFile("../../testdata/oid4vp/handover.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Thumbprint string `json:"jwk_thumbprint"`
		Redirect   struct {
			ClientID, Nonce, ResponseURI string
			Transcript                   string `json:"session_transcript"`
		} `json:"redirect"`
		DCAPI struct {
			Origin, Nonce string
			Transcript    string `json:"session_transcript"`
		} `json:"dc_api"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	// encoding/json matches the fields case-insensitively except for the underscores.
	var raw map[string]map[string]any
	json.Unmarshal(data, &raw)
	v.Redirect.ClientID, v.Redirect.ResponseURI = raw["redirect"]["client_id"].(string), raw["redirect"]["response_uri"].(string)
	tp, _ := hex.DecodeString(v.Thumbprint)

	if got := hex.EncodeToString(Redirect(v.Redirect.ClientID, v.Redirect.Nonce, tp, v.Redirect.ResponseURI)); got != v.Redirect.Transcript {
		t.Errorf("redirect:\n got %s\nwant %s", got, v.Redirect.Transcript)
	}
	if got := hex.EncodeToString(DCAPI(v.DCAPI.Origin, v.DCAPI.Nonce, tp)); got != v.DCAPI.Transcript {
		t.Errorf("DC API:\n got %s\nwant %s", got, v.DCAPI.Transcript)
	}
	// Without encryption the thumbprint is null, and the transcript changes.
	if hex.EncodeToString(DCAPI(v.DCAPI.Origin, v.DCAPI.Nonce, nil)) == v.DCAPI.Transcript {
		t.Error("the thumbprint made no difference")
	}
}
