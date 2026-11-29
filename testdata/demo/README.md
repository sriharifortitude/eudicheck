# Inputs for the README's examples

- `presentation.txt`: the SD-JWT+KB of Figure 8 of draft-ietf-oauth-sd-jwt-vc-27, and
  `jwt-vc-issuer.json`, the JWT VC Issuer Metadata of its Figure 14, whose first key signed
  it. The KB-JWT was made at 2026-11-16T10:44:04Z, for nonce 1234567890 and audience
  https://example.com/verifier.
- `annex-d-*`: the ISO/IEC 18013-5 Annex D worked example (see ../iso18013-5): the device
  response, the session transcript (SessionTranscriptBytes), the document signer
  certificate, and the reader's ephemeral private key, written as SEC 1 PEM. The response's
  validity runs from 2020-10-01 to 2021-10-01. The IACA certificate that issued the document
  signer certificate is not published, so the examples trust the document signer directly.

These keys are the published example keys; nothing here is secret.
