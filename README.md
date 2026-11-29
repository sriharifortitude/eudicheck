# eudicheck

Verifies a credential presented from an EU Digital Identity Wallet. It handles the two
formats the EUDI Architecture and Reference Framework uses:

- an **SD-JWT VC**: RFC 9901 SD-JWT, profiled by draft-ietf-oauth-sd-jwt-vc-27;
- an **ISO/IEC 18013-5 mdoc** DeviceResponse, as returned in an OpenID4VP `vp_token`.

It checks the issuer's signature and its chain to a trust anchor you give. It checks that
every disclosed claim is one the issuer signed, and that the credential is valid at the
time. It also checks that the holder presented it to you, for this request: the Key
Binding JWT's nonce, audience and hash for an SD-JWT VC; the device's signature or MAC over
the session transcript for an mdoc. It prints the claims, or why the credential was
refused.

One binary, no dependencies outside Go's standard library, nothing fetched from the
network (ADR 2).

## Install

```
go install github.com/sriharifortitude/eudicheck/cmd/eudicheck@latest
```

## Use

The SD-JWT VC draft's example presentation (`testdata/demo`), with its issuer's metadata,
for the nonce and audience of the request it answered:

```
$ eudicheck verify --issuer-key jwt-vc-issuer.json --nonce 1234567890 --aud https://example.com/verifier --time 2026-11-16T10:45:00Z presentation.txt
eudicheck: valid SD-JWT VC
  type:           https://credentials.example.com/identity_credential
  issuer:         https://example.com/issuer (key from --issuer-key)
  valid until:    2029-09-01T23:33:20Z
  holder binding: checked
  address.country: "US"
  address.locality: "Anytown"
  address.region: "Anystate"
  address.street_address: "123 Main St"
  exp: 1883000000
  iat: 1683000000
  is_over_65: true
  iss: "https://example.com/issuer"
```

The same presentation, replayed to another verifier:

```
$ eudicheck verify --issuer-key jwt-vc-issuer.json --nonce 1234567890 --aud https://attacker.example --time 2026-11-16T10:45:00Z presentation.txt
eudicheck: refused: the Key Binding JWT's aud is "https://example.com/verifier", not this verifier's "https://attacker.example"
```

The ISO/IEC 18013-5 Annex D mDL, whose device authenticates with a MAC. Checking it needs
the session transcript and the reader's ephemeral key. The example's certificates expired
in 2021, hence `--time`:

```
$ eudicheck verify --trust annex-d-ds.pem --session-transcript annex-d-transcript.hex --reader-key annex-d-reader-key.pem --time 2020-10-15T00:00:00Z annex-d-response.hex
eudicheck: valid mdoc response, 1 document(s)
  type:           org.iso.18013.5.1.mDL
  issuer:         CN=utopia ds,C=US (key from x5chain)
  valid until:    2021-10-01T13:30:02Z
  holder binding: device MAC checked
  warning:        issuerAuth uses ES256 (-7), which RFC 9864 deprecates
  org.iso.18013.5.1
    document_number: "123456789"
    driving_privileges: [{"expiry_date":"2024-10-20","issue_date":"2018-08-09","vehicle_category_code":"A"},{"expiry_date...
    expiry_date: "2024-10-20"
    family_name: "Doe"
    issue_date: "2019-10-20"
    portrait: <1042 bytes>
```

An mdoc presented over OpenID4VP signs a session transcript built from the request. Give
the request's parameters, and eudicheck builds the transcript (OpenID4VP 1.0 Appendix
B.2.6):

- over redirects: `--client-id`, `--nonce` and `--response-uri`;
- over the Digital Credentials API: `--origin` and `--nonce`;
- if the response was encrypted, also `--enc-thumbprint`.

`--format json` prints the result as JSON. Exit status: 0 valid, 1 refused, 2 a usage
error or unreadable input. `eudicheck help` lists every flag.

## What it checks

**SD-JWT (RFC 9901 Section 7):**

- **The Issuer-signed JWT.**
  - Algorithms: ES256/384/512, EdDSA and Ed25519, RS256/384/512 and PS256/384/512. Each must
    match its key type and curve; RSA keys need at least 2048 bits.
  - `none` and unknown `crit` headers are refused.
  - JSON with a member twice is refused, at any depth.
- **The Disclosures,** with every rejection rule of Section 7.1:
  - a digest that appears twice, decoys included;
  - a Disclosure no digest refers to, or one sent twice;
  - a claim Disclosure where an array element's belongs, and the reverse;
  - a claim named `_sd` or `...`, or one that is already there;
  - `...` outside an array element, and `_sd_alg` below the top level.
- **The Key Binding JWT:** `typ` `kb+jwt`, signed with the key in `cnf`, `iat` within the
  window, `nonce`, `aud` (a single string), and `sd_hash` over the presented SD-JWT.

**SD-JWT VC (draft 27):**

- `typ` `dc+sd-jwt`, and a `vct`; `aka_vcts` well formed.
- The registered claims that MUST NOT be selectively disclosed (`iss`, `nbf`, `exp`, `cnf`,
  `vct`, `vct#integrity`, `aka_vcts`, `status`) are refused if they arrive in a Disclosure.
- `exp`, `nbf`, and an `iat` in the future.
- The Issuer's key:
  - from `x5c`, validated to a trust anchor you give (with a warning if the certificate does
    not vouch for `iss`);
  - or from keys you give: a JWK, a JWK Set, or JWT VC Issuer Metadata.

**mdoc (ISO/IEC 18013-5):**

- **The document signer certificate,** from `x5chain`: its chain to an IACA certificate you
  give, at the time of verification; its extended key usage.
- **The issuer's COSE_Sign1 over the Mobile Security Object.**
  - Algorithms: ES256/384/512, ESP256/384/512, EdDSA and Ed25519.
  - The algorithm must be in the protected header.
- **The MSO:**
  - version and `docType`;
  - validity: `validFrom` to `validUntil`, and signed while the document signer certificate
    was valid;
  - the digest of every disclosed element, over its encoding as received;
  - no digest ID or element given twice.
- **The device's authentication** over DeviceAuthenticationBytes:
  - a COSE_Sign1 with the MSO's device key;
  - or a COSE_Mac0 whose key comes from ECDH with the reader's ephemeral key and HKDF
    (EMacKey);
  - and device-signed elements only where `keyAuthorizations` allow them.

The CBOR reader refuses duplicate map keys, text that is not UTF-8, indefinite lengths and
lengths past the end of the data (ADR 1).

## What is tested

- **The specifications' own examples:**
  - all 8 SD-JWTs of RFC 9901, and all 5 of the SD-JWT VC draft, extracted from the text by
    `scripts/extract_examples.py`;
  - each verifies with the key the documents give;
  - each processes to the payload the text shows, where it shows one (8 of them);
  - all 5 Key Binding JWTs verify.
- **The ISO/IEC 18013-5 Annex D example,** as Multipaz reproduces it (the standard is not
  freely available): the issuer's signature and the element digests, and the device's MAC,
  with the session transcript and reader key given there. The IACA certificate behind it is
  not published, so the test trusts the document signer certificate directly.
- **OpenID4VP 1.0's example session transcripts,** for redirects and the Digital
  Credentials API, byte for byte, and its JWK thumbprint (with RFC 7638's own example).
- **A real PID** from the EUDI reference implementation's development issuer (December
  2024, `testdata/eudi`). It verifies, which needed sha3-256 digests, and it is refused
  with no `--legacy-typ`, since its `typ` is the pre-06 `vc+sd-jwt`.

  Its signing certificate has the extended key usage of an mdoc *reader*
  (1.0.18013.5.1.6), and its CA certificate is not published, so the test trusts the
  certificate directly.
- **Every rejection rule** above has a test that breaks it:
  - SD-JWTs and mdocs are issued by test issuers in the test code;
  - device signatures are tested with EC and Ed25519 keys, and chains with intermediates.
- **Fuzzing** of the CBOR decoder: an item's bytes always decode back to the same item.
- **Mutation testing**: `scripts/mutate.py` has 62 mutants. Each bends one verification
  rule, and all 62 are killed. The first run left 3 alive:
  - an ECDSA signature with a leading zero of `s` dropped, which reads as the same number
    and was not tested;
  - a CBOR length that fits the data but not what is left of it, also not tested;
  - a mutant that changed nothing, now replaced by one that does.

## What it does not do

- **Not compared with another implementation.** The tests use the specifications' examples
  and vectors, and test issuers written here. No independent verifier has been run on the
  same inputs.
- **No status checking.** A `status` claim gives a warning that the status list was not
  checked. Nothing is fetched: not status lists, Type Metadata, JWT VC Issuer Metadata, or
  trusted lists (ADR 2).
- **No EU trusted lists.** Trust anchors are PEM files you give. Reading the LoTL or a
  national trusted list is not done.
- **Not the whole of ISO/IEC 18013-5:**
  - no device engagement or proximity transport, only the response;
  - no reader authentication;
  - no MSO status.
- **No JWS JSON serialization** of SD-JWTs (RFC 9901 Section 8), and no confirmation method
  other than `cnf.jwk`.
- **No profile rules:** the PID and mDL rulebooks' claim requirements are not checked.

Where the specifications leave a choice to the verifier, ADR 3 says what eudicheck does.

## Specifications

| | Version |
|---|---|
| SD-JWT | RFC 9901 (November 2025) |
| SD-JWT VC | draft-ietf-oauth-sd-jwt-vc-27 (in IESG evaluation) |
| OpenID for Verifiable Presentations | 1.0 final, Appendix B |
| COSE algorithms | RFC 9052, RFC 9053, RFC 9864 |
| mdoc | ISO/IEC 18013-5:2021, through Annex D and OpenID4VP's CDDL |

## Licence

MIT. The test vectors come from their own sources, under their own terms: the IETF Trust
Legal Provisions for the RFC and draft examples, Apache-2.0 for the Multipaz and EUDI
vectors (see `testdata/*/README.md`).
