# 3. Choices where the specifications leave room

The specifications leave some decisions to the verifier. This records each one and what
eudicheck does.

| Case | Rule | What eudicheck does |
|---|---|---|
| `typ` `vc+sd-jwt` | Draft 27 requires `dc+sd-jwt`; drafts before 06 used `vc+sd-jwt`. The EUDI development PID of December 2024 (testdata/eudi) still does. | Refused, unless `--legacy-typ` is given; then accepted with a warning. |
| `_sd_alg` | RFC 9901 requires `sha-256` support and allows any registered hash. | sha-256, sha-384, sha-512, sha3-256, sha3-384 and sha3-512. The EUDI development PID uses sha3-256. |
| COSE algorithms -7, -35, -36, -8 | ISO/IEC 18013-5 uses ES256 (-7). RFC 9864 (October 2025) deprecates these polymorphic identifiers in favour of ESP256 (-9) and the like. | Both are accepted, each held to its curve; a deprecated one gives a warning. |
| ECDSA high-s signatures | JOSE and COSE do not require low-s. | Accepted. A test records that (r, n-s) verifies, so a change to this is deliberate. |
| `iss` with an `x5c` chain | Draft 27 Section 2.5: `iss` is not authenticated by the chain; a verifier MAY reject one the certificate does not vouch for. | Accepted, with a warning when no subject alternative name of the end-entity certificate matches it (a URI, or the host of an HTTPS `iss`). |
| Document signer EKU | ISO/IEC 18013-5 Annex B gives document signer certificates the EKU 1.0.18013.5.1.2. | A missing EKU gives a warning, not a refusal: eudicheck has not seen the PID-specific profiles' requirements. |
| `random` shorter than 16 bytes | ISO/IEC 18013-5 asks for at least 16 bytes in each IssuerSignedItem. | A warning. |
| Empty Disclosures (`~~`) | RFC 9901's ABNF has no empty Disclosure. | Refused. |
| Decoy digests repeated | RFC 9901: "The same digest value MUST NOT appear more than once", with no exception for decoys. | Refused. |
| Integers past 2^63 in NumericDates | RFC 7519 does not bound them. | Clamped to the year 2262, so that a huge `exp` cannot wrap round into the past. |
| KB-JWT age | RFC 9901 leaves "an acceptable window" to the verifier. | `iat` at most 5 minutes old and 1 minute ahead (`--kb-max-age`, `--skew`). |
