# 2. The verifier decides what to trust, and eudicheck fetches nothing

## Context

A credential carries the material for its own verification:
- an `x5c` chain or an `x5chain` header;
- an HTTPS `iss` whose JWT VC Issuer Metadata lists keys;
- a `status` claim pointing at a status list.

All of it can be made by whoever made the credential. SD-JWT VC draft 27 Section 2.5 is
explicit that "a certificate in the x5c header parameter is not a trust anchor merely
because it is included there". Its Section 7.1 warns that fetching what a credential points
to is a server-side request forgery risk. Fetching a status list or metadata also tells
the issuer, or anyone watching, that this credential was just presented, and where.

Holder binding has the same shape. RFC 9901 Section 7.3 says whether Key Binding is checked
"MUST NOT be based on whether or not a Key Binding JWT is provided".

## Decision

- **Issuer keys.** They come only from what the verifier gives: trust anchors (`--trust`)
  that an `x5c` or `x5chain` must chain to, or keys (`--issuer-key`: a JWK, a JWK Set, or a
  JWT VC Issuer Metadata document the verifier fetched by its own means). With neither,
  verification fails and says what is missing.
- **Holder binding.** Key Binding for SD-JWT VCs, and device authentication for mdocs, are
  required by default. Skipping them takes `--no-key-binding`, and the output then says the
  holder was not checked.
- **Nothing is fetched.**
  - Status lists are not fetched. A credential with a `status` claim is accepted, with a
    warning that its status was not checked.
  - Type Metadata (`vct` resolution) is not fetched or processed.
  - JWT VC Issuer Metadata is read from a file.

## Consequences

eudicheck can run where it has no network, and it never contacts anyone a credential names.
A verifier that needs revocation status has to check it separately. The warning is there
so that this is not forgotten.
