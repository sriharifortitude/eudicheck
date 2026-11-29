# 1. The standard library only, with its own CBOR and COSE

## Context

Verifying an SD-JWT VC needs JOSE; verifying an mdoc needs CBOR and COSE. Go's standard
library has the cryptography (ECDSA, Ed25519, RSA, ECDH, HKDF, SHA-2 and SHA-3, X.509 path
validation) but no JOSE, CBOR or COSE. Mature libraries exist for all three.

A verifier's parsers are what an attacker talks to. Two properties matter more here than
in most code:

- **Every encoded item keeps its bytes.** ISO/IEC 18013-5 hashes each disclosed element as
  encoded (`IssuerSignedItemBytes`), and signs the device namespaces as encoded. A decoder
  that re-encodes items before hashing gets a different digest from a wallet that encoded
  them differently.
- **Anything with two readings is refused.** A map with a key twice, or a JSON object with
  a member twice, can read one way to the verifier and another to whoever acts on the
  result. RFC 8725 Section 3.4 says so for JWTs.

## Decision

eudicheck depends on nothing outside Go's standard library.

- `internal/cbor` decodes into items that keep their raw bytes. It refuses:
  - duplicate map keys, and text that is not UTF-8;
  - indefinite lengths, and simple values that are not well formed;
  - a declared length longer than the remaining input, before allocating anything.

  It encodes only the few structures a verifier builds itself: the session transcript,
  DeviceAuthentication, and COSE's `Sig_structure` and `MAC_structure`.
- `internal/cose` reads COSE_Sign1, COSE_Mac0 and COSE_Key, and only as far as ISO/IEC
  18013-5 uses them.
- `internal/jose` reads JWS compact serializations and JWKs. Its JSON reader refuses
  duplicate member names at any depth.

## Consequences

Less code to trust, and none from outside the standard library. In exchange, these are
partial implementations:
- no COSE encryption, no COSE_Sign with several signers, no compressed EC points;
- no JWS JSON serialization (RFC 9901 Section 8).

Each one names what it refuses, rather than guessing.

Indefinite-length CBOR is refused. Nothing in the test vectors uses it. A wallet that sends
it will be refused with a message saying why.
