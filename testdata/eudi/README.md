# EUDI development PID

`pid-dev.txt` is a PID (Person Identification Data) SD-JWT VC issued by the EUDI Wallet
reference implementation's development issuer, `https://dev.issuer-backend.eudiw.dev`, on
2 December 2024 (`iat` 1733142415). It is the `pid1` value of
`src/test/kotlin/eu/europa/ec/eudi/sdjwt/PidDevVerificationTest.kt` in
[eudi-lib-jvm-sdjwt-kt](https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt)
at commit 3c3c534c7cd6fa7575a4c8a21da22f12fec144c0 (Apache-2.0, European Commission). The
person in it is a test identity.

Its `x5c` holds only the signing certificate, "EUDI Remote Verifier", issued by "PID Issuer
CA - UT 01". That CA certificate is not published where it can be found: the EUDI wallet
app ships "PID Issuer CA - UT 02". The tests therefore trust the signing certificate
directly.
