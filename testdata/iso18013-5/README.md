# ISO/IEC 18013-5 Annex D

`annex-d.json` holds the worked example of ISO/IEC 18013-5:2021 Annex D, as hex: the
device engagement and request, the device response (an mDL whose device authenticates
with a MAC), the session transcript, the document signer and reader certificates, and the
ephemeral and static keys.

The standard is not freely available. These values are the `ISO_18013_5_ANNEX_D_*`
constants of Multipaz (openwallet-foundation/multipaz, Apache-2.0),
`multipaz/src/commonTest/kotlin/org/multipaz/mdoc/TestVectors.kt` at commit
d1a74c403bcd512f545c536070b1db57bfafa351, extracted by `scripts/extract_annex_d.py`.

The IACA certificate that issued the document signer certificate ("utopia iaca") is not
among them.
