"""Extract the ISO/IEC 18013-5 Annex D test vectors from Multipaz's TestVectors.kt.

    python3 scripts/extract_annex_d.py TestVectors.kt testdata/iso18013-5/annex-d.json

ISO/IEC 18013-5 is not freely available; its Annex D worked example (a device response with
an issuer-signed mDL and a MAC over the session transcript, the keys and certificates behind
it) is reproduced as hex constants in Multipaz (Apache-2.0), openwallet-foundation/multipaz,
multipaz/src/commonTest/kotlin/org/multipaz/mdoc/TestVectors.kt. This writes each
ISO_18013_5_ANNEX_D_* constant as lower-case hex.
"""

import json
import re
import sys


def main() -> None:
    src = open(sys.argv[1], encoding="utf-8").read()
    out = {}
    for m in re.finditer(r"const val (ISO_18013_5_ANNEX_D_\w+)\s*=\s*(\(.*?\)|\"[^\"]*\")", src, re.S):
        value = "".join(re.findall(r"\"([0-9a-fA-F]*)\"", m.group(2))).lower()
        out[m.group(1).removeprefix("ISO_18013_5_ANNEX_D_").lower()] = value
    json.dump(out, open(sys.argv[2], "w", encoding="utf-8", newline="\n"), indent=1)
    open(sys.argv[2], "a", encoding="utf-8", newline="\n").write("\n")
    for k, v in out.items():
        print(f"{k:40} {len(v) // 2:5} bytes")


if __name__ == "__main__":
    main()
