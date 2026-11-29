"""Mutation testing: each mutant bends one verification rule, and the tests must notice.

    python3 scripts/mutate.py [--only N]

Applies each mutant to the source in turn, restoring it afterwards (also on Ctrl-C), runs
`go test ./...`, and lists the mutants the tests did not kill.
"""

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    # SD-JWT processing (RFC 9901 Section 7.1).
    ("internal/sdjwt/sdjwt.go", "if p.seen[digest] {", "if false {"),
    ("internal/sdjwt/sdjwt.go", "		if !used {", "		if false && !used {"),
    ("internal/sdjwt/sdjwt.go", "if j, dup := p.byDigest[dg]; dup {", "if j, dup := p.byDigest[dg]; dup && false {"),
    ("internal/sdjwt/sdjwt.go", 'case d.Name == "_sd" || d.Name == "...":', 'case d.Name == "_sd":'),
    ("internal/sdjwt/sdjwt.go", "if _, exists := out[d.Name]; exists {", "if false {"),
    ("internal/sdjwt/sdjwt.go", "		case d.Array:\n", "		case false:\n"),
    ("internal/sdjwt/sdjwt.go", "				if !d.Array {", "				if false {"),
    ("internal/sdjwt/sdjwt.go", '	if _, ok := o["..."]; ok {', '	if _, ok := o["...x"]; ok {'),
    ("internal/sdjwt/sdjwt.go", '		if _, ok := o["_sd_alg"]; ok {', '		if _, ok := o["_sd_algx"]; ok {'),
    ("internal/sdjwt/sdjwt.go", "pv, err := p.value(d.Value, at)\n\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\tout[d.Name] = pv",
     "pv := d.Value\n\t\tout[d.Name] = pv"),
    ("internal/sdjwt/sdjwt.go", "continue // removed (step 3.d)", "out = append(out, e)\n\t\t\t\t\tcontinue"),
    ("internal/sdjwt/sdjwt.go", "	if !ok || len(o) != 1 {", "	if !ok {"),
    ("internal/sdjwt/sdjwt.go", 'case "sha-384":\n\t\treturn sha512.New384, nil', 'case "sha-384":\n\t\treturn sha256.New, nil'),
    ("internal/sdjwt/sdjwt.go", '		return Disclosure{}, errors.New("the salt is not a string")', '		salt = ""'),
    # Key Binding (Section 7.3).
    ("internal/sdjwt/kb.go", 'typ != "kb+jwt"', 'typ == "x"'),
    ("internal/sdjwt/kb.go", "case nonce != pol.Nonce:", "case false:"),
    ("internal/sdjwt/kb.go", "case aud != pol.Aud:", "case false:"),
    ("internal/sdjwt/kb.go", "if got, _ := claims[\"sd_hash\"].(string); got != want {", "if false {"),
    ("internal/sdjwt/kb.go", "case made.After(pol.Now.Add(pol.Skew)):", "case false:"),
    ("internal/sdjwt/kb.go", "case made.Before(pol.Now.Add(-pol.MaxAge)):", "case false:"),
    ("internal/sdjwt/kb.go", "if err := s.KB.Verify(key); err != nil {", "if err := s.KB.Verify(key); false && err != nil {"),
    ("internal/sdjwt/kb.go", "if t := unix(exp); !now.Before(t.Add(skew)) {", "if t := unix(exp); false && !now.Before(t.Add(skew)) {"),
    ("internal/sdjwt/kb.go", "if t := unix(nbf); now.Add(skew).Before(t) {", "if t := unix(nbf); false {"),
    # JOSE.
    ("internal/jose/jws.go", 'case strings.EqualFold(alg, "none"):', 'case alg == "x":'),
    ("internal/jose/jws.go", 'if crit, ok := h["crit"]; ok {', 'if crit, ok := h["critx"]; ok {'),
    ("internal/jose/jws.go", "if !ok || k.Curve != curve {", "if !ok {"),
    ("internal/jose/jws.go", "if len(sig) != 2*size {", "if len(sig) > 2*size {"),
    ("internal/jose/json.go", "if _, dup := o[name]; dup {", "if _, dup := o[name]; dup && false {"),
    ("internal/jose/json.go", "return base64.RawURLEncoding.Strict().DecodeString(s)", "return base64.RawURLEncoding.DecodeString(s)"),
    ("internal/jose/jwk.go", 'if _, ok := m["d"]; ok {', 'if _, ok := m["dx"]; ok {'),
    ("internal/jose/jwk.go", 'names = []string{"crv", "kty", "x", "y"}', 'names = []string{"kty", "crv", "x", "y"}'),
    # SD-JWT VC.
    ("internal/vc/vc.go", "			if path[0] == name {", "			if path[0] == name+\"x\" {"),
    ("internal/vc/vc.go", "			if s == vct {", "			if false {"),
    ("internal/vc/vc.go", "	if !ok || vct == \"\" {", "	if false {"),
    ("internal/vc/vc.go", 'case typ == "vc+sd-jwt" && opt.LegacyTyp:', 'case typ == "vc+sd-jwt":'),
    ("internal/vc/vc.go", "if t := time.Unix(int64(iat), 0); t.After(opt.Now.Add(opt.Skew)) {", "if false {"),
    ("internal/vc/vc.go", "	if hasX5c && opt.Roots != nil {", "	if hasX5c && opt.Roots != nil && false {"),
    ("internal/vc/vc.go", "			if kid == \"\" || k.Kid == \"\" || k.Kid == kid {", "			if true {"),
    ("internal/vc/vc.go", "			if strings.EqualFold(d, u.Hostname()) {", "			if true {"),
    # mdoc.
    ("internal/mdoc/mdoc.go", "	if !hmac.Equal(d.Sum(nil), want.Bytes) {", "	if false {"),
    ("internal/mdoc/mdoc.go", "if seenID[id.Uint] {", "if false {"),
    ("internal/mdoc/mdoc.go", "if _, dup := out[elem.Text]; dup {", "if false {"),
    ("internal/mdoc/mdoc.go", "if dt := mso.Get(\"docType\"); !dt.IsText() || dt.Text != doc.DocType {", "if dt := mso.Get(\"docType\"); !dt.IsText() {"),
    ("internal/mdoc/mdoc.go", "case !opt.Now.Add(-opt.Skew).Before(doc.ValidUntil):", "case false:"),
    ("internal/mdoc/mdoc.go", "case opt.Now.Add(opt.Skew).Before(doc.ValidFrom):", "case false:"),
    ("internal/mdoc/mdoc.go", "case doc.Signed.Before(doc.Signer.NotBefore) || doc.Signed.After(doc.Signer.NotAfter):", "case false:"),
    ("internal/mdoc/mdoc.go", "case doc.ValidUntil.Before(doc.ValidFrom):", "case false:"),
    ("internal/mdoc/mdoc.go", 'salt := sha256.Sum256(cbor.EncodeTag24(transcript))', 'salt := sha256.Sum256(transcript)'),
    ("internal/mdoc/mdoc.go", 'return hkdf.Key(sha256.New, secret, salt[:], "EMacKey", 32)', 'return hkdf.Key(sha256.New, secret, salt[:], "SKDevice", 32)'),
    ("internal/mdoc/mdoc.go", "			if !ok {\n				return fmt.Errorf(\"the device signed element", "			if false {\n				return fmt.Errorf(\"the device signed element"),
    ("internal/mdoc/mdoc.go", "	if !hasEKU(doc.Signer, OIDDocumentSigner) {", "	if false {"),
    ("internal/mdoc/mdoc.go", "da := cbor.EncodeArray(cbor.EncodeText(\"DeviceAuthentication\"), opt.SessionTranscript, docType.Raw, nsBytes.Raw)",
     "da := cbor.EncodeArray(cbor.EncodeText(\"DeviceAuthentication\"), opt.SessionTranscript, docType.Raw, cbor.EncodeTag24(cbor.EncodeMap()))"),
    # COSE and CBOR.
    ("internal/cose/cose.go", "if !ok || k.Curve != alg.Curve {", "if !ok {"),
    ("internal/cose/cose.go", "	if m.Header.GetInt(labelCrit) != nil {", "	if false {"),
    ("internal/cose/cose.go", '	if it.GetInt(-4) != nil {', '	if false {'),
    ("internal/cose/cose.go", "	if m.AlgID != HMAC256 {", "	if false {"),
    ("internal/cbor/cbor.go", "			if seen[string(k.Raw)] {", "			if false {"),
    ("internal/cbor/cbor.go", "			if !utf8.Valid(b) {", "			if false {"),
    ("internal/cbor/cbor.go", "	if n > uint64(len(d.data)-d.pos) {", "	if n > uint64(len(d.data)) {"),
    ("internal/oid4vp/oid4vp.go", 'return transcript("OpenID4VPHandover", info)', 'return transcript("OpenID4VPDCAPIHandover", info)'),
    # Output.
    ("cmd/eudicheck/main.go", "		if r != '\\n' && (unicode.IsControl(r) ||", "		if false && (unicode.IsControl(r) ||"),
    ("cmd/eudicheck/main.go", 'if c.nonce == "" || c.aud == "" {', 'if c.nonce == "" && c.aud == "" {'),
]


def go_test() -> bool:
    r = subprocess.run(["go", "test", "-count=1", "./..."], cwd=ROOT, capture_output=True, text=True)
    return r.returncode == 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", type=int)
    a = ap.parse_args()
    if not go_test():
        sys.exit("the tests fail before any mutant is applied")
    alive = []
    for n, (rel, old, new) in enumerate(MUTANTS):
        if a.only is not None and n != a.only:
            continue
        path = ROOT / rel
        src = path.read_text(encoding="utf-8")
        if src.count(old) != 1:
            sys.exit(f"mutant {n}: {old!r} is in {rel} {src.count(old)} times")
        try:
            path.write_text(src.replace(old, new), encoding="utf-8", newline="\n")
            killed = not go_test()
        finally:
            path.write_text(src, encoding="utf-8", newline="\n")
        print(f"{n:2} {'killed' if killed else 'ALIVE '} {rel}: {old.splitlines()[0][:70]}", flush=True)
        if not killed:
            alive.append(n)
    if a.only is None:
        print(f"{len(MUTANTS) - len(alive)} of {len(MUTANTS)} killed")
    return 1 if alive else 0


if __name__ == "__main__":
    sys.exit(main())
