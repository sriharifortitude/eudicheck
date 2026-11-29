"""Extract the SD-JWT examples from the text of RFC 9901 or the SD-JWT VC draft.

    python3 scripts/extract_examples.py rfc9901.txt testdata/rfc9901/examples.json
    python3 scripts/extract_examples.py draft-ietf-oauth-sd-jwt-vc-27.txt testdata/sd-jwt-vc/examples.json

The documents wrap each SD-JWT over several indented lines. This joins them, and pairs each
with the section it is in, the Key Binding JWT payload and the Processed SD-JWT Payload the
text gives after it, when it gives them.
"""

import json
import re
import sys

TOKEN = re.compile(r"^   ([A-Za-z0-9_\-.~]+)$")


def clean(text: str) -> list[str]:
    """The document's lines without page breaks, headers and footers."""
    out = []
    for line in text.replace("\f", "\n").split("\n"):
        if re.match(r"^(Fett|Terbu), et al\.\s", line) or re.match(r"^(RFC 9901|Internet-Draft)\s", line):
            continue
        out.append(line.rstrip())
    return out


def json_block(lines: list[str], i: int):
    """The JSON object starting at lines[i] ("   {"), and the line after it."""
    indent = len(lines[i]) - len(lines[i].lstrip())
    j = i
    while j < len(lines) and lines[j] != " " * indent + "}":
        j += 1
    body = "\n".join(l for l in lines[i:j + 1] if l.strip())
    return json.loads(unwrap(body)), j + 1


def unwrap(body: str) -> str:
    """Joins strings the document wrapped onto the next line, dropping the line break and the
    indentation that follow inside a string."""
    out, in_string, escaped, k = [], False, False, 0
    while k < len(body):
        c = body[k]
        if in_string and c == "\n":
            k += 1
            while k < len(body) and body[k] == " ":
                k += 1
            continue
        out.append(c)
        if escaped:
            escaped = False
        elif c == "\\":
            escaped = True
        elif c == '"':
            in_string = not in_string
        k += 1
    return "".join(out)


def main() -> None:
    lines = clean(open(sys.argv[1], encoding="utf-8").read().lstrip("\ufeff"))
    examples = []
    section = ""
    i = 0
    pending = None  # what the next JSON block is
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^((?:[A-Z]\.)?\d+(?:\.\d+)*)\.?  +(\S.*)$", line)
        if m:
            section = f"{m.group(1)} {m.group(2)}"
        if TOKEN.match(line):
            j = i
            parts = []
            while j < len(lines):
                if TOKEN.match(lines[j]):
                    parts.append(TOKEN.match(lines[j]).group(1))
                    j += 1
                    continue
                # A page break leaves blank lines inside a token; it goes on if the next
                # line with text is more of it.
                k = j
                while k < len(lines) and not lines[k].strip():
                    k += 1
                if k > j and k < len(lines) and TOKEN.match(lines[k]):
                    j = k
                    continue
                break
            token = "".join(parts)
            if "~" in token and token.count(".") >= 2:
                examples.append({"section": section, "sdjwt": token})
            i = j
            continue
        # The phrases wrap across lines ("Processed SD-" / "JWT Payload"), so this line is read
        # together with the one before it.
        low = " ".join((lines[i - 1] + " " + line).lower().split()).replace("sd- jwt", "sd-jwt")
        if examples and ("processed sd-jwt payload" in low or "verified sd-jwt payload" in low):
            pending = ("processed", i, len(examples) - 1)
        elif examples and "key binding jwt payload" in low:
            pending = ("kb", i, len(examples) - 1)
        if line.strip() == "{" and pending:
            kind, at, which = pending
            value, end = json_block(lines, i)
            # Only the JSON shortly after the phrase, and before the next example, is its.
            if i - at <= 40 and which == len(examples) - 1 and kind not in examples[which]:
                examples[which][kind] = value
            pending = None
            i = end
            continue
        i += 1
    json.dump(examples, open(sys.argv[2], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)
    open(sys.argv[2], "a", encoding="utf-8", newline="\n").write("\n")
    for e in examples:
        print(f"{e['section'][:50]:50} {len(e['sdjwt']):5} kb={'kb' in e} processed={'processed' in e}")


if __name__ == "__main__":
    main()
