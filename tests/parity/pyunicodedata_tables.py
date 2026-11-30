# Copyright 2026 Ryan Duguid
# SPDX-License-Identifier: Apache-2.0
"""Write src/pyunicodedata.rs from this interpreter's unicodedata.

Run it with the CPython whose tables the commit-msg check copies, then
rustfmt; CI does so on 3.15 and fails when the committed file differs:

    python -I tests/parity/pyunicodedata_tables.py && rustfmt --edition 2024 src/pyunicodedata.rs
"""

import pathlib
import platform
import unicodedata

ROOT = pathlib.Path(__file__).resolve().parents[2]
CODEPOINTS = range(0x110000)


def ranges(name, keep):
    lines, start = ["pub static %s: &[(u32, u32)] = &[" % name], None
    for cp in [*CODEPOINTS, None]:
        if cp is not None and keep(chr(cp)):
            start = cp if start is None else start
        elif start is not None:
            lines.append("    (0x%04X, 0x%04X)," % (start, cp - 1))
            start = None
    return lines + ["];"]


def literal(text):
    return "".join(c if " " <= c <= "~" and c not in '"\\' else "\\u{%X}" % ord(c) for c in text)


def nfkd():
    lines = ["pub static NFKD: &[(u32, &str)] = &["]
    for cp in CODEPOINTS:
        folded = unicodedata.normalize("NFKD", chr(cp))
        if folded != chr(cp) and not 0xAC00 <= cp <= 0xD7A3:
            lines.append('    (0x%04X, "%s"),' % (cp, literal(folded)))
    return lines + ["];"]


def main():
    header = [
        "// Generated from CPython %s (Unicode %s) by unicodedata. Do not edit." % (
            platform.python_version(), unicodedata.unidata_version),
        "// MARK: category M*; DASH: category Pd; NFKD: each character's",
        "// normalize('NFKD', c) where it differs, Hangul syllables aside.",
    ]
    tables = [
        ranges("MARK", lambda c: unicodedata.category(c).startswith("M")),
        ranges("DASH", lambda c: unicodedata.category(c) == "Pd"),
        nfkd(),
    ]
    text = "\n\n".join("\n".join(part) for part in [header, *tables]) + "\n"
    (ROOT / "src" / "pyunicodedata.rs").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
