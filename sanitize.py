"""
Redaction pass — strips machine-specific identifiers before publication.

Rewrites report/full-report.md from the working copy of the analysis (when present) and
scrubs absolute paths out of the published evidence files.

    python sanitize.py

Two rule sources, applied in order:

  1. Environment-derived: the current username and computer name, and the path patterns
     built from them. Nothing here is hard-coded.
  2. secrets.txt beside this script, one `literal=placeholder` per line, for values that
     must never appear in a published file (tokens, per-install IDs). That file is
     gitignored; it never ships.

If secrets.txt is absent the run still works — it just scrubs paths and identity only.
"""

import getpass
import os
import re
from pathlib import Path

HERE = Path(__file__).parent
SOURCE = HERE.parent / "mist-analysis" / "report.md"
TARGET = HERE / "report" / "full-report.md"

USER = os.environ.get("USERNAME") or getpass.getuser()
MACHINE = os.environ.get("COMPUTERNAME") or ""

HEADER = """<!--
  Redacted copy. Per-machine paths, account identifiers and local secrets were
  stripped by sanitize.py before publication. Binary hashes are retained: they
  describe vendor artifacts, not the analyser's machine.
-->

"""


def path_rules() -> list[tuple[str, str]]:
    """Absolute local paths -> portable placeholders. Longest first."""
    u = re.escape(USER)
    return [
        (rf"C:\\Users\\{u}\\AppData\\Local\\Mist", r"<LOCALAPPDATA>\\Mist"),
        (rf"C:\\Users\\{u}\\AppData\\Roaming", r"<APPDATA>"),
        (rf"C:\\Users\\{u}\\Downloads\\def-not\\mist-analysis", r"mist-analysis"),
        (rf"C:\\Users\\{u}\\Downloads\\def-not", r"<workspace>"),
        (rf"C:\\Users\\{u}\\Downloads", r"<downloads>"),
        (rf"C:\\Users\\{u}", r"<user>"),
        (rf"C:/Users/{u}", r"<user>"),
    ]


def identity_rules() -> list[tuple[str, str]]:
    rules: list[tuple[str, str]] = []
    if MACHINE:
        rules.append((rf"{re.escape(MACHINE)}\\{re.escape(USER)}", r"<machine>\\<user>"))
    rules.append((re.escape(USER), r"<user>"))
    return rules


def secret_rules() -> list[tuple[str, str]]:
    spec = HERE / "secrets.txt"
    if not spec.exists():
        print("secrets.txt not present - path and identity scrubbing only")
        return []

    rules = []
    for lineno, line in enumerate(spec.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise SystemExit(f"secrets.txt line {lineno}: expected literal=placeholder")
        literal, placeholder = line.split("=", 1)
        literal, placeholder = literal.strip(), placeholder.strip()
        if literal:
            rules.append((re.escape(literal), placeholder))
    print(f"secrets.txt: {len(rules)} value(s) loaded")
    return rules


def sanitize_text(text: str, rules: list[tuple[str, str]]) -> str:
    for pattern, replacement in rules:
        text = re.sub(pattern, replacement, text)
    return text


def main() -> None:
    rules = path_rules() + identity_rules() + secret_rules()

    if SOURCE.exists():
        text = sanitize_text(SOURCE.read_text(encoding="utf-8"), rules)
        TARGET.parent.mkdir(parents=True, exist_ok=True)
        TARGET.write_text(HEADER + text, encoding="utf-8")
        print(f"wrote report/full-report.md ({len(text):,} chars)")
    elif TARGET.exists():
        text = sanitize_text(TARGET.read_text(encoding="utf-8"), rules)
        TARGET.write_text(text, encoding="utf-8")
        print("scrubbed report/full-report.md in place")
    else:
        raise SystemExit("no report to redact")

    for name in ("pe-summary.json", "strings-triage.txt", "hashes.txt"):
        path = HERE / "evidence" / name
        if not path.exists():
            continue
        path.write_text(
            sanitize_text(path.read_text(encoding="utf-8"), rules), encoding="utf-8"
        )
        print(f"scrubbed evidence/{name}")

    # Every Markdown document under the tree, except UPLOAD.md's shell examples
    # (they use $env:USERNAME, not literals, so they are safe to scrub too).
    for path in sorted(HERE.rglob("*.md")):
        if path.name == "full-report.md":
            continue  # already written above
        before = path.read_text(encoding="utf-8")
        after = sanitize_text(before, rules)
        if after != before:
            path.write_text(after, encoding="utf-8")
            print(f"scrubbed {path.relative_to(HERE)}")

    leftovers = [
        tok for tok in (USER, MACHINE) if tok and len(tok) > 2 and tok in TARGET.read_text(encoding="utf-8")
    ]
    if leftovers:
        raise SystemExit(f"redaction incomplete, still present: {leftovers}")
    print("redaction check: clean")


if __name__ == "__main__":
    main()
