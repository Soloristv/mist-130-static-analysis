"""
Export/import dump plus categorised string triage -> out/strings-triage.txt

    python report.py

Requires out/*.strings.json from scan_targets.py.
"""

import json
import os
import re
import sys
from pathlib import Path

import pefile

sys.path.insert(0, str(Path(__file__).parent))
from grep_strings import CATS

HERE = Path(__file__).parent
OUT = HERE / "out"

MIST_ROOT = Path(os.environ.get("MIST_ROOT") or Path(os.environ["LOCALAPPDATA"]) / "Mist")
VERSION_DIR = "Internal/roblox/version-70bb79661b974de9"

TARGETS = {
    "module": f"{VERSION_DIR}/Mist-Module-*.dll",
    "rpb": "Internal/bin/RobloxPlayerBeta.dll",
    "rpb_bak": f"{VERSION_DIR}/RobloxPlayerBeta.dll.bak",
    "crash": "MistCrashHandler.exe",
    "decomp": "Internal/bin/MistDecompiler.exe",
    "mist": "mist.exe",
}


def resolve(pattern: str) -> Path | None:
    matches = sorted(MIST_ROOT.glob(pattern))
    return matches[0] if matches else None


def main() -> None:
    lines: list[str] = []

    for name, pattern in TARGETS.items():
        lines.append(f"===== {name}")
        path = resolve(pattern)
        if path is None:
            lines.append("  not found")
            continue

        try:
            pe = pefile.PE(str(path), fast_load=False)
        except Exception as e:
            lines.append(f"  PE FAIL {e}")
            continue

        if getattr(pe, "DIRECTORY_ENTRY_EXPORT", None):
            exports = [
                s.name.decode() if s.name else f"ord{s.ordinal}"
                for s in pe.DIRECTORY_ENTRY_EXPORT.symbols
            ]
            lines.append("  exports: " + ", ".join(exports[:200]))

        try:
            for entry in pe.DIRECTORY_ENTRY_IMPORT or []:
                names = [
                    i.name.decode() if i.name else f"ord{i.ordinal}"
                    for i in entry.imports
                ]
                lines.append(f"  import {entry.dll.decode()}: " + ", ".join(names[:60]))
        except AttributeError:
            lines.append("  no imports")

        strings_file = OUT / f"{name}.strings.json"
        if not strings_file.exists():
            continue

        rows = json.loads(strings_file.read_text())
        for category, pattern_re in CATS.items():
            rx = re.compile(pattern_re, re.I)
            hits: dict[str, int] = {}
            for row in rows:
                for m in rx.finditer(row["s"]):
                    key = m.group(0)[:120]
                    hits[key] = hits.get(key, 0) + 1
            if hits:
                lines.append(f"  ## {category}")
                for key, count in sorted(hits.items(), key=lambda kv: -kv[1])[:18]:
                    lines.append(f"    {count:4d} {key}")

    OUT.mkdir(exist_ok=True)
    (OUT / "strings-triage.txt").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
