"""
Structural scan + string dump for every binary referenced in the assessment.

Resolves the install root from the environment so the script runs on any machine:

    python scan_targets.py

    LOCALAPPDATA is read automatically. Override with MIST_ROOT if the app lives elsewhere.
"""

import json
import math
import os
import sys
from pathlib import Path

import pefile

sys.path.insert(0, str(Path(__file__).parent))
from pe_scan import carve_strings

MIST_ROOT = Path(os.environ.get("MIST_ROOT") or Path(os.environ["LOCALAPPDATA"]) / "Mist")
VERSION_DIR = "Internal/roblox/version-70bb79661b974de9"

# Relative to MIST_ROOT. The module filename is hash-suffixed, so it is globbed.
TARGETS = [
    ("module", f"{VERSION_DIR}/Mist-Module-*.dll"),
    ("rpb", "Internal/bin/RobloxPlayerBeta.dll"),
    ("rpb_bak", f"{VERSION_DIR}/RobloxPlayerBeta.dll.bak"),
    ("crash", "MistCrashHandler.exe"),
    ("decomp", "Internal/bin/MistDecompiler.exe"),
]


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    return -sum((k / n) * math.log2(k / n) for k in counts if k)


def resolve(pattern: str) -> Path | None:
    matches = sorted(MIST_ROOT.glob(pattern))
    return matches[0] if matches else None


def main() -> None:
    out = Path(__file__).parent / "out"
    out.mkdir(exist_ok=True)

    report = []
    for name, pattern in TARGETS:
        path = resolve(pattern)
        if path is None:
            print(f"{name}: not found ({pattern})", file=sys.stderr)
            continue

        data = path.read_bytes()
        pe = pefile.PE(data=data, fast_load=True)

        sections = [
            [
                s.Name.rstrip(b"\0").decode("latin-1"),
                s.Misc_VirtualSize,
                s.SizeOfRawData,
                round(entropy(s.get_data()), 3) if s.SizeOfRawData else None,
            ]
            for s in pe.sections
        ]

        entry = {
            "name": name,
            "file": path.name,
            "size": len(data),
            "timestamp": pe.FILE_HEADER.TimeDateStamp,
            "entry": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            "sections": sections,
            "themida": any("themida" in (s[0] or "").lower() for s in sections),
            "strings": 0,
        }

        strings = carve_strings(data, 6)
        (out / f"{name}.strings.json").write_text(json.dumps(strings))
        entry["strings"] = len(strings)
        report.append(entry)

    (out / "targets.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
