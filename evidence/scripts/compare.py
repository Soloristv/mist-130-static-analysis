"""
Cross-product comparison: PE shape of each executor plus marker hits in the string dumps.

    python compare.py

The point of this check is provenance. If Mist were a rebrand of a peer, its strings
would carry the peer's markers, or the peer's would carry Mist's. Neither happens.

Pass WORKSPACE to point at the folder holding the sibling product directories.
"""

import json
import os
import re
from pathlib import Path

import pefile

HERE = Path(__file__).parent
OUT = HERE / "out"

MIST_ROOT = Path(os.environ.get("MIST_ROOT") or Path(os.environ["LOCALAPPDATA"]) / "Mist")
WORKSPACE = Path(os.environ.get("WORKSPACE") or HERE.resolve().parents[2])
VERSION_DIR = "Internal/roblox/version-70bb79661b974de9"

COMPARE = {
    "mist_module": MIST_ROOT / VERSION_DIR / "Mist-Module-6e1136cc5e3b0118.dll",
    "mist_rpb": MIST_ROOT / "Internal/bin/RobloxPlayerBeta.dll",
    "mist_rpb_bak": MIST_ROOT / VERSION_DIR / "RobloxPlayerBeta.dll.bak",
    "potassium": WORKSPACE / "crackassium (1)/bin/Potassium.dll",
    "potassium_exe": WORKSPACE / "crackassium (1)/bin/Potassium.exe",
    "velocity_bin": WORKSPACE / "Velocity/Bin/erto3e4rortoergn.exe",
    "nexomia": WORKSPACE / "nexomia/Nexomia.exe",
}

PEERS = [
    "froststrap",
    "volt",
    "solstice",
    "nuxios",
    "potassium",
    "crackassium",
    "pigeon",
    "velocity",
    "nexomia",
    "aegis",
    "luauth",
    "checkpoint",
    "synapse",
    "krnl",
    "fluxus",
    "hydrogen",
    "delta",
    "xeno",
    "solara",
    "valyse",
    "vulcan",
    "arcturus",
    "sirius",
    "script-ware",
    "wave",
    "opiumware",
    "getmist",
    "icv1r40ycqc",
]


def main() -> None:
    for name, path in COMPARE.items():
        if not path.exists():
            print(f"{name:14s} missing: {path.name}")
            continue
        try:
            pe = pefile.PE(str(path), fast_load=False)
            exports = []
            if getattr(pe, "DIRECTORY_ENTRY_EXPORT", None):
                exports = [
                    s.name.decode() if s.name else f"ord{s.ordinal}"
                    for s in pe.DIRECTORY_ENTRY_EXPORT.symbols
                ]
            sections = [s.Name.rstrip(b"\0").decode("latin-1") for s in pe.sections]
            themida = any("themida" in (s or "").lower() for s in sections)
            named = [s.strip() or "_" for s in sections][:6]
            print(
                f"{name:14s} size={path.stat().st_size:>10d} "
                f"themida={themida} exports={exports[:6]} secs={named}"
            )
        except Exception as e:
            print(f"{name:14s} ERR {e}")

    print("\n--- cross-name hits in string dumps ---")
    rx = re.compile("|".join(re.escape(n) for n in PEERS), re.I)
    for f in sorted(OUT.glob("*.strings.json")):
        rows = json.loads(f.read_text())
        hits: dict[str, int] = {}
        for row in rows:
            for m in rx.finditer(row["s"]):
                key = m.group(0).lower()
                hits[key] = hits.get(key, 0) + 1
        print(f.name, dict(hits))


if __name__ == "__main__":
    main()
