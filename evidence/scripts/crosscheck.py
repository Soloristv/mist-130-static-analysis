"""
Raw byte-marker count across peer executables.

String carving only sees literal text. This reads the files as bytes and counts
product-specific markers directly, so a marker encoded in a non-standard way still
shows up if it is present as plain bytes.

    python crosscheck.py

An empty dict for a peer means that peer shares nothing with Mist.
"""

import os
from pathlib import Path

WORKSPACE = Path(os.environ.get("WORKSPACE") or Path(__file__).resolve().parents[2])

MARKERS = {
    b"MISTPAK": "mist_container",
    b"getmist.lol": "mist_domain",
    b"mist_ide_lib": "mist_crate",
    b"x-mist-mcp-token": "mist_mcp_header",
    b"luau-lifter": "lifter_crate",
    b"LUAU-LIFTER": "lifter_crate_upper",
    b"Potassium": "potassium",
    b"qADEsxG": "mist_module_export",
    b"Mist-Module": "mist_module_filename",
    b"mist-install-v1": "mist_manifest_format",
    b"tel.getmist.lol": "mist_telemetry",
    b"Byfron": "byfron",
    b"Hyperion": "hyperion",
}

TARGETS = [
    WORKSPACE / "crackassium (1)/bin/Potassium.dll",
    WORKSPACE / "crackassium (1)/bin/Potassium.exe",
    WORKSPACE / "Velocity/Velocity.exe",
    WORKSPACE / "nexomia/Nexomia.exe",
    WORKSPACE / "PigeonRBX 1.8/PigeonRBX 1.8.exe",
    WORKSPACE / "Velocity/Bin/erto3e4rortoergn.exe",
]


def main() -> None:
    for path in TARGETS:
        if not path.exists():
            print(f"{path.name}: not found")
            continue
        try:
            data = path.read_bytes()
        except OSError as e:
            # Some peers hold a handle on their own binary; locked files are expected.
            print(f"{path.name}: READ FAIL {e}")
            continue

        hits = {
            label: data.count(marker)
            for marker, label in MARKERS.items()
            if data.count(marker)
        }
        print(f"{path.name} ({len(data)}): {hits}")


if __name__ == "__main__":
    main()
