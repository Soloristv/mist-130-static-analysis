"""
PE structure, entropy and string extraction for the Mist 1.3.0 assessment.

Read-only: parses bytes, never executes. Nothing here loads, maps or runs a sample.

    python pe_scan.py <binary> <output-dir>
"""

import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pefile


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def carve_strings(data: bytes, min_len: int = 6):
    """Extract ASCII and UTF-16LE runs. Crude, but it survives packing."""
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    wide_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    out = []
    for m in ascii_re.finditer(data):
        out.append({"off": m.start(), "enc": "a", "s": m.group().decode("latin-1")})
    for m in wide_re.finditer(data):
        out.append({"off": m.start(), "enc": "w", "s": m.group().decode("utf-16-le", "replace")})
    out.sort(key=lambda r: r["off"])
    return out


def main(path: str, outdir: str):
    p = Path(path)
    data = p.read_bytes()
    pe = pefile.PE(data=data, fast_load=False)

    info = {
        "file": p.name,
        "size": len(data),
        "machine": hex(pe.FILE_HEADER.Machine),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "timestamp_iso": datetime.fromtimestamp(
            pe.FILE_HEADER.TimeDateStamp, tz=timezone.utc
        ).isoformat(),
        "subsystem": pe.OPTIONAL_HEADER.Subsystem,
        "dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
        "entry": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "imagebase": hex(pe.OPTIONAL_HEADER.ImageBase),
        "sections": [],
        "imports": {},
        "debug": [],
        "resources": [],
    }

    for s in pe.sections:
        raw = s.get_data()
        info["sections"].append(
            {
                "name": s.Name.rstrip(b"\x00").decode("latin-1"),
                "va": hex(s.VirtualAddress),
                "vsize": s.Misc_VirtualSize,
                "rawsize": s.SizeOfRawData,
                "entropy": round(entropy(raw), 3) if raw else None,
            }
        )

    try:
        for entry in pe.DIRECTORY_ENTRY_IMPORT or []:
            info["imports"][entry.dll.decode()] = [
                imp.name.decode() if imp.name else f"ord{imp.ordinal}"
                for imp in entry.imports
            ]
    except AttributeError:
        pass

    try:
        for dbg in pe.DIRECTORY_ENTRY_DEBUG or []:
            if hasattr(dbg.entry, "PdbFileName"):
                info["debug"].append(
                    {
                        "type": dbg.entry.Type,
                        "pdb": dbg.entry.PdbFileName.rstrip(b"\x00").decode("latin-1"),
                    }
                )
    except AttributeError:
        pass

    try:
        for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            info["resources"].append(
                {
                    "type": str(rt.name) if rt.name else str(rt.id),
                    "langs": [
                        str(e.name) if e.name else str(e.id) for e in rt.directory.entries
                    ],
                }
            )
    except AttributeError:
        pass

    try:
        for fi in pe.FileInfo or []:
            for entry in fi:
                if hasattr(entry, "StringTable"):
                    for st in entry.StringTable:
                        for k, v in st.entries.items():
                            info.setdefault("version", {})[
                                k.decode(errors="replace")
                            ] = v.decode(errors="replace")
    except Exception:
        pass

    try:
        if getattr(pe, "DIRECTORY_ENTRY_TLS", None):
            info["tls"] = hex(pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks or 0)
    except Exception:
        pass

    strings = carve_strings(data)
    od = Path(outdir)
    od.mkdir(parents=True, exist_ok=True)
    stem = re.sub(r"[^A-Za-z0-9_.-]", "_", p.name)

    (od / f"{stem}.info.json").write_text(json.dumps(info, indent=2))
    (od / f"{stem}.strings.json").write_text(json.dumps(strings))

    print(json.dumps({k: v for k, v in info.items() if k != "imports"}, indent=2))
    print(f"strings: {len(strings)}")
    print("import dlls:", ", ".join(sorted(info["imports"])))
    return info, strings


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
