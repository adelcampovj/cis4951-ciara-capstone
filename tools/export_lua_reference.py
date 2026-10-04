"""Export the Product Owner Lua / Wireshark reference fields with tshark.

    python tools/export_lua_reference.py --frames reference
    python tools/export_lua_reference.py --frames all

Inputs : CIARA_PCAP, CIARA_LUA, optional CIARA_TSHARK
Output : CIARA_LOCAL_OUT/lua_reference_<mode>.tsv   (RAW sponsor values, local only)
         CIARA_LOCAL_OUT/lua_reference_<mode>_meta.json
The output directory must be outside the repository and outside synced folders.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from ciara import lua_parity  # noqa: E402
from ciara.local_paths import (lua_reference, raw_output_dir, sha256_file,  # noqa: E402
                               sponsor_pcap, tshark_executable)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--frames", choices=("reference", "all"), default="reference")
    ap.add_argument("--reference-file", type=Path, default=REPO / "validation" / "reference_frames.json")
    ap.add_argument("--allow-unsafe-output", action="store_true",
                    help="permit CIARA_LOCAL_OUT inside the repo or a synced folder (not recommended)")
    args = ap.parse_args()

    pcap, lua, tshark = sponsor_pcap(), lua_reference(), tshark_executable()
    out_dir = raw_output_dir(args.allow_unsafe_output)
    frames = lua_parity.load_reference_frames(args.reference_file) if args.frames == "reference" else None

    text = lua_parity.run_tshark(tshark, pcap, lua, frames)
    rows = lua_parity.parse_tshark_tsv(text)
    tsv = out_dir / f"lua_reference_{args.frames}.tsv"
    tsv.write_text(text, encoding="utf-8")

    version = subprocess.run([str(tshark), "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    cmd = lua_parity.tshark_command(Path("<tshark>"), Path("%CIARA_PCAP%"), Path("%CIARA_LUA%"), frames)
    meta = {
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "mode": args.frames,
        "tshark_version": version,
        "pcap": {"filename": pcap.name, "sha256": sha256_file(pcap)},
        "lua": {"filename": lua.name, "sha256": sha256_file(lua)},
        "rows": len(rows),
        "fields": lua_parity.tshark_fields(),
        "command": " ".join(cmd),
    }
    (out_dir / f"lua_reference_{args.frames}_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Exported {len(rows)} frame(s) x {len(meta['fields'])} fields with {version}")
    print(f"Raw reference written to CIARA_LOCAL_OUT ({tsv.name}); it contains sponsor values - keep local.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
