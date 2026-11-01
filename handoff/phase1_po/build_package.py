"""Build the CIARA Phase I PO handoff ZIP from committed code + reviewed package docs.

    py -3.12 handoff\\phase1_po\\build_package.py <output.zip>

* Phase I code is taken from the committed Git HEAD (never from untracked or
  modified working-tree copies); the build stops if the working tree differs.
* Package documents come from handoff/phase1_po/package/.
* Exactly the files in ALLOWLIST are written, under one root folder, with fixed
  timestamps so the same inputs give the same ZIP bytes (reproducible SHA-256).
* The ZIP may not be written inside the repository or a cloud-synced folder.
"""
from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))
from ciara.local_paths import assert_local_only  # noqa: E402

ROOT = "ciara-phase1-tool"
VERSION = "1.0.1"
FIXED_TIME = (2026, 10, 31, 0, 0, 0)
CODE_FILES = [f"src/ciara/{m}.py" for m in (
    "__init__", "anonymize", "flow_features", "flows", "group_features", "int_decoder",
    "local_paths", "packet_record", "pcap_reader", "pipeline")] + ["tools/run_phase1_pipeline.py"]
DOC_FILES = ["README.md", "OUTPUT_GUIDE.md", "DATA_PROTECTION.md", "requirements.txt",
             "demo/make_synthetic_demo_pcap.py", "demo/EXPECTED_DEMO_RESULTS.md"]
SUMS = "SHA256SUMS.txt"
ALLOWLIST = sorted(CODE_FILES + DOC_FILES + [SUMS])
FORBIDDEN = (".pcap", ".pcapng", ".lua", ".hex", ".key", ".tsv", ".csv", ".pyc", ".git", "__pycache__", ".venv")


def git(*args: str) -> bytes:
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, check=True).stdout


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    out = assert_local_only(Path(argv[0]), "Package ZIP")
    if out.exists():
        print("REFUSED: output ZIP already exists; choose a new name.", file=sys.stderr)
        return 2
    if git("status", "--porcelain", "--", *CODE_FILES).strip():
        print("REFUSED: Phase I code differs from the committed HEAD.", file=sys.stderr)
        return 2

    files: dict[str, bytes] = {p: git("show", f"HEAD:{p}") for p in CODE_FILES}
    for p in DOC_FILES:
        files[p] = (Path(__file__).parent / "package" / p).read_bytes()
    bad = [p for p in files if any(f in p.lower() for f in FORBIDDEN)]
    if bad:
        print(f"REFUSED: forbidden file types {bad}", file=sys.stderr)
        return 2
    files[SUMS] = "".join(f"{hashlib.sha256(files[p]).hexdigest()}  {p}\n"
                          for p in sorted(files)).encode()
    assert sorted(files) == ALLOWLIST

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in ALLOWLIST:
            info = zipfile.ZipInfo(f"{ROOT}/{p}", date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, files[p])
    data = buf.getvalue()

    with zipfile.ZipFile(io.BytesIO(data)) as zf:  # re-check what will actually be shipped
        names = zf.namelist()
    if names != [f"{ROOT}/{p}" for p in ALLOWLIST]:
        print("REFUSED: ZIP contents differ from the allowlist.", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (out.parent / (out.name + ".sha256")).write_text(f"{digest}  {out.name}\n", encoding="ascii")
    head = git("rev-parse", "--short", "HEAD").decode().strip()
    print(f"Built {out.name} v{VERSION} from commit {head}: {len(names)} files, {len(data)} bytes")
    print(f"SHA-256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
