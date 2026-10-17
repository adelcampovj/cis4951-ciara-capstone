"""Environment-variable based locations for sponsor data and raw outputs.

CIARA_PCAP        sponsor capture (never inside the repository)
CIARA_LUA         Product Owner Wireshark dissector
CIARA_LOCAL_OUT   directory for RAW sponsor-derived exports; must be outside
                  the repository and outside cloud-synced folders
CIARA_TSHARK      optional explicit tshark executable
"""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
_SYNC_HINTS = ("onedrive", "dropbox", "google drive", "googledrive", "icloud")


class LocalPathError(RuntimeError):
    pass


def _env_path(name: str) -> Path:
    value = os.environ.get(name)
    if not value:
        raise LocalPathError(f"Environment variable {name} is not set.")
    return Path(value).expanduser().resolve()


def sponsor_pcap() -> Path:
    p = _env_path("CIARA_PCAP")
    if not p.is_file():
        raise LocalPathError("CIARA_PCAP does not point to a file.")
    if _inside(p, REPO_ROOT):
        raise LocalPathError("CIARA_PCAP must not be inside the repository.")
    return p


def lua_reference() -> Path:
    p = _env_path("CIARA_LUA")
    if not p.is_file():
        raise LocalPathError("CIARA_LUA does not point to a file.")
    return p


def is_synced_location(p: Path) -> bool:
    lowered = str(p).lower()
    roots = [os.environ.get(k) for k in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")]
    if any(r and _inside(p, Path(r).resolve()) for r in roots):
        return True
    return any(h in lowered for h in _SYNC_HINTS)


def raw_output_dir(allow_unsafe: bool = False) -> Path:
    p = _env_path("CIARA_LOCAL_OUT")
    if not allow_unsafe:
        if _inside(p, REPO_ROOT):
            raise LocalPathError("CIARA_LOCAL_OUT must be outside the repository (raw sponsor values).")
        if is_synced_location(p):
            raise LocalPathError("CIARA_LOCAL_OUT appears to be inside a cloud-synced folder.")
    p.mkdir(parents=True, exist_ok=True)
    return p


def assert_local_only(p: Path, what: str) -> Path:
    """Refuse a sensitive location inside the repository or a cloud-synced folder.

    The message names the role (``what``), never the path, so errors are safe
    to show in shared logs.
    """
    p = Path(p).expanduser().resolve()
    if _inside(p, REPO_ROOT):
        raise LocalPathError(f"{what} must be outside the repository.")
    if is_synced_location(p):
        raise LocalPathError(f"{what} appears to be inside a cloud-synced folder.")
    return p


def tshark_executable() -> Path:
    explicit = os.environ.get("CIARA_TSHARK")
    candidates = [explicit, shutil.which("tshark"), r"C:\Program Files\Wireshark\tshark.exe"]
    for c in candidates:
        if c and Path(c).is_file():
            return Path(c)
    raise LocalPathError("tshark not found; set CIARA_TSHARK.")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False
