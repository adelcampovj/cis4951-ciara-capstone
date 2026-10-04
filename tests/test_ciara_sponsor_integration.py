"""Optional integration tests against the sponsor capture.

Skipped (never failed) when CIARA_PCAP is not set -- most developers will not
have sponsor data.  The Lua parity test additionally needs CIARA_LUA and
tshark.  Nothing is written to disk; tshark output stays in memory.
"""
from __future__ import annotations

import os
from collections import Counter
from pathlib import Path

import pytest

from ciara import lua_parity as lp
from ciara.int_decoder import ParseStatus, decode_frame
from ciara.local_paths import LocalPathError, sha256_file, tshark_executable
from ciara.pcap_reader import iter_pcap

REPO = Path(__file__).resolve().parents[1]
KNOWN_SAMPLE_SHA256 = "8ccad8eb92c84ff3f0f53224757dd85373d574f9bf1b57079485ccf283cfd9a0"


def _env_file(name: str) -> Path:
    value = os.environ.get(name)
    if not value or not Path(value).is_file():
        pytest.skip(f"{name} not set or file absent (sponsor data is optional)")
    return Path(value)


def test_decoder_over_entire_sponsor_capture():
    pcap = _env_file("CIARA_PCAP")
    statuses = Counter()
    for rec in iter_pcap(pcap):
        statuses[decode_frame(rec.data).status] += 1
    assert sum(statuses.values()) > 0
    if sha256_file(pcap) == KNOWN_SAMPLE_SHA256:
        assert statuses == Counter({ParseStatus.PASS: 50_000})


def test_reference_frames_match_po_lua():
    pcap, lua = _env_file("CIARA_PCAP"), _env_file("CIARA_LUA")
    try:
        tshark = tshark_executable()
    except LocalPathError:
        pytest.skip("tshark not available")
    frames = lp.load_reference_frames(REPO / "validation" / "reference_frames.json")
    rows = lp.parse_tshark_tsv(lp.run_tshark(tshark, pcap, lua, frames))
    decoded = lp.decode_frames(pcap, frames)
    failures = []
    for fn in frames:
        for spec in lp.SPECS:
            status, category = lp.compare_field(spec, rows[fn], decoded[fn])
            if status not in (lp.PASS, lp.NA):
                failures.append((fn, spec.name, category))  # names only, no values
    assert failures == []
