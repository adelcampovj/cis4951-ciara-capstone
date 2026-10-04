"""Edge-case parity against the REAL Product Owner Lua, using synthetic frames.

The sponsor sample exercises only one INT layout, so truncation, bitmap/Hop ML
conflicts, multi-hop stacks, QinQ, wraparound and bits 6/7 are validated here
by running synthetic frames through tshark + the PO Lua.  Needs CIARA_LUA and
tshark (skipped otherwise); needs no sponsor capture.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from ciara import lua_parity as lp
from ciara.local_paths import LocalPathError, tshark_executable
from ciara_synthetic import edge_case_frames, write_pcap


@pytest.fixture(scope="module")
def lua_vs_python(tmp_path_factory):
    lua = os.environ.get("CIARA_LUA")
    if not lua or not Path(lua).is_file():
        pytest.skip("CIARA_LUA not set or file absent")
    try:
        tshark = tshark_executable()
    except LocalPathError:
        pytest.skip("tshark not available")
    cases = edge_case_frames()
    pcap = tmp_path_factory.mktemp("synthetic") / "edge_cases.pcap"
    write_pcap(pcap, list(cases.values()))
    rows = lp.parse_tshark_tsv(lp.run_tshark(tshark, pcap, Path(lua)))
    decoded = lp.decode_frames(pcap)
    return {name: (rows[n], decoded[n]) for n, name in enumerate(cases, start=1)}


@pytest.mark.parametrize("case", list(edge_case_frames()))
def test_synthetic_edge_case_matches_po_lua(lua_vs_python, case):
    row, decoded = lua_vs_python[case]
    problems = {}
    for spec in lp.SPECS:
        status, category = lp.compare_field(spec, row, decoded)
        if status not in (lp.PASS, lp.NA):
            problems[spec.name] = (category, row and spec.lua(row), spec.py(decoded) if spec.py else None)
    assert problems == {}, f"{case}: decoder status {decoded.status.value}/{decoded.reason}"
