"""Optional Phase I integration test against the sponsor capture (cards #745-#780).

Skipped when CIARA_PCAP is not set.  Uses a fresh random key, writes only
anonymized outputs to a temporary local directory and removes them at the
end.  Assertions compare counts only, so a failure cannot print identifiers.
"""
from __future__ import annotations

import csv
import os
import secrets
import shutil
from pathlib import Path

import pytest

from ciara.anonymize import scan_for_leaks
from ciara.int_decoder import decode_frame
from ciara.local_paths import sha256_file
from ciara.pcap_reader import iter_pcap
from ciara.pipeline import run_pipeline

KNOWN_SAMPLE_SHA256 = "8ccad8eb92c84ff3f0f53224757dd85373d574f9bf1b57079485ccf283cfd9a0"


@pytest.fixture
def sponsor_pcap():
    value = os.environ.get("CIARA_PCAP")
    if not value or not Path(value).is_file():
        pytest.skip("CIARA_PCAP not set or file absent (sponsor data is optional)")
    return Path(value)


def test_phase1_pipeline_reconciles_with_the_decoder(sponsor_pcap, tmp_path):
    # independent expectations straight from the validated decoder
    frames = tuples = declared_bytes = 0
    keys, ips = set(), set()
    for rec in iter_pcap(sponsor_pcap):
        d = decode_frame(rec.data)
        frames += 1
        i = d.inner
        # same documented eligibility rules, re-implemented here (non-TCP/UDP: address-only)
        if i is None or i.ip_fragment_offset or (i.protocol in (6, 17) and i.src_port is None):
            continue
        port = lambda p: -1 if p is None else p
        keys.add((i.protocol, *sorted([(i.src_ip, port(i.src_port)), (i.dst_ip, port(i.dst_port))])))
        ips.update((i.src_ip, i.dst_ip))
        declared_bytes += d.lengths.inner_ipv4_total_length_declared
        tuples += 1

    out = tmp_path / "phase1"
    try:
        res = run_pipeline(sponsor_pcap, out, secrets.token_bytes(32))
        s = res.summary
        assert s["frames_read"] == frames
        assert s["packets_eligible_for_flows"] + sum(s["packets_excluded"].values()) == frames
        assert s["packets_eligible_for_flows"] == tuples
        if s["capture_span_s"] < 120:  # no idle/active timeout can fire: flows == distinct 5-tuples
            assert s["flows"] == len(keys)
            assert s["flows_by_end_reason"] == {"END_OF_CAPTURE": s["flows"]}
        with (out / "flows.csv").open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == s["flows"]
        assert sum(int(r["packets_total"]) for r in rows) == tuples
        assert sum(int(r["bytes_ip_declared_total"]) for r in rows) == declared_bytes
        for p in out.iterdir():
            assert scan_for_leaks(p.read_text(encoding="utf-8"), ips) == {}, p.name
        if sha256_file(sponsor_pcap) == KNOWN_SAMPLE_SHA256:
            assert frames == 50_000 and s["packets_excluded"] == {}
    finally:
        shutil.rmtree(out, ignore_errors=True)  # anonymized sponsor-derived rows: do not leave copies
