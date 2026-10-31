"""Card #780: PCAP -> structured output pipeline, CLI and reproducibility (synthetic data only)."""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ciara.anonymize import scan_for_leaks
from ciara.local_paths import REPO_ROOT, LocalPathError
from ciara.pipeline import PipelineConfig, run_pipeline
from ciara_synthetic import REPORT_SWITCH, build_frame, write_pcap

KEY_1, KEY_2 = bytes(range(32)), bytes(range(5, 37))
A, B, C, D = "192.0.2.1", "198.51.100.2", "203.0.113.7", "192.0.2.99"
SYN, ACK = 0x002, 0x010
T0 = 1_700_000_000
SPRINT1_PCAP = REPO_ROOT / "data" / "synthetic" / "sprint1_scan_like.pcap"


def synthetic_capture(path: Path) -> Path:
    tcp = lambda s, sp, d, dp, fl, ident=1: build_frame(inner_src=s, sport=sp, inner_dst=d, dport=dp,
                                                       tcp_flags=fl, ip_ident=ident)
    udp = lambda s, sp, d, dp: build_frame(inner_proto=17, inner_src=s, sport=sp, inner_dst=d, dport=dp)
    frames = [
        tcp(A, 40001, B, 443, SYN),                # TCP conversation A <-> B:443
        tcp(B, 443, A, 40001, SYN | ACK),
        tcp(A, 40001, B, 443, ACK, ident=7),
        tcp(A, 40001, B, 443, ACK, ident=7),       # repeated report of the same inner packet
        udp(A, 40100, C, 53), udp(C, 53, A, 40100),  # UDP request/response
        *[tcp(D, 50000 + p, B, p, SYN) for p in range(20, 25)],  # five single-SYN flows
        build_frame(udp_dst=53),                    # not a telemetry report
    ]
    times = [(T0, i * 10_000_000) for i in range(len(frames))]  # 10 ms apart, ns resolution
    write_pcap(path, frames, times=times)
    return path


@pytest.fixture
def capture(tmp_path):
    return synthetic_capture(tmp_path / "synthetic.pcap")


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def test_pipeline_produces_flows_groups_and_summary(capture, tmp_path):
    res = run_pipeline(capture, tmp_path / "out", KEY_1)
    s = res.summary
    assert (s["frames_read"], s["packets_eligible_for_flows"], s["packets_excluded"]) == (12, 11, {"NO_INNER_IPV4": 1})
    assert s["flows"] == 7 and s["flows_by_protocol"] == {"TCP": 6, "UDP": 1}
    assert s["reports_repeated_total"] == 1 and s["single_packet_flows"] == 5
    assert s["flows_by_direction_basis"] == {"FIRST_SEEN": 1, "TCP_SYN": 6}
    assert {by: g["groups"] for by, g in s["groups"].items()} == {"src_host": 2, "dst_host": 2, "host_pair": 3}
    assert s["capture_span_s"] == pytest.approx(0.11)  # all frames, incl. the excluded one at 110 ms
    flows = read_csv(tmp_path / "out" / "flows.csv")
    assert len(flows) == 7 and sum(int(f["packets_total"]) for f in flows) == 11
    tcp = flows[0]
    assert (tcp["packets_fwd"], tcp["packets_bwd"], tcp["tcp_flags_union"]) == ("3", "1", "SYN|ACK")
    assert tcp["dst_port_class"] == "well_known" and tcp["first_seen_rel_ns"] == "0"
    groups = read_csv(tmp_path / "out" / "groups_src_host.csv")
    scanner = max(groups, key=lambda g: int(g["flows"]))
    assert (scanner["flows"], scanner["unique_dst_ports"], float(scanner["entropy_dst_ports_bits"])) == (
        "5", "5", pytest.approx(2.321928094887362))  # log2(5)


def test_sanitized_outputs_contain_no_raw_identifiers(capture, tmp_path):
    run_pipeline(capture, tmp_path / "out", KEY_1)
    for p in (tmp_path / "out").iterdir():
        text = p.read_text(encoding="utf-8")
        assert scan_for_leaks(text, {A, B, C, D}) == {}, p.name
        assert "40001" not in text and "50020" not in text  # raw ephemeral ports
        assert str(REPORT_SWITCH) not in text  # switch IDs are never emitted


def test_rerun_with_the_same_key_is_byte_identical(capture, tmp_path):
    run_pipeline(capture, tmp_path / "a", KEY_1)
    run_pipeline(capture, tmp_path / "b", KEY_1)
    names = sorted(p.name for p in (tmp_path / "a").iterdir())
    assert names == sorted(p.name for p in (tmp_path / "b").iterdir())
    for n in names:
        assert (tmp_path / "a" / n).read_bytes() == (tmp_path / "b" / n).read_bytes(), n


def test_a_new_key_changes_pseudonyms_but_not_aggregates(capture, tmp_path):
    run_pipeline(capture, tmp_path / "a", KEY_1)
    run_pipeline(capture, tmp_path / "b", KEY_2)
    assert (tmp_path / "a" / "flows.csv").read_bytes() != (tmp_path / "b" / "flows.csv").read_bytes()
    assert (tmp_path / "a" / "summary.json").read_bytes() == (tmp_path / "b" / "summary.json").read_bytes()


def test_manifest_hashes_match_the_written_files(capture, tmp_path):
    res = run_pipeline(capture, tmp_path / "out", KEY_1)
    manifest = json.loads((tmp_path / "out" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest == res.manifest
    for name, meta in manifest["outputs"].items():
        assert hashlib.sha256((tmp_path / "out" / name).read_bytes()).hexdigest() == meta["sha256"]
    assert manifest["input"]["sha256"] == hashlib.sha256(capture.read_bytes()).hexdigest()
    assert str(tmp_path) not in json.dumps(manifest)  # no local paths in evidence


def test_raw_identifier_files_are_written_only_on_request(capture, tmp_path):
    run_pipeline(capture, tmp_path / "plain", KEY_1)
    assert not list((tmp_path / "plain").glob("*_raw.csv"))
    res = run_pipeline(capture, tmp_path / "raw", KEY_1, PipelineConfig(write_raw=True))
    raw = read_csv(tmp_path / "raw" / "flows_raw.csv")
    assert raw[0]["src_ip"] == A
    assert res.manifest["outputs"]["flows_raw.csv"]["contains_raw_identifiers"] is True


def test_time_windows_and_groupings_are_configurable(capture, tmp_path):
    res = run_pipeline(capture, tmp_path / "out", KEY_1, PipelineConfig(window_s=0.05, group_by=("src_host",)))
    assert list(res.summary["groups"]) == ["src_host"]
    # flows start at 0, 40 ms (window 0), 60-90 ms (window 1) and 100 ms (window 2)
    assert res.summary["groups"]["src_host"]["windows"] == 3
    assert not (tmp_path / "out" / "groups_dst_host.csv").exists()


@pytest.mark.parametrize("where", ["repo", "synced"])
def test_output_directory_must_be_local_only(capture, tmp_path, where):
    out = REPO_ROOT / "local_outputs" / "phase1_test" if where == "repo" else tmp_path / "OneDrive" / "out"
    with pytest.raises(LocalPathError):
        run_pipeline(capture, out, KEY_1)
    assert not out.exists()


def test_non_telemetry_capture_yields_no_flows_instead_of_guesses(tmp_path):
    res = run_pipeline(SPRINT1_PCAP, tmp_path / "out", KEY_1)
    assert res.summary["flows"] == 0
    assert res.summary["packets_excluded"] == {"NO_INNER_IPV4": res.summary["frames_read"]}


def _cli(*args, **kw):
    return subprocess.run([sys.executable, str(REPO_ROOT / "tools" / "run_phase1_pipeline.py"), *args],
                          capture_output=True, text=True, **kw)


def test_cli_runs_end_to_end_and_prints_only_counts(capture, tmp_path):
    key = tmp_path / "keys" / "anonymization_key.hex"
    r = _cli("--pcap", str(capture), "--out", str(tmp_path / "out"), "--key", str(key), "--create-key",
             "--evidence-dir", str(tmp_path / "evidence"))
    assert r.returncode == 0, r.stderr
    assert "flows: 7" in r.stdout
    assert scan_for_leaks(r.stdout + r.stderr, {A, B, C, D}) == {}
    assert sorted(p.name for p in (tmp_path / "evidence").iterdir()) == [
        "phase1_manifest.json", "phase1_summary.json", "phase1_summary.md"]
    md = (tmp_path / "evidence" / "phase1_summary.md").read_text(encoding="utf-8")
    assert "| Flows | 7 |" in md and "IP-" not in md and "PORT-" not in md
    key_hex = key.read_text(encoding="ascii").strip()
    assert key_hex not in r.stdout + r.stderr
    for p in (tmp_path / "evidence").iterdir():
        assert key_hex not in p.read_text(encoding="utf-8")  # only the fingerprint is recorded
    # second run reuses the key: same pseudonyms
    first = (tmp_path / "out" / "flows.csv").read_bytes()
    assert _cli("--pcap", str(capture), "--out", str(tmp_path / "out"), "--key", str(key)).returncode == 0
    assert (tmp_path / "out" / "flows.csv").read_bytes() == first


def test_cli_refuses_unsafe_output_without_echoing_paths(capture, tmp_path):
    key = tmp_path / "k.hex"
    r = _cli("--pcap", str(capture), "--out", str(REPO_ROOT / "local_outputs" / "x"), "--key", str(key), "--create-key")
    assert r.returncode == 2 and "REFUSED" in r.stderr and str(REPO_ROOT) not in r.stderr


@pytest.mark.parametrize("bad", [["--window-seconds", "0"], ["--idle-timeout", "-5"]])
def test_cli_refuses_invalid_configuration_before_reading_data(capture, tmp_path, bad):
    r = _cli("--pcap", str(capture), "--out", str(tmp_path / "out"), "--key", str(tmp_path / "k.hex"),
             "--create-key", *bad)
    assert r.returncode == 2 and "REFUSED" in r.stderr and "Traceback" not in r.stderr
    assert not (tmp_path / "out").exists()


def test_cli_refuses_a_missing_pcap_cleanly_before_creating_anything(tmp_path):
    key, out = tmp_path / "keys" / "k.hex", tmp_path / "out"
    r = _cli("--pcap", str(tmp_path / "secret-name" / "missing.pcap"), "--out", str(out), "--key", str(key),
             "--create-key")
    assert r.returncode == 2 and "REFUSED" in r.stderr and "Traceback" not in r.stderr
    assert "secret-name" not in r.stderr  # names the role, not the path
    assert not key.exists() and not out.exists()


def test_cli_without_a_key_is_refused(capture, tmp_path):
    env = {k: v for k, v in __import__("os").environ.items() if k != "CIARA_ANON_KEY"}
    r = _cli("--pcap", str(capture), "--out", str(tmp_path / "out"), env=env)
    assert r.returncode == 2 and "No key" in r.stderr


# ---------------------------------------------------------------- Sprint 1 regression

def test_sprint1_walking_skeleton_output_is_unchanged():
    sys.path.insert(0, str(REPO_ROOT / "src"))
    import walking_skeleton as ws
    records = [r for ts, raw in ws.read_pcap(SPRINT1_PCAP) if (r := ws.parse_packet(ts, raw)) is not None]
    result = ws.summarize(records)
    expected = json.loads((REPO_ROOT / "sprint1_output.json").read_text(encoding="utf-8"))
    for k in ("episode", "flow_summaries", "label", "evidence", "rule", "limitations"):
        assert result[k] == expected[k], k
    assert result["label"] == "TCP_SCAN_LIKE"
