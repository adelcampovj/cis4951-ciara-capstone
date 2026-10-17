"""Card #779: consistent anonymization and data protection.

Test names carry the NIST SP 800-53 Rev. 5 control each one supports
(mapping: docs/sprint-3/DATA_PROTECTION_NIST.md).
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess

import pytest

from ciara.anonymize import (AnonymizationError, Anonymizer, generate_key_file, key_fingerprint,
                             load_key, port_class, sanitize_flow_row, sanitize_group_row, scan_for_leaks)
from ciara.flow_features import flow_features
from ciara.flows import build_flows
from ciara.group_features import group_features
from ciara.local_paths import REPO_ROOT, LocalPathError, raw_output_dir, sponsor_pcap
from ciara.pcap_reader import MAX_RECORD_LEN, PcapFormatError, iter_pcap
from ciara_synthetic import normalized as pkt

KEY_1, KEY_2 = bytes(range(32)), bytes(range(1, 33))
A, B = "192.0.2.1", "198.51.100.2"
S = 1_000_000_000


def flow_rows():
    return [flow_features(f) for f in build_flows(
        [pkt(5 * S, A, 40001, B, 443), pkt(6 * S, B, 443, A, 40001), pkt(7 * S, A, 40002, B, 80)]).flows]


# ---------------------------------------------------------------- SI-19 de-identification

def test_si19_same_value_and_key_give_the_same_pseudonym_across_runs():
    assert Anonymizer(KEY_1).ip(A) == Anonymizer(KEY_1).ip(A)
    assert re.fullmatch(r"IP-[0-9a-f]{12}", Anonymizer(KEY_1).ip(A))
    assert re.fullmatch(r"PORT-[0-9a-f]{12}", Anonymizer(KEY_1).port(443))


def test_si19_namespaces_do_not_collide():
    an = Anonymizer(KEY_1)
    assert an.pseudonym("IP", "1")[3:] != an.pseudonym("PORT", "1")[5:]


def test_si19_flow_row_has_no_raw_endpoints_and_relative_time():
    an = Anonymizer(KEY_1)
    rows = flow_rows()
    s = sanitize_flow_row(rows[0], an, capture_start_ns=5 * S)
    text = repr(s)
    assert A not in text and B not in text and "40001" not in text
    assert s["src_host"] == an.ip(A) and s["dst_port"] == an.port(443)
    assert (s["src_port_class"], s["dst_port_class"]) == ("registered", "well_known")
    assert (s["first_seen_rel_ns"], s["last_seen_rel_ns"]) == (0, 1 * S)
    assert "first_seen_ns" not in s and "src_ip" not in s
    assert s["packets_total"] == 2  # analytic features are kept unchanged


def test_si19_group_rows_are_pseudonymized_for_every_grouping():
    an = Anonymizer(KEY_1)
    rows = flow_rows()
    for by in ("src_host", "dst_host", "host_pair"):
        for g in group_features(rows, by=by):
            s = sanitize_group_row(g, an, capture_start_ns=5 * S)
            assert A not in repr(s) and B not in repr(s)
            assert s["window_start_rel_ns"] == 0
    (pair,) = group_features(rows, by="host_pair")
    s = sanitize_group_row(pair, an, capture_start_ns=5 * S)
    assert s["group_key"] == "|".join(sorted((an.ip(A), an.ip(B))))


@pytest.mark.parametrize("port, cls", [(None, None), (0, "well_known"), (1023, "well_known"),
                                       (1024, "registered"), (49151, "registered"), (49152, "dynamic"),
                                       (65535, "dynamic")])
def test_si19_port_class_keeps_only_coarse_service_information(port, cls):
    assert port_class(port) == cls


# ---------------------------------------------------------------- SC-12 / SC-13 keys and crypto

def test_sc13_pseudonyms_are_keyed_not_plain_hashes():
    an = Anonymizer(KEY_1)
    assert an.ip(A)[3:] != hashlib.sha256(A.encode()).hexdigest()[:12]
    assert an.port(443)[5:] != hashlib.sha256(b"443").hexdigest()[:12]


def test_sc12_key_rotation_makes_pseudonyms_unlinkable():
    assert Anonymizer(KEY_1).ip(A) != Anonymizer(KEY_2).ip(A)


def test_sc12_key_file_is_generated_once_and_loaded(tmp_path):
    p = tmp_path / "anonymization_key.hex"
    generate_key_file(p)
    text = p.read_text(encoding="ascii").strip()
    assert re.fullmatch(r"[0-9a-f]{64}", text)
    assert load_key(p) == bytes.fromhex(text)
    with pytest.raises(AnonymizationError):
        generate_key_file(p)  # never overwrite: that would silently break consistency
    assert load_key(p) == bytes.fromhex(text)


def test_sc12_key_fingerprint_identifies_without_revealing(tmp_path):
    fp = key_fingerprint(KEY_1)
    assert fp == key_fingerprint(KEY_1) != key_fingerprint(KEY_2)
    assert KEY_1.hex() not in fp and len(fp) == 16


@pytest.mark.parametrize("content", ["abc", "zz" * 32, "00" * 16])
def test_sc12_malformed_or_short_keys_are_rejected(tmp_path, content):
    p = tmp_path / "anonymization_key.hex"
    p.write_text(content, encoding="ascii")
    with pytest.raises(AnonymizationError):
        load_key(p)


def test_sc12_short_keys_are_rejected_in_code():
    with pytest.raises(AnonymizationError):
        Anonymizer(b"short")


# ---------------------------------------------------------------- AC-4 information flow

def test_ac4_key_file_refused_inside_repository_or_synced_folder(tmp_path):
    with pytest.raises(LocalPathError):
        generate_key_file(REPO_ROOT / "validation" / "anonymization_key.hex")
    with pytest.raises(LocalPathError):
        generate_key_file(tmp_path / "OneDrive" / "anonymization_key.hex")
    assert not (REPO_ROOT / "validation" / "anonymization_key.hex").exists()


def test_ac4_sanitizer_fails_closed_on_unknown_columns():
    row = dict(flow_rows()[0], new_unreviewed_column="x")
    with pytest.raises(AnonymizationError, match="new_unreviewed_column"):
        sanitize_flow_row(row, Anonymizer(KEY_1), 0)


def test_ac4_column_policy_was_reviewed_for_exactly_the_current_feature_columns():
    from ciara.anonymize import FLOW_COLUMN_POLICY, GROUP_COLUMN_POLICY
    from ciara.flow_features import FLOW_FEATURE_COLUMNS
    from ciara.group_features import GROUP_FEATURE_COLUMNS
    assert set(FLOW_COLUMN_POLICY) == set(FLOW_FEATURE_COLUMNS)
    assert set(GROUP_COLUMN_POLICY) == set(GROUP_FEATURE_COLUMNS)


def test_ac4_leak_scan_finds_identifier_shaped_strings_without_echoing_them():
    findings = scan_for_leaks(f"a,{A},b\nmac 02:00:00:00:00:01\nIP-0123456789ab", raw_values={B})
    assert findings == {"ipv4_shaped": 1, "mac_shaped": 1}
    assert scan_for_leaks(f"x {B} y", raw_values={B}) == {"ipv4_shaped": 1, "known_raw_value": 1}
    assert scan_for_leaks("switch 3735928559", raw_values={"3735928559"}) == {"known_raw_value": 1}
    assert scan_for_leaks("1.5,0.25,3.12.10,IP-ab12", raw_values=set()) == {}


def test_ac4_repository_results_contain_no_identifier_shaped_strings():
    files = [p for p in (REPO_ROOT / "validation").rglob("*") if p.is_file()]
    assert files
    for p in files:
        assert scan_for_leaks(p.read_text(encoding="utf-8"), set()) == {}, p.name


@pytest.mark.parametrize("where", ["repo", "synced"])
def test_ac4_raw_output_directory_refused_in_repository_or_synced_folder(monkeypatch, tmp_path, where):
    target = REPO_ROOT / "local_outputs" / "ac4_test" if where == "repo" else tmp_path / "OneDrive" / "raw"
    monkeypatch.setenv("CIARA_LOCAL_OUT", str(target))
    with pytest.raises(LocalPathError):
        raw_output_dir()
    assert not target.exists()


def test_ac4_sponsor_pcap_path_refused_inside_repository(monkeypatch):
    monkeypatch.setenv("CIARA_PCAP", str(REPO_ROOT / "data" / "synthetic" / "sprint1_scan_like.pcap"))
    with pytest.raises(LocalPathError):
        sponsor_pcap()


@pytest.mark.parametrize("path, ignored", [
    ("capture.pcap", True), ("x/capture.pcapng", True), ("int_extension_fullframe_v7.lua", True),
    ("flows.csv", True), ("out/groups_src_host.csv", True), ("phase1/manifest.json", True),
    ("flows_raw.csv", True), ("lua_reference_all.tsv", True), ("keys/anonymization_key.hex", True),
    ("validation/results/sprint-3/phase1_summary.json", False), ("data/synthetic/sprint1_scan_like.pcap", False)])
def test_ac4_gitignore_is_a_second_line_of_defence(path, ignored):
    git = shutil.which("git")
    if git is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("git checkout not available")
    r = subprocess.run([git, "-C", str(REPO_ROOT), "check-ignore", "-q", "--no-index", path])
    assert (r.returncode == 0) is ignored


# ---------------------------------------------------------------- SI-10 input validation

def test_si10_oversized_pcap_record_is_rejected_before_allocation(tmp_path):
    p = tmp_path / "huge.pcap"
    p.write_bytes(b"\x4d\x3c\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)
                  + struct.pack("<IIII", 0, 0, MAX_RECORD_LEN + 1, MAX_RECORD_LEN + 1))
    with pytest.raises(PcapFormatError, match="safety limit"):
        list(iter_pcap(p))


# ---------------------------------------------------------------- SI-11 error handling

def test_si11_collision_error_does_not_reveal_values():
    an = Anonymizer(KEY_1, digest_chars=1)  # 16 buckets: a collision is certain
    with pytest.raises(AnonymizationError) as exc:
        for i in range(100):
            an.ip(f"10.0.0.{i}")
    assert "10.0.0." not in str(exc.value)


def test_si11_path_errors_name_the_role_not_the_path(tmp_path):
    with pytest.raises(LocalPathError) as exc:
        generate_key_file(tmp_path / "OneDrive" / "secret-name" / "k.hex")
    assert "secret-name" not in str(exc.value)
