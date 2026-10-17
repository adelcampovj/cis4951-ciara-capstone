"""Card #778: group-level features (unique endpoints/ports, traffic statistics, entropy)."""
from __future__ import annotations

import math

import pytest

from ciara.flow_features import flow_features
from ciara.flows import build_flows
from ciara.group_features import GROUP_FEATURE_COLUMNS, group_features, shannon_entropy
from ciara_synthetic import normalized as pkt

S = 1_000_000_000
A, B, C = "192.0.2.1", "198.51.100.2", "203.0.113.7"
H_1_3 = -(1 / 3) * math.log2(1 / 3) - (2 / 3) * math.log2(2 / 3)  # 0.918...


def rows(packets):
    return [flow_features(f) for f in build_flows(packets).flows]


def scan_like():
    # A -> B:80, A -> B:443, A -> C:443 (one SYN each, B:443 answers)
    return rows([pkt(0, A, 40001, B, 80, flags=0x002),
                 pkt(1 * S, A, 40002, B, 443, flags=0x002, ip_len=100),
                 pkt(2 * S, B, 443, A, 40002, flags=0x012),
                 pkt(3 * S, A, 40003, C, 443, flags=0x002)])


@pytest.mark.parametrize("counts, expected", [
    ({"a": 1, "b": 1}, 1.0), ({"a": 4}, 0.0), ({"a": 1, "b": 1, "c": 1, "d": 1}, 2.0),
    ({"a": 3, "b": 1}, 0.8112781244591328), ({}, None)])
def test_shannon_entropy_in_bits(counts, expected):
    assert shannon_entropy(counts) == (None if expected is None else pytest.approx(expected))


def test_group_by_source_host_counts_unique_endpoints_and_ports():
    (g,) = group_features(scan_like(), by="src_host")
    assert (g["group_by"], g["group_key"], g["flows"]) == ("src_host", A, 3)
    assert (g["unique_dst_ips"], g["unique_dst_ports"], g["unique_src_ports"]) == (2, 2, 3)
    assert g["unique_dst_endpoints"] == 3
    assert g["entropy_dst_ports_bits"] == pytest.approx(H_1_3)   # ports 80, 443, 443
    assert g["entropy_dst_ips_bits"] == pytest.approx(H_1_3)     # B, B, C
    assert g["entropy_src_ports_bits"] == pytest.approx(math.log2(3))


def test_group_traffic_statistics():
    (g,) = group_features(scan_like(), by="src_host")
    assert (g["packets_total"], g["bytes_ip_declared_total"]) == (4, 280)  # 60 + (100 + 60) + 60
    assert (g["flows_tcp"], g["flows_udp"], g["flows_other"]) == (3, 0, 0)
    assert (g["flow_packets_max"], g["flow_packets_mean"]) == (2, pytest.approx(4 / 3))
    assert (g["flow_duration_max_s"], g["flow_duration_mean_s"]) == (1.0, pytest.approx(1 / 3))
    assert (g["single_packet_flows"], g["flows_without_bwd_packets"]) == (2, 2)
    assert (g["tcp_syn_only_total"], g["tcp_syn_ack_total"]) == (3, 1)
    assert g["group_duration_s"] == 3.0 and g["packets_per_s"] == pytest.approx(4 / 3)


def test_group_by_destination_host():
    groups = group_features(scan_like(), by="dst_host")
    assert [(g["group_key"], g["flows"], g["unique_dst_ports"]) for g in groups] == [(B, 2, 2), (C, 1, 1)]
    assert groups[0]["unique_src_ips"] == 1 and groups[0]["entropy_dst_ports_bits"] == 1.0


def test_host_pair_groups_ignore_direction():
    r = rows([pkt(0, A, 40001, B, 443), pkt(S, B, 5000, A, 22)])  # two flows, opposite first senders
    (g,) = group_features(r, by="host_pair")
    assert g["group_key"] == f"{A}|{B}" and g["flows"] == 2


def test_fixed_time_windows_aligned_to_capture_start():
    r = rows([pkt(100, A, 1, B, 80), pkt(100 + 5 * S, A, 2, B, 80), pkt(100 + 12 * S, A, 3, B, 80)])
    groups = group_features(r, by="src_host", window_s=10)
    assert [(g["window_index"], g["flows"]) for g in groups] == [(0, 2), (1, 1)]
    assert [g["window_start_ns"] for g in groups] == [100, 100 + 10 * S]
    assert groups[1]["window_end_ns"] == 100 + 20 * S


@pytest.mark.parametrize("window", [0, -1, float("nan"), 1e-12])
def test_window_must_be_positive_even_for_empty_input(window):
    with pytest.raises(ValueError):
        group_features(scan_like(), by="src_host", window_s=window)
    with pytest.raises(ValueError):
        group_features([], by="src_host", window_s=window)  # 0 must not mean "no window"


def test_without_windows_one_window_covers_the_capture():
    (g,) = group_features(scan_like(), by="src_host")
    assert (g["window_index"], g["window_start_ns"], g["window_end_ns"]) == (0, 0, 3 * S)


def test_address_only_flows_do_not_count_as_ports():
    r = rows([pkt(0, A, None, B, None, proto=1)])
    (g,) = group_features(r, by="src_host")
    assert g["unique_dst_ports"] == 0 and g["entropy_dst_ports_bits"] is None
    assert g["flows_other"] == 1


def test_columns_are_stable_and_unknown_grouping_is_rejected():
    (g,) = group_features(scan_like(), by="src_host")
    assert list(g) == GROUP_FEATURE_COLUMNS
    with pytest.raises(ValueError):
        group_features(scan_like(), by="episode")  # episodes are not provided: never invented
    assert group_features([], by="src_host") == []
