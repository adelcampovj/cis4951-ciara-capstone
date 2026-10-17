"""Card #746: flow-level features (counts, bytes, duration, direction, rates, TCP flags)."""
from __future__ import annotations

import math
from dataclasses import replace

import pytest

from ciara.flow_features import FLOW_FEATURE_COLUMNS, flow_features
from ciara.flows import build_flows
from ciara_synthetic import normalized as pkt

S = 1_000_000_000
A, B = "192.0.2.1", "198.51.100.2"
SYN, ACK, FIN, RST, PSH = 0x002, 0x010, 0x001, 0x004, 0x008


def features(packets):
    flows = build_flows(packets).flows
    assert len(flows) == 1
    return flow_features(flows[0])


def handshake():
    return [pkt(0, A, 40001, B, 443, flags=SYN, ip_len=60),
            pkt(1 * S, B, 443, A, 40001, flags=SYN | ACK, ip_len=40),
            pkt(3 * S, A, 40001, B, 443, flags=ACK, ip_len=100)]


def test_counts_bytes_and_duration_by_direction():
    f = features(handshake())
    assert (f["packets_total"], f["packets_fwd"], f["packets_bwd"]) == (3, 2, 1)
    assert (f["bytes_ip_declared_total"], f["bytes_ip_declared_fwd"], f["bytes_ip_declared_bwd"]) == (200, 160, 40)
    assert f["duration_s"] == 3.0
    assert (f["first_seen_ns"], f["last_seen_ns"]) == (0, 3 * S)


def test_packet_length_statistics():
    f = features(handshake())
    assert (f["pkt_len_min"], f["pkt_len_max"]) == (40, 100)
    assert f["pkt_len_mean"] == pytest.approx(200 / 3)
    assert f["pkt_len_std"] == pytest.approx(math.sqrt(((60 - 200 / 3) ** 2 + (40 - 200 / 3) ** 2 + (100 - 200 / 3) ** 2) / 3))
    assert (f["fwd_pkt_len_mean"], f["bwd_pkt_len_mean"]) == (80.0, 40.0)
    assert (f["fwd_pkt_len_min"], f["fwd_pkt_len_max"], f["fwd_pkt_len_std"]) == (60, 100, 20.0)


def test_inter_arrival_times_overall_and_per_direction():
    f = features(handshake())
    assert (f["iat_min_s"], f["iat_max_s"], f["iat_mean_s"], f["iat_std_s"]) == (1.0, 2.0, 1.5, 0.5)
    assert (f["fwd_iat_mean_s"], f["fwd_iat_min_s"], f["fwd_iat_max_s"]) == (3.0, 3.0, 3.0)
    assert f["bwd_iat_mean_s"] is None  # one backward packet: no gap to measure


def test_rates_and_direction_ratio():
    f = features(handshake())
    assert f["packets_per_s"] == 1.0
    assert f["bytes_per_s"] == pytest.approx(200 / 3)
    assert f["bwd_fwd_packet_ratio"] == 0.5


def test_tcp_flag_counts():
    f = features(handshake())
    assert (f["tcp_syn_total"], f["tcp_syn_fwd"], f["tcp_syn_bwd"]) == (2, 1, 1)
    assert (f["tcp_ack_total"], f["tcp_ack_fwd"], f["tcp_ack_bwd"]) == (2, 1, 1)
    assert f["tcp_fin_total"] == f["tcp_rst_total"] == f["tcp_psh_total"] == 0
    assert (f["tcp_syn_only"], f["tcp_syn_ack"]) == (1, 1)
    assert f["tcp_flags_union"] == "SYN|ACK"


def test_direction_basis_reports_what_the_first_packet_shows():
    assert features(handshake())["direction_basis"] == "TCP_SYN"
    assert features(handshake()[1:])["direction_basis"] == "TCP_SYN_ACK"
    assert features(handshake()[2:])["direction_basis"] == "FIRST_SEEN"
    assert features([pkt(0, proto=17)])["direction_basis"] == "FIRST_SEEN"


def test_single_packet_flow_has_no_rates_or_gaps():
    f = features([pkt(5, flags=SYN | FIN | RST | PSH | 0x100)])
    assert f["duration_s"] == 0.0
    assert f["packets_per_s"] is None and f["bytes_per_s"] is None  # never divide by an invented epsilon
    assert f["iat_mean_s"] is None and f["pkt_len_std"] == 0.0
    assert f["tcp_flags_union"] == "FIN|SYN|RST|PSH|NS_AE"


def test_udp_flow_has_no_tcp_flag_features():
    f = features([pkt(0, proto=17), pkt(S, B, 443, A, 40001, proto=17)])
    assert f["protocol"] == 17
    assert f["tcp_syn_total"] is None and f["tcp_flags_union"] is None


def test_repeated_reports_are_counted_not_removed():
    p = pkt(0, ip_id=7, seq=1, ack=2)
    f = features([p, replace(p, capture_time_ns=10), pkt(20, ip_id=8)])
    assert (f["packets_total"], f["inner_packets_distinct"], f["reports_repeated"]) == (3, 2, 1)


def test_byte_counts_use_declared_length_and_flag_truncated_copies():
    f = features([pkt(0, ip_len=1500, captured_len=100), pkt(1, ip_len=60)])
    assert f["bytes_ip_declared_total"] == 1560
    assert f["bytes_ip_captured_total"] == 160
    assert f["inner_truncated_copies"] == 1


def test_telemetry_context():
    f = features([pkt(0, latency=10, report_switch=1), pkt(1, latency=30, report_switch=2),
                  pkt(2, latency=20, report_switch=1, status="TRUNCATED")])
    assert f["reporting_switches"] == 2
    assert (f["hop_latency_raw_min"], f["hop_latency_raw_max"], f["hop_latency_raw_mean"]) == (10, 30, 20.0)
    assert f["reports_non_pass"] == 1


def test_columns_are_stable_and_complete():
    f = features(handshake())
    assert list(f) == FLOW_FEATURE_COLUMNS
    assert len(set(FLOW_FEATURE_COLUMNS)) == len(FLOW_FEATURE_COLUMNS)
