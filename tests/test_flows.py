"""Card #745: bidirectional flow builder over decoded inner packet headers."""
from __future__ import annotations

from dataclasses import replace

import pytest

from ciara.flows import FlowConfig, build_flows
from ciara_synthetic import normalized as pkt

S = 1_000_000_000  # one second in ns
A, B, C = "192.0.2.1", "198.51.100.2", "203.0.113.7"


def test_both_directions_of_a_5_tuple_form_one_flow():
    res = build_flows([pkt(0, A, 40001, B, 443), pkt(1000, B, 443, A, 40001), pkt(2000, A, 40001, B, 443)])
    assert len(res.flows) == 1
    f = res.flows[0]
    assert (f.protocol, f.src_ip, f.src_port, f.dst_ip, f.dst_port) == (6, A, 40001, B, 443)
    assert f.directions == ["fwd", "bwd", "fwd"]


def test_forward_direction_is_the_first_observed_packet_by_capture_time():
    # file order puts the reply first, but its capture time is later
    res = build_flows([pkt(5000, B, 443, A, 40001, frame=1), pkt(1000, A, 40001, B, 443, frame=2)])
    f = res.flows[0]
    assert (f.src_ip, f.src_port) == (A, 40001)
    assert [p.frame_number for p in f.packets] == [2, 1]
    assert f.first_seen_ns == 1000 and f.last_seen_ns == 5000


def test_equal_capture_times_keep_file_order():
    res = build_flows([pkt(7, B, 443, A, 40001, frame=1), pkt(7, A, 40001, B, 443, frame=2)])
    assert res.flows[0].src_ip == B


def test_protocol_and_ports_separate_flows():
    res = build_flows([
        pkt(0, A, 40001, B, 443),
        pkt(1, A, 40001, B, 443, proto=17),  # same endpoints, UDP
        pkt(2, A, 40002, B, 443),            # different source port
        pkt(3, A, 40001, C, 443),            # different responder
    ])
    assert len(res.flows) == 4
    assert [f.flow_id for f in res.flows] == [0, 1, 2, 3]  # creation (time) order


def test_idle_timeout_starts_a_new_flow():
    cfg = FlowConfig(idle_timeout_s=10, active_timeout_s=1000)
    res = build_flows([pkt(0), pkt(10 * S), pkt(20 * S + 1)], cfg)  # gap of exactly 10 s stays
    assert [len(f.packets) for f in res.flows] == [2, 1]
    assert [f.end_reason for f in res.flows] == ["IDLE_TIMEOUT", "END_OF_CAPTURE"]


def test_active_timeout_caps_flow_lifetime():
    cfg = FlowConfig(idle_timeout_s=100, active_timeout_s=15)
    res = build_flows([pkt(t * S) for t in (0, 5, 10, 15, 16, 20)], cfg)
    assert [len(f.packets) for f in res.flows] == [4, 2]
    assert res.flows[0].end_reason == "ACTIVE_TIMEOUT"


@pytest.mark.parametrize("idle, active", [(0, 10), (10, 0), (-1, 10), (float("nan"), 10)])
def test_timeouts_must_be_positive(idle, active):
    with pytest.raises(ValueError):
        FlowConfig(idle_timeout_s=idle, active_timeout_s=active)


def test_new_flow_after_timeout_takes_direction_from_its_own_first_packet():
    cfg = FlowConfig(idle_timeout_s=1, active_timeout_s=100)
    res = build_flows([pkt(0, A, 40001, B, 443), pkt(5 * S, B, 443, A, 40001)], cfg)
    assert [f.src_ip for f in res.flows] == [A, B]


def test_ineligible_packets_are_counted_not_guessed():
    no_inner = replace(pkt(0), inner_src_ip=None, inner_dst_ip=None, inner_protocol=None,
                       inner_src_port=None, inner_dst_port=None)
    no_ports = replace(pkt(1), inner_src_port=None, inner_dst_port=None)
    later_fragment = pkt(2, mf=0, frag_offset=185)
    no_time = pkt(None)
    res = build_flows([no_inner, no_ports, later_fragment, no_time, pkt(3)])
    assert dict(res.excluded) == {"NO_INNER_IPV4": 1, "INNER_L4_PORTS_MISSING": 1,
                                  "NON_FIRST_FRAGMENT": 1, "NO_CAPTURE_TIME": 1}
    assert res.packets_in == 5 and sum(len(f.packets) for f in res.flows) == 1


def test_first_fragment_keeps_its_ports_and_joins_the_flow():
    res = build_flows([pkt(0, mf=1, frag_offset=0), pkt(1)])
    assert len(res.flows) == 1 and len(res.flows[0].packets) == 2


def test_non_tcp_udp_protocols_form_address_only_flows():
    icmp = [replace(pkt(t, s, None, d, None), inner_protocol=1, inner_tcp_flags=None)
            for t, s, d in ((0, A, B), (1, B, A))]
    res = build_flows(icmp)
    f = res.flows[0]
    assert (f.protocol, f.src_port, f.dst_port, f.directions) == (1, None, None, ["fwd", "bwd"])


def test_every_eligible_packet_lands_in_exactly_one_flow():
    packets = [pkt(i * 1000, A if i % 3 else B, 40000 + i % 7, B if i % 3 else A, 443, frame=i)
               for i in range(200)]
    res = build_flows(packets, FlowConfig(idle_timeout_s=0.000002, active_timeout_s=1))
    seen = [p.frame_number for f in res.flows for p in f.packets]
    assert sorted(seen) == list(range(200))


def test_repeated_reports_are_not_deduplicated():
    same = pkt(0, ip_id=99)
    res = build_flows([same, replace(same, capture_time_ns=10, frame_number=2)])
    assert len(res.flows[0].packets) == 2  # dedup policy is NOT YET JUSTIFIED (Sprint 2 §5)


def test_output_is_deterministic():
    packets = [pkt(i * 7 % 50, A, 40000 + i % 5, B, 443, frame=i) for i in range(50)]
    a = build_flows(packets)
    b = build_flows(list(reversed(packets)))
    sig = lambda r: [(f.flow_id, f.src_port, [p.frame_number for p in f.packets]) for f in r.flows]
    assert sig(a) == sig(b)
