"""Normalized packet representation: the boundary between CIARA decoding and
Sprint 3 flow construction (``flows.py``).

One record per telemetry report frame.  Deliberately:
  * no single ``packet_length`` -- each length concept is its own field;
  * no deduplication -- identifiers and timing are kept so a later stage can
    study repeated reports (DEDUPLICATION POLICY = NOT YET JUSTIFIED);
  * no labels.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .int_decoder import DecodedFrame


@dataclass(frozen=True)
class NormalizedPacket:
    frame_number: int | None
    capture_time_ns: int | None
    parse_status: str
    parse_reason: str
    # inner (original) packet identity
    inner_src_ip: str | None
    inner_dst_ip: str | None
    inner_protocol: int | None
    inner_src_port: int | None
    inner_dst_port: int | None
    inner_tcp_flags: int | None
    inner_ip_id: int | None
    inner_ttl: int | None
    inner_tcp_seq: int | None
    inner_tcp_ack: int | None
    inner_l4_checksum: int | None
    # lengths, kept separate on purpose
    captured_frame_len: int
    inner_ipv4_captured_len: int | None
    inner_ipv4_total_length_declared: int | None
    inner_udp_length_declared: int | None
    inner_tcp_data_offset_bytes: int | None
    # telemetry context
    report_switch_id: int | None
    report_sequence_number: int | None
    report_ingress_timestamp: int | None
    int_hop_count: int | None
    first_hop_switch_id: int | None
    first_hop_latency_lua: int | None
    first_hop_latency_onwire: int | None
    # Sprint 3 (flow building): fragment state decides whether L4 ports exist
    inner_ip_more_fragments: int | None = None
    inner_ip_fragment_offset: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def to_normalized(d: DecodedFrame) -> NormalizedPacket:
    i, r, ln = d.inner, d.report, d.lengths
    hop = d.hops[0] if d.hops else None
    return NormalizedPacket(
        frame_number=d.frame_number,
        capture_time_ns=d.capture_time_ns,
        parse_status=d.status.value,
        parse_reason=d.reason,
        inner_src_ip=i.src_ip if i else None,
        inner_dst_ip=i.dst_ip if i else None,
        inner_protocol=i.protocol if i else None,
        inner_src_port=i.src_port if i else None,
        inner_dst_port=i.dst_port if i else None,
        inner_tcp_flags=i.tcp_flags if i else None,
        inner_ip_id=i.ip_id if i else None,
        inner_ttl=i.ttl if i else None,
        inner_tcp_seq=i.tcp_seq if i else None,
        inner_tcp_ack=i.tcp_ack if i else None,
        inner_l4_checksum=i.l4_checksum if i else None,
        captured_frame_len=ln.captured_frame_len,
        inner_ipv4_captured_len=ln.inner_ipv4_captured_len,
        inner_ipv4_total_length_declared=ln.inner_ipv4_total_length_declared,
        inner_udp_length_declared=ln.inner_udp_length_declared,
        inner_tcp_data_offset_bytes=ln.inner_tcp_data_offset_bytes,
        report_switch_id=r.switch_id if r else None,
        report_sequence_number=r.sequence_number if r else None,
        report_ingress_timestamp=r.ingress_timestamp if r else None,
        int_hop_count=d.hop_count,
        first_hop_switch_id=hop.switch_id if hop else None,
        first_hop_latency_lua=hop.hop_latency_lua if hop else None,
        first_hop_latency_onwire=hop.hop_latency_onwire if hop else None,
        inner_ip_more_fragments=i.ip_more_fragments if i else None,
        inner_ip_fragment_offset=i.ip_fragment_offset if i else None,
    )
