"""Synthetic CIARA telemetry frame builders shared by the tests.

Addresses come from documentation ranges (RFC 5737); identifiers are made up.
No sponsor data is embedded.
"""
from __future__ import annotations

import socket
import struct

from ciara.packet_record import NormalizedPacket

MAC_A, MAC_B = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
REPORT_SWITCH = 0x0A0B0C0D
HOP_SWITCH = 0x00000011
TEL_OFFSET = 14 + 4 + 20 + 8  # one outer VLAN tag


def eth(vlans, ethertype=0x0800) -> bytes:
    b = MAC_A + MAC_B
    for tpid, vid in vlans:
        b += struct.pack("!HH", tpid, vid)
    return b + struct.pack("!H", ethertype)


def ipv4(total_len, proto, src, dst, ident=0x1234, ttl=64, flags_frag=0x4000) -> bytes:
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ident, flags_frag, ttl, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))


def hop_words(sw=HOP_SWITCH, ing=1, egr=2, lat=0xFFFFFFFF, qid=0, qocc=0x123, its=1000, ets=2391):
    return [sw, (ing << 16) | egr, lat, (qid << 24) | qocc, its, ets]


def int_block(shim_len_words=9, hop_ml=6, bitmap=0xFC, hops=None, remaining=9, dscp=0, rsvd_instr=0) -> bytes:
    hops = [hop_words()] if hops is None else hops
    shim = bytes([1, 0, shim_len_words, dscp << 2])
    md = bytes([0x10, 0x00, hop_ml & 0x1F, remaining, bitmap, rsvd_instr, 0, 0])
    return shim + md + b"".join(struct.pack("!I", w) for hop in hops for w in hop)


def build_frame(*, outer_vlans=((0x8100, 10),), inner_vlans=((0x8100, 20),), inner_ethertype=0x0800,
                inner_proto=6, tcp_doff_words=5, tcp_flags=0x010, int_bytes=None, payload=b"",
                report_word0=bytes([0x14, 0x00, 0x00, 0x40]), udp_dst=5900,
                outer_len_adjust=-4, inner_ip_total=None, inner_src="192.0.2.1",
                inner_dst="198.51.100.2", sport=None, dport=None, ip_ident=0x1234) -> bytes:
    int_bytes = int_block() if int_bytes is None else int_bytes
    if inner_proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport or 40001, dport or 443, 0x01020304, 0x05060708,
                         tcp_doff_words << 4, tcp_flags, 512, 0xBEEF, 0)
    elif inner_proto == 17:
        l4 = struct.pack("!HHHH", sport or 40100, dport or 53, 8 + len(int_bytes) + len(payload), 0xCAFE)
    else:
        l4 = bytes(8)
    l3_payload = l4 + int_bytes + payload
    total = 20 + len(l3_payload) if inner_ip_total is None else inner_ip_total
    inner = eth(inner_vlans, inner_ethertype) + ipv4(total, inner_proto, inner_src, inner_dst,
                                                    ident=ip_ident) + l3_payload
    report = report_word0 + struct.pack("!III", REPORT_SWITCH, 77, 5000)
    udp_payload = report + inner
    declared_ip = 20 + 8 + len(udp_payload) + outer_len_adjust
    return (eth(outer_vlans) + ipv4(declared_ip, 17, "203.0.113.5", "203.0.113.9")
            + struct.pack("!HHHH", 40000, udp_dst, declared_ip - 20, 0) + udp_payload)


def write_pcap(path, frames, magic=b"\x4d\x3c\xb2\xa1", linktype=1, times=None) -> None:
    """``times``: optional (seconds, fraction) per frame; default one second apart."""
    out = magic + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, linktype)
    for n, data in enumerate(frames):
        sec, frac = times[n] if times else (1_700_000_000 + n, n)
        out += struct.pack("<IIII", sec, frac, len(data), len(data)) + data
    path.write_bytes(out)


def normalized(t_ns, src="192.0.2.1", sport=40001, dst="198.51.100.2", dport=443, *, proto=6,
               flags=0x010, ip_len=60, captured_len=None, frame=None, ip_id=1, seq=None, ack=None,
               report_switch=REPORT_SWITCH, latency=1391, mf=0, frag_offset=0,
               status="PASS") -> NormalizedPacket:
    """A NormalizedPacket as the decoder would produce it (Sprint 3 flow/feature tests)."""
    tcp = proto == 6
    return NormalizedPacket(
        frame_number=frame, capture_time_ns=t_ns, parse_status=status, parse_reason="OK",
        inner_src_ip=src, inner_dst_ip=dst, inner_protocol=proto,
        inner_src_port=sport, inner_dst_port=dport, inner_tcp_flags=flags if tcp else None,
        inner_ip_id=ip_id, inner_ttl=64, inner_tcp_seq=seq if tcp else None,
        inner_tcp_ack=ack if tcp else None, inner_l4_checksum=0,
        captured_frame_len=200, inner_ipv4_captured_len=ip_len if captured_len is None else captured_len,
        inner_ipv4_total_length_declared=ip_len, inner_udp_length_declared=None if tcp else ip_len - 20,
        inner_tcp_data_offset_bytes=20 if tcp else None,
        report_switch_id=report_switch, report_sequence_number=1, report_ingress_timestamp=1,
        int_hop_count=1, first_hop_switch_id=HOP_SWITCH, first_hop_latency_lua=latency,
        first_hop_latency_onwire=0xFFFFFFFF,
        inner_ip_more_fragments=mf, inner_ip_fragment_offset=frag_offset,
    )


def edge_case_frames() -> dict[str, bytes]:
    """Named synthetic frames covering decoder paths the sponsor sample never exercises."""
    full = build_frame()
    two_hops = int_block(shim_len_words=3 + 12, hops=[hop_words(sw=1), hop_words(sw=2, its=7, ets=3)])
    return {
        "valid_tcp": full,
        "valid_udp": build_frame(inner_proto=17),
        "tcp_data_offset_32": build_frame(tcp_doff_words=8),
        "qinq_outer_and_inner": build_frame(outer_vlans=((0x88A8, 100), (0x8100, 10)),
                                            inner_vlans=((0x9100, 7), (0x8100, 20))),
        "no_vlans": build_frame(outer_vlans=(), inner_vlans=()),
        "stale_outer_len_minus_40": build_frame(outer_len_adjust=-40),
        "outer_len_overstated": build_frame(outer_len_adjust=+100),
        "two_hops": build_frame(int_bytes=two_hops),
        "two_hops_truncated_mid_second": build_frame(int_bytes=two_hops)[:-10],
        "int_stack_truncated_3_bytes": full[:-3],
        "report_truncated": full[:TEL_OFFSET + 10],
        "report_without_inner_eth": full[:TEL_OFFSET + 16 + 13],
        "int_headers_truncated": full[:TEL_OFFSET + 16 + 18 + 20 + 20 + 6],
        "bitmap_exceeds_hop_ml": build_frame(int_bytes=int_block(
            shim_len_words=3 + 8, hop_ml=4,
            hops=[[0x01, (5 << 16) | 6, 0x77, 0x00000009], [0x02, 0x00030004, 0x88, 0x0000000A]])),
        "hop_ml_exceeds_bitmap": build_frame(int_bytes=int_block(
            shim_len_words=3 + 7, hop_ml=7, hops=[hop_words() + [0xDEADBEEF]])),
        "timestamp_wraparound": build_frame(int_bytes=int_block(hops=[hop_words(its=0xFFFFFF00, ets=0x10)])),
        "latency_without_timestamps": build_frame(int_bytes=int_block(
            shim_len_words=3 + 3, hop_ml=3, bitmap=0xE0, hops=[[0x01, 0x00010002, 777]])),
        "bits_6_and_7": build_frame(int_bytes=int_block(
            shim_len_words=3 + 8, hop_ml=8, bitmap=0xFF, hops=[hop_words() + [0xAAAA0001, 0xBBBB0002]])),
        "reserved_instruction_bits": build_frame(int_bytes=int_block(rsvd_instr=0x80)),
        "empty_int_stack": build_frame(int_bytes=int_block(shim_len_words=3, hops=[])),
        "shim_length_2": build_frame(int_bytes=int_block(shim_len_words=2, hops=[])),
        "hop_ml_zero": build_frame(int_bytes=int_block(hop_ml=0)),
        "report_flags_all_set": build_frame(report_word0=bytes([0x14, 0xFF, 0xFF, 0xFF])),
        "inner_ipv6_ethertype": build_frame(inner_ethertype=0x86DD),
        "inner_icmp": build_frame(inner_proto=1),
        "udp_dst_not_5900": build_frame(udp_dst=53),
        "inner_declared_len_1500": build_frame(payload=bytes(40), inner_ip_total=1500),
    }
