"""Unit tests for the CIARA INT decoder using SYNTHETIC frames only
(builders in ciara_synthetic.py).  No sponsor data is needed or embedded.
"""
from __future__ import annotations

import struct

import pytest

from ciara.int_decoder import ParseStatus, candidate_spec_report_flags, decode_frame
from ciara.lua_parity import NOT_IMPLEMENTED, PASS, FieldSpec, compare_field, normalize
from ciara.packet_record import NormalizedPacket, to_normalized
from ciara.pcap_reader import PcapFormatError, iter_pcap
from ciara.sanitize import Tokenizer

from ciara_synthetic import HOP_SWITCH, REPORT_SWITCH, TEL_OFFSET, build_frame, hop_words, int_block


# ---------------------------------------------------------------- valid frame

def test_valid_frame_decodes_every_lua_field():
    d = decode_frame(build_frame(), frame_number=1)
    assert (d.status, d.reason, d.warnings) == (ParseStatus.PASS, "OK", [])
    assert d.lua_dissects_inner
    r = d.report
    assert (r.version, r.length_bytes, r.next_proto, r.rep_md_bits, r.reserved_1) == (1, 16, 0, 0, 0)
    assert (r.drop, r.queue, r.flow, r.hw_id) == (0, 1, 0, 0)  # Lua bit positions for byte3=0x40
    assert (r.switch_id, r.sequence_number, r.ingress_timestamp) == (REPORT_SWITCH, 77, 5000)
    assert len(r.raw_header) == 16 and r.raw_header[:4] == bytes([0x14, 0, 0, 0x40])
    assert (d.shim.type, d.shim.length_words, d.shim.dscp, d.shim.reserved_2) == (1, 9, 0, 0)
    m = d.metadata
    assert (m.version, m.hop_ml, m.remaining_hop_count) == (1, 6, 9)
    assert m.instruction_bits == (1, 1, 1, 1, 1, 1, 0, 0)
    assert d.hop_count == 1
    h = d.hops[0]
    assert h.complete and h.switch_id == HOP_SWITCH and (h.ingress_port, h.egress_port) == (1, 2)
    assert (h.queue_id, h.queue_occupancy) == (0, 0x123)
    assert (h.ingress_timestamp, h.egress_timestamp) == (1000, 2391)
    assert h.hop_latency_onwire == 0xFFFFFFFF          # raw on-wire value kept
    assert h.hop_latency_lua == 1391 and h.hop_latency_from_timestamps
    i = d.inner
    assert (i.protocol, i.src_port, i.dst_port, i.tcp_flags) == (6, 40001, 443, 0x010)
    assert (i.src_ip, i.dst_ip) == ("192.0.2.1", "198.51.100.2")


def test_metadata_header_bit_positions_follow_lua():
    frame = bytearray(build_frame())
    md = TEL_OFFSET + 16 + 18 + 20 + 20 + 4
    frame[md] = 0b0001_0111        # version 1, replication 1, copy 1, exceeded 1
    frame[md + 1] = 0b1000_0001    # M=1, reserved bits non-zero
    d = decode_frame(bytes(frame))
    m = d.metadata
    assert (m.version, m.replication, m.copy, m.exceeded, m.mtu_exceeded) == (1, 1, 1, 1, 1)
    assert m.reserved_1 == ((0x81 << 8 | frame[md + 2]) >> 6) & 0x1FF  # Lua (1,2):bitfield(1,9)
    assert m.hop_ml == 6


# ----------------------------------------------------------------- truncation

@pytest.mark.parametrize("cut", [TEL_OFFSET + 10, TEL_OFFSET + 16 + 13])
def test_truncated_telemetry_report(cut):
    d = decode_frame(build_frame()[:cut])
    assert (d.status, d.reason) == (ParseStatus.TRUNCATED, "TELEMETRY_REPORT_TRUNCATED")
    assert d.report is None  # Lua shows no report field without report + 14 inner bytes


def test_truncated_int_stack_without_complete_hop():
    d = decode_frame(build_frame()[:-3])
    assert (d.status, d.reason) == (ParseStatus.TRUNCATED, "INT_STACK_TRUNCATED")
    assert d.shim is not None and d.metadata is not None  # Lua still shows these
    assert d.hops == [] and d.hop_count == 0


def test_truncated_int_stack_keeps_complete_hops():
    two_hops = int_block(shim_len_words=3 + 12, hops=[hop_words(sw=1), hop_words(sw=2)])
    d = decode_frame(build_frame(int_bytes=two_hops)[:-10])
    assert (d.status, d.reason) == (ParseStatus.TRUNCATED, "INT_STACK_TRUNCATED")
    assert [h.switch_id for h in d.hops] == [1] and d.hops[0].complete


def test_bitmap_requiring_more_than_hop_ml_stops_without_spill():
    # bitmap needs 6 words, Hop ML allows 4: 2 hops of 4 words declared
    hops = [[0x01, (5 << 16) | 6, 0x77, 0x00000009], [0x02, 0x00030004, 0x88, 0x0000000A]]
    d = decode_frame(build_frame(int_bytes=int_block(shim_len_words=3 + 8, hop_ml=4, hops=hops)))
    assert (d.status, d.reason) == (ParseStatus.INVALID_HEADER, "INSTRUCTION_BITMAP_EXCEEDS_HOP_ML")
    assert len(d.hops) == 1                     # decoding stops, as in the Lua
    h = d.hops[0]
    assert not h.complete
    assert (h.switch_id, h.ingress_port, h.egress_port, h.queue_occupancy) == (0x01, 5, 6, 9)
    assert h.ingress_timestamp is None and h.egress_timestamp is None  # no spill into hop 2
    assert h.hop_latency_lua is None and h.hop_latency_onwire == 0x77


# ------------------------------------------------------------------ latency

def test_timestamp_wraparound():
    hop = hop_words(its=0xFFFFFF00, ets=0x00000010, lat=0xFFFFFFFF)
    h = decode_frame(build_frame(int_bytes=int_block(hops=[hop]))).hops[0]
    assert h.hop_latency_lua == 0x110 and h.hop_latency_from_timestamps
    assert h.hop_latency_onwire == 0xFFFFFFFF


def test_onwire_latency_shown_when_timestamps_absent():
    block = int_block(shim_len_words=3 + 3, hop_ml=3, bitmap=0xE0, hops=[[0x01, 0x00010002, 777]])
    d = decode_frame(build_frame(int_bytes=block))
    assert d.status is ParseStatus.PASS
    assert d.hops[0].hop_latency_lua == 777 and not d.hops[0].hop_latency_from_timestamps


# -------------------------------------------------------------- structure

def test_multiple_vlan_tags_outer_and_inner():
    frame = build_frame(outer_vlans=((0x88A8, 100), (0x8100, 10)), inner_vlans=((0x9100, 7), (0x8100, 20)))
    d = decode_frame(frame)
    assert d.status is ParseStatus.PASS
    assert (d.lengths.outer_vlan_tags, d.lengths.inner_vlan_tags) == (2, 2)
    assert d.hops[0].switch_id == HOP_SWITCH and d.report.switch_id == REPORT_SWITCH


def test_tcp_int_located_at_fixed_plus_20_regardless_of_data_offset():
    d = decode_frame(build_frame(tcp_doff_words=8))  # data offset claims 32 bytes
    assert d.status is ParseStatus.PASS
    assert d.lengths.inner_tcp_data_offset_bytes == 32  # recorded, not used
    assert d.shim.length_words == 9 and d.hops[0].switch_id == HOP_SWITCH


def test_udp_int_located_after_8_byte_header():
    d = decode_frame(build_frame(inner_proto=17))
    assert d.status is ParseStatus.PASS
    assert (d.inner.src_port, d.inner.dst_port, d.inner.tcp_flags) == (40100, 53, None)
    assert d.lengths.inner_udp_length_declared == 8 + 36
    assert d.hops[0].egress_timestamp == 2391


@pytest.mark.parametrize("adjust", [-4, -40, +100])
def test_stale_outer_lengths_do_not_bound_decoding(adjust):
    d = decode_frame(build_frame(outer_len_adjust=adjust))
    assert d.status is ParseStatus.PASS
    assert d.hops[0].egress_timestamp == 2391  # last INT word decoded
    assert d.lengths.outer_captured_beyond_declared_ipv4_end == -adjust
    assert d.lengths.outer_udp_length_declared == d.lengths.outer_ipv4_total_length_declared - 20
    assert d.lengths.int_extends_beyond_outer_declared_end is (adjust < 0)


def test_separate_length_semantics_preserved():
    frame = build_frame(payload=bytes(100), inner_ip_total=1500, tcp_doff_words=8)
    d = decode_frame(frame, original_len=1600)
    ln = d.lengths
    assert ln.captured_frame_len == len(frame) and ln.original_frame_len == 1600
    assert ln.outer_ipv4_total_length_declared == len(frame) - 18 - 4
    assert ln.outer_udp_length_declared == ln.outer_ipv4_total_length_declared - 20
    assert ln.inner_frame_captured_len == len(frame) - (TEL_OFFSET + 16)
    assert ln.inner_ipv4_captured_len == 20 + 20 + 36 + 100
    assert ln.inner_ipv4_total_length_declared == 1500
    assert ln.inner_tcp_data_offset_bytes == 32
    assert ln.int_shim_length_bytes == 36 and ln.captured_bytes_after_int == 100
    assert ln.int_within_declared_inner_ipv4 and not ln.int_extends_beyond_outer_declared_end
    rec = to_normalized(d)
    assert not hasattr(rec, "packet_length")
    assert rec.inner_ipv4_total_length_declared == 1500 and rec.inner_ipv4_captured_len == 176


# ------------------------------------------------------------ parse status

def test_non_telemetry_port():
    d = decode_frame(build_frame(udp_dst=53))
    assert (d.status, d.reason, d.report) == (ParseStatus.NOT_TELEMETRY, "OUTER_UDP_DST_NOT_5900", None)


def test_inner_non_ipv4_is_unsupported():
    d = decode_frame(build_frame(inner_ethertype=0x86DD))
    assert (d.status, d.reason) == (ParseStatus.UNSUPPORTED, "INNER_NOT_IPV4")
    assert d.report is not None


def test_inner_l4_other_than_tcp_udp_is_unsupported():
    d = decode_frame(build_frame(inner_proto=1))
    assert (d.status, d.reason) == (ParseStatus.UNSUPPORTED, "INNER_L4_NOT_TCP_OR_UDP")
    assert d.inner.protocol == 1 and not d.lua_dissects_inner  # kept, but Lua shows no inner fields


def test_shim_length_below_three_is_invalid():
    d = decode_frame(build_frame(int_bytes=int_block(shim_len_words=2, hops=[])))
    assert (d.status, d.reason, d.shim) == (ParseStatus.INVALID_HEADER, "INT_SHIM_LENGTH_LT_3", None)
    assert not d.lua_dissects_inner


def test_empty_int_stack():
    d = decode_frame(build_frame(int_bytes=int_block(shim_len_words=3, hops=[])))
    assert d.status is ParseStatus.PASS and d.hop_count == 0 and "INT_STACK_EMPTY" in d.warnings


def test_instruction_bits_6_and_7_consumed_structurally():
    words = hop_words() + [0xAAAA0001, 0xBBBB0002]
    d = decode_frame(build_frame(int_bytes=int_block(shim_len_words=3 + 8, hop_ml=8, bitmap=0xFF, hops=[words])))
    h = d.hops[0]
    assert d.status is ParseStatus.PASS and h.egress_timestamp == 2391
    assert (h.bit6_word_raw, h.bit7_word_raw) == (0xAAAA0001, 0xBBBB0002)


def test_short_garbage_never_raises():
    for n in range(0, len(build_frame())):
        decode_frame(build_frame()[:n])  # every prefix gets a status, no exception


# ----------------------------------------------------- spec discrepancy

def test_candidate_spec_reading_is_separate_from_lua_parity():
    d = decode_frame(build_frame())
    assert (d.report.queue, d.report.flow) == (1, 0)              # Lua parity
    spec = candidate_spec_report_flags(d.report.raw_header)
    assert (spec["drop"], spec["queue"], spec["flow"]) == (0, 0, 1)  # unconfirmed alternative
    assert spec["hw_id"] == d.report.hw_id == 0


# -------------------------------------------------------------- pcap reader

def _pcap(records, magic=b"\x4d\x3c\xb2\xa1", linktype=1) -> bytes:
    out = magic + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, linktype)
    for sec, frac, data in records:
        out += struct.pack("<IIII", sec, frac, len(data), len(data)) + data
    return out


def test_pcap_reader_nanosecond_and_frame_numbers(tmp_path):
    p = tmp_path / "synthetic.pcap"
    p.write_bytes(_pcap([(10, 5, build_frame()), (11, 999_999_999, b"\x00" * 20)]))
    recs = list(iter_pcap(p))
    assert [r.frame_number for r in recs] == [1, 2]
    assert recs[0].capture_time_ns == 10_000_000_005 and recs[1].ts_resolution == 10**9
    assert decode_frame(recs[0].data).status is ParseStatus.PASS


def test_pcap_reader_microsecond(tmp_path):
    p = tmp_path / "us.pcap"
    p.write_bytes(_pcap([(1, 2, b"\x00" * 14)], magic=b"\xd4\xc3\xb2\xa1"))
    assert next(iter_pcap(p)).capture_time_ns == 1_000_002_000


@pytest.mark.parametrize("blob,msg", [
    (b"\x0a\x0d\x0d\x0a" + bytes(20), "PCAPNG"),
    (_pcap([], linktype=101), "link type"),
    (_pcap([(1, 0, b"\x00" * 20)])[:-5], "Truncated"),
])
def test_pcap_reader_rejects_unsupported(tmp_path, blob, msg):
    p = tmp_path / "bad.pcap"
    p.write_bytes(blob)
    with pytest.raises(PcapFormatError, match=msg):
        list(iter_pcap(p))


# ------------------------------------------------- sanitizer / parity helpers

def test_tokenizer_is_consistent_per_namespace():
    t = Tokenizer()
    assert [t.token("SW", v) for v in (7, 9, 7)] == ["SW-A", "SW-B", "SW-A"]
    assert t.token("PORT", 7) == "PORT-A" and t.token("SW", None) is None


def test_parity_normalization_is_representation_only():
    assert normalize("0x0010", "int") == 16 and normalize("True", "int") == 1 and normalize(True, "int") == 1
    assert normalize("1789000000.041360648", "ns_time") == 1_789_000_000_041_360_648
    with pytest.raises(ValueError):
        normalize("1.0000000001", "ns_time")


def test_compare_field_statuses():
    d = decode_frame(build_frame())
    row = {"x": ["0x0a0b0c0d"]}
    ok = FieldSpec("x", "T", "t", ("x",), lambda r: r.get("x") or None, lambda dd: [dd.report.switch_id])
    ni = FieldSpec("y", "T", "t", ("x",), lambda r: r.get("x") or None, None)
    assert compare_field(ok, row, d)[0] == PASS
    assert compare_field(ok, {"x": ["0x0a0b0c0e"]}, d) == ("FAIL", "mismatch")
    assert compare_field(ok, {}, d) == ("FAIL", "missing_lua")
    assert compare_field(ni, row, d)[0] == NOT_IMPLEMENTED
    assert isinstance(to_normalized(d), NormalizedPacket)
