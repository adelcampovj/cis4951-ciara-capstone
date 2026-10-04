"""Dedicated CIARA INT telemetry decoder (Sprint 2, Product Owner Lua parity).

Scope: the bytes of ONE captured Ethernet frame -> ``DecodedFrame``.
No flow construction, no labeling, no deduplication.

Reference behaviour: ``int_extension_fullframe_v7.lua`` (Product Owner
Wireshark postdissector, SHA-256 d3363e86f3d8d3c5...6c62c2e).  Every bit
position and early exit below mirrors that file; comments cite the Lua
expression being reproduced.  Where the Lua may disagree with the INT
Telemetry Report specification, this module still follows the Lua, keeps the
raw bytes, and offers the alternative reading separately in
``candidate_spec_report_flags`` (unconfirmed, never used for parity).

Length handling (the core CIARA quirk): declared IPv4 Total Length and UDP
Length fields are recorded but NEVER used to bound the data.  The captured
frame is the only boundary, exactly as in the Lua postdissector.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import asdict, dataclass, field
from enum import Enum

TELEMETRY_REPORT_LEN = 16
INT_SHIM_LEN = 4
INT_MD_LEN = 8
ETH_LEN = 14
VLAN_LEN = 4
IPV4_MIN_LEN = 20
TCP_FIXED_LEN = 20
UDP_LEN = 8
TELEMETRY_UDP_DST_PORT = 5900
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
ETHERTYPE_IPV4 = 0x0800
IPPROTO_TCP = 6
IPPROTO_UDP = 17


class ParseStatus(str, Enum):
    PASS = "PASS"
    NOT_TELEMETRY = "NOT_TELEMETRY"
    TRUNCATED = "TRUNCATED"
    UNSUPPORTED = "UNSUPPORTED"
    INVALID_HEADER = "INVALID_HEADER"


@dataclass
class LengthInfo:
    """Every length concept kept separate; none of them is 'the' packet length."""
    captured_frame_len: int
    original_frame_len: int | None = None
    outer_vlan_tags: int | None = None
    outer_ipv4_header_len: int | None = None
    outer_ipv4_total_length_declared: int | None = None
    outer_udp_length_declared: int | None = None
    # captured bytes minus the end implied by the declared outer IPv4 length
    # (positive = bytes Wireshark would treat as trailer)
    outer_captured_beyond_declared_ipv4_end: int | None = None
    inner_frame_captured_len: int | None = None
    inner_vlan_tags: int | None = None
    inner_ipv4_header_len: int | None = None
    inner_ipv4_captured_len: int | None = None
    inner_ipv4_total_length_declared: int | None = None
    inner_udp_length_declared: int | None = None
    inner_tcp_data_offset_bytes: int | None = None
    int_shim_length_bytes: int | None = None
    captured_bytes_after_int: int | None = None
    int_extends_beyond_outer_declared_end: bool | None = None
    int_within_declared_inner_ipv4: bool | None = None


@dataclass
class TelemetryReport:
    raw_header: bytes  # all 16 bytes, preserved for later reinterpretation
    # --- Lua-parity interpretation of the first 32-bit word ---
    version: int
    length_bytes: int
    next_proto: int
    rep_md_bits: int
    reserved_1: int
    drop: int
    queue: int
    flow: int
    hw_id: int
    # --- remaining words ---
    switch_id: int
    sequence_number: int
    ingress_timestamp: int


@dataclass
class InnerPacket:
    src_ip: str
    dst_ip: str
    protocol: int
    ip_id: int
    ttl: int
    ip_more_fragments: int
    ip_fragment_offset: int
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None  # 12-bit value, same as Wireshark tcp.flags
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    tcp_window: int | None = None
    l4_checksum: int | None = None


@dataclass
class IntShim:
    type: int
    reserved_1: int
    length_words: int
    dscp: int
    reserved_2: int


@dataclass
class IntMetadata:
    version: int
    replication: int
    copy: int
    exceeded: int
    mtu_exceeded: int
    reserved_1: int
    hop_ml: int
    remaining_hop_count: int
    instruction_bits: tuple[int, ...]  # bits 0..7, MSB-first as in the Lua
    reserved_instruction_bits: int
    reserved_2: int


@dataclass
class IntHop:
    index: int
    complete: bool  # False when the bitmap needed more bytes than Hop ML allows
    switch_id: int | None = None
    ingress_port: int | None = None
    egress_port: int | None = None
    hop_latency_onwire: int | None = None
    # Value the Lua displays as "Hop Latency": egress-ingress (mod 2**32) when
    # both timestamps exist, else the on-wire value; absent for incomplete hops.
    hop_latency_lua: int | None = None
    hop_latency_from_timestamps: bool = False
    queue_id: int | None = None
    queue_occupancy: int | None = None
    ingress_timestamp: int | None = None
    egress_timestamp: int | None = None
    bit6_word_raw: int | None = None  # consumed structurally, not decoded (as Lua)
    bit7_word_raw: int | None = None


@dataclass
class DecodedFrame:
    frame_number: int | None
    capture_time_ns: int | None
    status: ParseStatus
    reason: str
    lengths: LengthInfo
    warnings: list[str] = field(default_factory=list)
    # True exactly when the Lua would hand the inner frame to Wireshark's
    # Ethernet dissector (after the INT shim checks).  Only then does the
    # reference display inner IP/TCP/UDP fields; ``inner`` may be populated
    # earlier because this decoder keeps what it could parse.
    lua_dissects_inner: bool = False
    report: TelemetryReport | None = None
    inner: InnerPacket | None = None
    shim: IntShim | None = None
    metadata: IntMetadata | None = None
    hops: list[IntHop] = field(default_factory=list)

    @property
    def hop_count(self) -> int | None:
        return len(self.hops) if self.metadata is not None else None

    def to_dict(self) -> dict:
        """JSON-safe dict.  Contains raw sponsor values: local use only."""
        def conv(v):
            if isinstance(v, bytes):
                return v.hex()
            if isinstance(v, Enum):
                return v.value
            if isinstance(v, dict):
                return {k: conv(x) for k, x in v.items()}
            if isinstance(v, (list, tuple)):
                return [conv(x) for x in v]
            return v
        return conv(asdict(self))


def candidate_spec_report_flags(raw_header: bytes) -> dict[str, int]:
    """UNCONFIRMED alternative reading of report word 0 -- NOT used for parity.

    Assumes the 16-byte INT Telemetry Report v1.0 layout
    ver(4) len(4) nProto(3) repMdBits(6) rsvd(6) D(1) Q(1) F(1) hw_id(6).
    Under that layout D/Q/F sit one bit earlier than where the Product Owner
    Lua reads them.  Kept only so the question can be answered later from the
    preserved raw bytes; needs Product Owner / specification confirmation.
    """
    w = int.from_bytes(raw_header[:4], "big")
    return {
        "version": w >> 28,
        "length_words": (w >> 24) & 0xF,
        "next_proto": (w >> 21) & 0x7,
        "rep_md_bits": (w >> 15) & 0x3F,
        "reserved": (w >> 9) & 0x3F,
        "drop": (w >> 8) & 1,
        "queue": (w >> 7) & 1,
        "flow": (w >> 6) & 1,
        "hw_id": w & 0x3F,
    }


def _u16(b: bytes, o: int) -> int:
    return (b[o] << 8) | b[o + 1]


def _u32(b: bytes, o: int) -> int:
    return struct.unpack_from("!I", b, o)[0]


def _walk_vlans(frame: bytes, ethertype_offset: int, limit: int) -> tuple[int, int, int] | None:
    """Walk 802.1Q/802.1ad/QinQ tags.  Returns (ethertype, l3_offset, tags) or
    None if a tag is truncated.  ``limit`` is the captured end of the frame."""
    ethertype = _u16(frame, ethertype_offset)
    offset = ethertype_offset + 2
    tags = 0
    while ethertype in VLAN_TPIDS:  # Lua: while eth_type == 0x8100/0x88A8/0x9100
        if limit < offset + VLAN_LEN:
            return None
        ethertype = _u16(frame, offset + 2)
        offset += VLAN_LEN
        tags += 1
    return ethertype, offset, tags


def decode_frame(
    frame: bytes,
    *,
    frame_number: int | None = None,
    capture_time_ns: int | None = None,
    original_len: int | None = None,
) -> DecodedFrame:
    L = len(frame)
    lengths = LengthInfo(captured_frame_len=L, original_frame_len=original_len)
    out = DecodedFrame(frame_number, capture_time_ns, ParseStatus.PASS, "OK", lengths)

    def stop(status: ParseStatus, reason: str) -> DecodedFrame:
        out.status, out.reason = status, reason
        return out

    # ---- Outer Ethernet / VLAN -------------------------------------------
    if L < ETH_LEN:
        return stop(ParseStatus.TRUNCATED, "OUTER_ETH_TRUNCATED")
    walked = _walk_vlans(frame, 12, L)
    if walked is None:
        return stop(ParseStatus.TRUNCATED, "OUTER_VLAN_TRUNCATED")
    ethertype, ip_off, lengths.outer_vlan_tags = walked
    if ethertype != ETHERTYPE_IPV4:
        return stop(ParseStatus.NOT_TELEMETRY, "OUTER_NOT_IPV4")

    # ---- Outer IPv4: honour IHL, never Total Length as a bound -------------
    if L < ip_off + IPV4_MIN_LEN:
        return stop(ParseStatus.TRUNCATED, "OUTER_IPV4_TRUNCATED")
    version, ihl = frame[ip_off] >> 4, (frame[ip_off] & 0x0F) * 4
    if version != 4 or ihl < IPV4_MIN_LEN:
        return stop(ParseStatus.INVALID_HEADER, "OUTER_IPV4_BAD_VERSION_OR_IHL")
    if L < ip_off + ihl:
        return stop(ParseStatus.TRUNCATED, "OUTER_IPV4_OPTIONS_TRUNCATED")
    lengths.outer_ipv4_header_len = ihl
    lengths.outer_ipv4_total_length_declared = _u16(frame, ip_off + 2)
    lengths.outer_captured_beyond_declared_ipv4_end = L - (ip_off + lengths.outer_ipv4_total_length_declared)
    if frame[ip_off + 9] != IPPROTO_UDP:
        return stop(ParseStatus.NOT_TELEMETRY, "OUTER_NOT_UDP")

    # ---- Outer UDP: fixed 8-byte header, UDP Length recorded only ----------
    udp_off = ip_off + ihl
    if L < udp_off + UDP_LEN:
        return stop(ParseStatus.TRUNCATED, "OUTER_UDP_TRUNCATED")
    lengths.outer_udp_length_declared = _u16(frame, udp_off + 4)
    if _u16(frame, udp_off + 2) != TELEMETRY_UDP_DST_PORT:
        return stop(ParseStatus.NOT_TELEMETRY, "OUTER_UDP_DST_NOT_5900")

    # ---- Telemetry report header (16 bytes) --------------------------------
    tel = udp_off + UDP_LEN
    # Lua requires the report AND a minimal inner Ethernet header before it
    # shows any report field.
    if L < tel + TELEMETRY_REPORT_LEN + ETH_LEN:
        return stop(ParseStatus.TRUNCATED, "TELEMETRY_REPORT_TRUNCATED")
    b0, b1, b2, b3 = frame[tel:tel + 4]
    out.report = TelemetryReport(
        raw_header=bytes(frame[tel:tel + TELEMETRY_REPORT_LEN]),
        version=b0 >> 4,                          # bitfield(0,4)
        length_bytes=(b0 & 0x0F) * 4,             # bitfield(4,4) * 4
        next_proto=b1 >> 5,                       # (tel+1,1):bitfield(0,3)
        rep_md_bits=(((b1 << 8) | b2) >> 6) & 0x3F,  # (tel+1,2):bitfield(4,6)
        reserved_1=b2 & 0x3F,                     # (tel+2,1):bitfield(2,6)
        drop=(b3 >> 7) & 1,                       # (tel+3,1):bitfield(0,1)
        queue=(b3 >> 6) & 1,                      # (tel+3,1):bitfield(1,1)
        flow=(b3 >> 5) & 1,                       # (tel+3,1):bitfield(2,1)
        hw_id=b3 & 0x3F,                          # (tel+3,1):bitfield(2,6) -- overlaps flow, as in Lua
        switch_id=_u32(frame, tel + 4),
        sequence_number=_u32(frame, tel + 8),
        ingress_timestamp=_u32(frame, tel + 12),
    )

    # ---- Inner Ethernet / VLAN (captured to END OF FRAME) -------------------
    inner = tel + TELEMETRY_REPORT_LEN
    lengths.inner_frame_captured_len = L - inner
    walked = _walk_vlans(frame, inner + 12, L)
    if walked is None:
        return stop(ParseStatus.TRUNCATED, "INNER_VLAN_TRUNCATED")
    ethertype, iip, lengths.inner_vlan_tags = walked
    if ethertype != ETHERTYPE_IPV4:
        return stop(ParseStatus.UNSUPPORTED, "INNER_NOT_IPV4")

    # ---- Inner IPv4: honour IHL, never Total Length as a bound ------------
    if L < iip + IPV4_MIN_LEN:
        return stop(ParseStatus.TRUNCATED, "INNER_IPV4_TRUNCATED")
    version, ihl = frame[iip] >> 4, (frame[iip] & 0x0F) * 4
    if version != 4 or ihl < IPV4_MIN_LEN:
        return stop(ParseStatus.INVALID_HEADER, "INNER_IPV4_BAD_VERSION_OR_IHL")
    if L < iip + ihl:
        return stop(ParseStatus.TRUNCATED, "INNER_IPV4_OPTIONS_TRUNCATED")
    i_total = _u16(frame, iip + 2)
    frag = _u16(frame, iip + 6)
    lengths.inner_ipv4_header_len = ihl
    lengths.inner_ipv4_captured_len = L - iip
    lengths.inner_ipv4_total_length_declared = i_total
    proto = frame[iip + 9]
    out.inner = InnerPacket(
        src_ip=str(ipaddress.IPv4Address(frame[iip + 12:iip + 16])),
        dst_ip=str(ipaddress.IPv4Address(frame[iip + 16:iip + 20])),
        protocol=proto,
        ip_id=_u16(frame, iip + 4),
        ttl=frame[iip + 8],
        ip_more_fragments=(frag >> 13) & 1,
        ip_fragment_offset=frag & 0x1FFF,
    )

    # ---- Inner L4: INT located by FIXED header sizes (CIARA collector) -----
    l4 = iip + ihl
    if proto == IPPROTO_TCP:
        if L < l4 + TCP_FIXED_LEN:
            return stop(ParseStatus.TRUNCATED, "INNER_TCP_TRUNCATED")
        ip_ = out.inner
        ip_.src_port, ip_.dst_port = _u16(frame, l4), _u16(frame, l4 + 2)
        ip_.tcp_seq, ip_.tcp_ack = _u32(frame, l4 + 4), _u32(frame, l4 + 8)
        ip_.tcp_flags = _u16(frame, l4 + 12) & 0x0FFF
        ip_.tcp_window, ip_.l4_checksum = _u16(frame, l4 + 14), _u16(frame, l4 + 16)
        # Data offset is recorded metadata only; the Lua does not use it to
        # locate INT in this collector layout (Phase 1: INT is at +20 even
        # when data offset > 20).
        lengths.inner_tcp_data_offset_bytes = (frame[l4 + 12] >> 4) * 4
        int_off = l4 + TCP_FIXED_LEN
    elif proto == IPPROTO_UDP:
        if L < l4 + UDP_LEN:
            return stop(ParseStatus.TRUNCATED, "INNER_UDP_TRUNCATED")
        ip_ = out.inner
        ip_.src_port, ip_.dst_port = _u16(frame, l4), _u16(frame, l4 + 2)
        lengths.inner_udp_length_declared = _u16(frame, l4 + 4)
        ip_.l4_checksum = _u16(frame, l4 + 6)
        int_off = l4 + UDP_LEN
    else:
        return stop(ParseStatus.UNSUPPORTED, "INNER_L4_NOT_TCP_OR_UDP")

    # ---- INT shim ------------------------------------------------------------
    if L < int_off + INT_SHIM_LEN + INT_MD_LEN:
        return stop(ParseStatus.TRUNCATED, "INT_HEADERS_TRUNCATED")
    shim_len_words = frame[int_off + 2]
    if shim_len_words < 3:  # Lua returns before showing any shim field
        return stop(ParseStatus.INVALID_HEADER, "INT_SHIM_LENGTH_LT_3")
    out.lua_dissects_inner = True  # Lua: eth_dis:call(inner_ethernet, ...)
    s3 = frame[int_off + 3]
    out.shim = IntShim(
        type=frame[int_off], reserved_1=frame[int_off + 1], length_words=shim_len_words,
        dscp=s3 >> 2, reserved_2=s3 & 0x03,
    )
    int_total = shim_len_words * 4
    lengths.int_shim_length_bytes = int_total
    int_end = int_off + int_total
    lengths.captured_bytes_after_int = L - int_end
    lengths.int_extends_beyond_outer_declared_end = int_end > ip_off + lengths.outer_ipv4_total_length_declared
    lengths.int_within_declared_inner_ipv4 = int_end <= iip + i_total

    # ---- INT metadata header (8 bytes) ------------------------------------------
    md = int_off + INT_SHIM_LEN
    m = frame[md:md + INT_MD_LEN]
    hop_ml = m[2] & 0x1F                                     # (2,1):bitfield(3,5)
    out.metadata = IntMetadata(
        version=m[0] >> 4,                                   # (0,1):bitfield(0,4)
        replication=(m[0] >> 2) & 0x3,                       # (0,1):bitfield(4,2)
        copy=(m[0] >> 1) & 1,                                # (0,1):bitfield(6,1)
        exceeded=m[0] & 1,                                   # (0,1):bitfield(7,1)
        mtu_exceeded=m[1] >> 7,                              # (1,1):bitfield(0,1)
        reserved_1=(((m[1] << 8) | m[2]) >> 6) & 0x1FF,      # (1,2):bitfield(1,9)
        hop_ml=hop_ml,
        remaining_hop_count=m[3],
        instruction_bits=tuple((m[4] >> (7 - i)) & 1 for i in range(8)),
        reserved_instruction_bits=m[5],
        reserved_2=(m[6] << 8) | m[7],
    )
    if m[5]:
        out.warnings.append("RESERVED_INSTRUCTION_BITS_SET_IGNORED_AS_LUA")

    # ---- INT hop stack ----------------------------------------------------------
    hop_len = hop_ml * 4
    int_data_len = (shim_len_words - 3) * 4
    if int_data_len <= 0:
        out.warnings.append("INT_STACK_EMPTY")
        return out
    if hop_len <= 0:
        return stop(ParseStatus.INVALID_HEADER, "INT_HOP_ML_ZERO")
    available = L - (md + INT_MD_LEN)
    stack_len = min(int_data_len, available)  # Lua: math.min(int_data_len, available)
    truncated = available < int_data_len
    if stack_len < hop_len:
        return stop(ParseStatus.TRUNCATED if truncated else ParseStatus.INVALID_HEADER,
                    "INT_STACK_TRUNCATED" if truncated else "INT_STACK_SHORTER_THAN_ONE_HOP")

    bits = out.metadata.instruction_bits
    needed_words = sum(bits)
    if needed_words < hop_ml:
        out.warnings.append("HOP_ML_EXCEEDS_BITMAP_WORDS")
    stack = md + INT_MD_LEN
    for index in range(stack_len // hop_len):
        start = stack + index * hop_len
        hop_bytes = frame[start:start + hop_len]  # explicit per-hop boundary
        hop = IntHop(index=index, complete=True)
        out.hops.append(hop)
        off = 0

        def take() -> int | None:
            nonlocal off
            if off + 4 > hop_len:
                hop.complete = False
                return None
            word = _u32(hop_bytes, off)
            off += 4
            return word

        for bit in range(8):
            if not bits[bit] or not hop.complete:
                continue
            word = take()
            if word is None:
                break
            if bit == 0:
                hop.switch_id = word
            elif bit == 1:
                hop.ingress_port, hop.egress_port = word >> 16, word & 0xFFFF
            elif bit == 2:
                hop.hop_latency_onwire = word
            elif bit == 3:
                hop.queue_id, hop.queue_occupancy = word >> 24, word & 0xFFFFFF
            elif bit == 4:
                hop.ingress_timestamp = word
            elif bit == 5:
                hop.egress_timestamp = word
            elif bit == 6:
                hop.bit6_word_raw = word
            else:
                hop.bit7_word_raw = word

        if not hop.complete:
            # Lua: stop decoding further hops; already-added fields remain.
            return stop(ParseStatus.INVALID_HEADER, "INSTRUCTION_BITMAP_EXCEEDS_HOP_ML")
        if hop.ingress_timestamp is not None and hop.egress_timestamp is not None:
            hop.hop_latency_lua = (hop.egress_timestamp - hop.ingress_timestamp) & 0xFFFFFFFF
            hop.hop_latency_from_timestamps = True
        else:
            hop.hop_latency_lua = hop.hop_latency_onwire

    if truncated:
        return stop(ParseStatus.TRUNCATED, "INT_STACK_TRUNCATED")
    if stack_len % hop_len:
        out.warnings.append("INT_STACK_TRAILING_PARTIAL_HOP")
    return out
