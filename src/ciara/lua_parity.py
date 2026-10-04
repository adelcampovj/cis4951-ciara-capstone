"""Validation support: Product Owner Lua / Wireshark output vs Python decoder.

Each ``FieldSpec`` pairs one tshark field (or occurrence of it) with the
Python decoder value that must be identical.  Only representation is
normalised (hex vs decimal, True/False vs 1/0, decimal-seconds vs integer
nanoseconds); no semantic transformation is applied to force equality.

Status per field and frame:
  PASS             present on both sides and identical
  FAIL             values differ, or present on only one side
  NOT_IMPLEMENTED  reference has a value, Python has no implementation
  N/A              absent on both sides (field does not apply to the frame)
"""
from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

from .int_decoder import DecodedFrame, decode_frame
from .pcap_reader import iter_pcap

Row = dict[str, list[str]]

PASS, FAIL, NOT_IMPLEMENTED, NA = "PASS", "FAIL", "NOT_IMPLEMENTED", "N/A"
LUA, WIRESHARK = "PO Lua", "Wireshark built-in"

TEL = "telemetry.f_report_header."
SHIM = "int_shim.shim_header."
MD = "int_metadata.int_metadata_header."
STK = "int_stack."


@dataclass(frozen=True)
class FieldSpec:
    name: str
    group: str
    source: str
    tshark_fields: tuple[str, ...]
    lua: Callable[[Row], list[str] | None]
    py: Callable[[DecodedFrame], list | None] | None  # None => NOT_IMPLEMENTED
    kind: str = "int"  # "int" | "str" | "ns_time"
    per_hop: bool = False


def _occ(field: str, index: int) -> Callable[[Row], list[str] | None]:
    def get(row: Row) -> list[str] | None:
        vals = row.get(field, [])
        return [vals[index]] if len(vals) > index else None
    return get


def _all(field: str) -> Callable[[Row], list[str] | None]:
    return lambda row: row.get(field) or None


def _inner_proto(row: Row) -> str | None:
    p = row.get("ip.proto", [])
    return p[1] if len(p) > 1 else None


def _inner_l4(tcp_field: str | None, udp_field: str | None) -> Callable[[Row], list[str] | None]:
    """Inner TCP is the 1st tcp.* occurrence (outer is UDP); inner UDP is the
    2nd udp.* occurrence (the 1st is the outer telemetry transport)."""
    def get(row: Row) -> list[str] | None:
        proto = _inner_proto(row)
        if proto == "6" and tcp_field:
            return _occ(tcp_field, 0)(row)
        if proto == "17" and udp_field:
            return _occ(udp_field, 1)(row)
        return None
    return get


def _one(v) -> list | None:
    return None if v is None else [v]


def _rep(attr: str) -> Callable[[DecodedFrame], list | None]:
    return lambda d: _one(getattr(d.report, attr)) if d.report else None


def _shim(attr: str) -> Callable[[DecodedFrame], list | None]:
    return lambda d: _one(getattr(d.shim, attr)) if d.shim else None


def _md(attr: str) -> Callable[[DecodedFrame], list | None]:
    return lambda d: _one(getattr(d.metadata, attr)) if d.metadata else None


def _bit(i: int) -> Callable[[DecodedFrame], list | None]:
    return lambda d: [d.metadata.instruction_bits[i]] if d.metadata else None


# Wireshark shows inner IP/TCP/UDP fields only when the Lua calls the inner
# Ethernet dissector (int_extension_fullframe_v7.lua lines 561-579); the
# decoder flags exactly that point.  Values are never altered.

def _inner(attr: str, proto: int | None = None) -> Callable[[DecodedFrame], list | None]:
    def get(d: DecodedFrame) -> list | None:
        if not d.lua_dissects_inner or not d.inner or (proto is not None and d.inner.protocol != proto):
            return None
        return _one(getattr(d.inner, attr))
    return get


def _len(attr: str) -> Callable[[DecodedFrame], list | None]:
    return lambda d: _one(getattr(d.lengths, attr))


def _inner_len(attr: str) -> Callable[[DecodedFrame], list | None]:
    return lambda d: _one(getattr(d.lengths, attr)) if d.lua_dissects_inner else None


def _hop(attr: str) -> Callable[[DecodedFrame], list | None]:
    # Only the last hop can be partial, so "values of hops that have the
    # field" aligns index-by-index with the Lua's occurrence list.
    return lambda d: [getattr(h, attr) for h in d.hops if getattr(h, attr) is not None] or None


def _hop_count_lua(row: Row) -> list[str] | None:
    if not row.get(MD + "int_ml"):
        return None
    return [str(len(row.get("int_stack", [])))]


SPECS: tuple[FieldSpec, ...] = (
    # ---- capture record (Wireshark) ----
    FieldSpec("captured_frame_len", "FRAME", WIRESHARK, ("frame.cap_len",), _occ("frame.cap_len", 0), _len("captured_frame_len")),
    FieldSpec("original_frame_len", "FRAME", WIRESHARK, ("frame.len",), _occ("frame.len", 0), _len("original_frame_len")),
    FieldSpec("capture_timestamp", "FRAME", WIRESHARK, ("frame.time_epoch",), _occ("frame.time_epoch", 0),
              lambda d: _one(d.capture_time_ns), kind="ns_time"),
    # ---- outer declared lengths (Wireshark, 1st occurrence) ----
    FieldSpec("outer_ipv4_header_len", "OUTER", WIRESHARK, ("ip.hdr_len",), _occ("ip.hdr_len", 0), _len("outer_ipv4_header_len")),
    FieldSpec("outer_ipv4_total_length_declared", "OUTER", WIRESHARK, ("ip.len",), _occ("ip.len", 0), _len("outer_ipv4_total_length_declared")),
    FieldSpec("outer_udp_length_declared", "OUTER", WIRESHARK, ("udp.length",), _occ("udp.length", 0), _len("outer_udp_length_declared")),
    # ---- telemetry report header (Lua) ----
    *(FieldSpec(f"report_{name}", "REPORT", LUA, (TEL + f,), _occ(TEL + f, 0), _rep(attr))
      for name, f, attr in (
          ("version", "f_version", "version"),
          ("length", "f_length", "length_bytes"),
          ("next_proto", "f_next_proto", "next_proto"),
          ("rep_md_bits", "f_rep_m_bits", "rep_md_bits"),
          ("reserved_1", "f_rsvd_1", "reserved_1"),
          ("drop", "f_drop", "drop"),
          ("queue", "f_queue", "queue"),
          ("flow", "f_flow", "flow"),
          ("hw_id", "f_hw_id", "hw_id"),
          ("switch_id", "f_switch_id", "switch_id"),
          ("sequence_number", "f_seq_num", "sequence_number"),
          ("ingress_timestamp", "f_ingress_ts", "ingress_timestamp"),
      )),
    # ---- inner packet (Wireshark built-in dissectors called by the Lua) ----
    FieldSpec("inner_src_ip", "INNER", WIRESHARK, ("ip.src",), _occ("ip.src", 1), _inner("src_ip"), kind="str"),
    FieldSpec("inner_dst_ip", "INNER", WIRESHARK, ("ip.dst",), _occ("ip.dst", 1), _inner("dst_ip"), kind="str"),
    FieldSpec("inner_protocol", "INNER", WIRESHARK, ("ip.proto",), _occ("ip.proto", 1), _inner("protocol")),
    FieldSpec("inner_ipv4_header_len", "INNER", WIRESHARK, ("ip.hdr_len",), _occ("ip.hdr_len", 1), _inner_len("inner_ipv4_header_len")),
    FieldSpec("inner_ipv4_total_length_declared", "INNER", WIRESHARK, ("ip.len",), _occ("ip.len", 1), _inner_len("inner_ipv4_total_length_declared")),
    FieldSpec("inner_ip_id", "INNER", WIRESHARK, ("ip.id",), _occ("ip.id", 1), _inner("ip_id")),
    FieldSpec("inner_ttl", "INNER", WIRESHARK, ("ip.ttl",), _occ("ip.ttl", 1), _inner("ttl")),
    FieldSpec("inner_src_port", "INNER", WIRESHARK, ("tcp.srcport", "udp.srcport"),
              _inner_l4("tcp.srcport", "udp.srcport"), _inner("src_port")),
    FieldSpec("inner_dst_port", "INNER", WIRESHARK, ("tcp.dstport", "udp.dstport"),
              _inner_l4("tcp.dstport", "udp.dstport"), _inner("dst_port")),
    FieldSpec("inner_tcp_flags", "INNER", WIRESHARK, ("tcp.flags",), _inner_l4("tcp.flags", None), _inner("tcp_flags", 6)),
    FieldSpec("inner_tcp_header_length", "INNER", WIRESHARK, ("tcp.hdr_len",), _inner_l4("tcp.hdr_len", None),
              _inner_len("inner_tcp_data_offset_bytes")),
    FieldSpec("inner_tcp_seq_raw", "INNER", WIRESHARK, ("tcp.seq_raw",), _inner_l4("tcp.seq_raw", None), _inner("tcp_seq", 6)),
    # Wireshark 4.6.9 emits tcp.ack_raw for every TCP header, ACK flag or not
    # (verified over 33,180 inner TCP frames).
    FieldSpec("inner_tcp_ack_raw", "INNER", WIRESHARK, ("tcp.ack_raw",), _inner_l4("tcp.ack_raw", None), _inner("tcp_ack", 6)),
    FieldSpec("inner_udp_length_declared", "INNER", WIRESHARK, ("udp.length",), _inner_l4(None, "udp.length"),
              _inner_len("inner_udp_length_declared")),
    # ---- INT shim (Lua) ----
    *(FieldSpec(f"shim_{name}", "SHIM", LUA, (SHIM + f,), _occ(SHIM + f, 0), _shim(attr))
      for name, f, attr in (
          ("type", "shim_type", "type"),
          ("reserved_1", "shim_rsvd1", "reserved_1"),
          ("length", "shim_len", "length_words"),
          ("dscp", "shim_dscp", "dscp"),
          ("reserved_2", "shim_rsvd2", "reserved_2"),
      )),
    # ---- INT metadata header (Lua) ----
    *(FieldSpec(f"md_{name}", "METADATA", LUA, (MD + f,), _occ(MD + f, 0), _md(attr))
      for name, f, attr in (
          ("version", "int_version", "version"),
          ("replication", "int_replication", "replication"),
          ("copy", "copy", "copy"),
          ("exceeded", "int_exceeded", "exceeded"),
          ("mtu_exceeded", "int_m", "mtu_exceeded"),
          ("reserved_1", "int_rsvd_1", "reserved_1"),
          ("hop_ml", "int_ml", "hop_ml"),
          ("remaining_hop_count", "int_remaining_hop_cnt", "remaining_hop_count"),
          ("reserved_instruction_bits", "int_rsvd_instructions", "reserved_instruction_bits"),
          ("reserved_2", "int_rsvd_2", "reserved_2"),
      )),
    *(FieldSpec(f"md_instruction_bit_{i}", "METADATA", LUA, (MD + f"instruction_bit_{i}",),
                _occ(MD + f"instruction_bit_{i}", 0), _bit(i)) for i in range(8)),
    # ---- per-hop INT stack (Lua) ----
    FieldSpec("hop_count", "HOP", LUA, ("int_stack", MD + "int_ml"), _hop_count_lua, lambda d: _one(d.hop_count)),
    *(FieldSpec(f"hop_{name}", "HOP", LUA, (STK + f,), _all(STK + f), _hop(attr), per_hop=True)
      for name, f, attr in (
          ("switch_id", "int_switch_id", "switch_id"),
          ("ingress_port", "int_ingress_egress_ports.int_ingress_port", "ingress_port"),
          ("egress_port", "int_ingress_egress_ports.int_egress_port", "egress_port"),
          ("latency_lua_derived", "int_hop_latency", "hop_latency_lua"),
          ("queue_id", "int_queue_id_and_occ.int_queue_id", "queue_id"),
          ("queue_occupancy", "int_queue_id_and_occ.int_queue_occ", "queue_occupancy"),
          ("ingress_timestamp", "int_ingress_ts", "ingress_timestamp"),
          ("egress_timestamp", "int_egress_ts", "egress_timestamp"),
      )),
)

FRAME_NUMBER_FIELD = "frame.number"


def tshark_fields() -> list[str]:
    seen = [FRAME_NUMBER_FIELD]
    for s in SPECS:
        for f in s.tshark_fields:
            if f not in seen:
                seen.append(f)
    return seen


def normalize(value, kind: str):
    if kind == "str":
        return str(value)
    if kind == "ns_time":
        if isinstance(value, int):
            return value
        ns = Decimal(str(value)) * 1_000_000_000
        if ns != ns.to_integral_value():
            raise ValueError("timestamp has sub-nanosecond digits")
        return int(ns)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if s in ("True", "False"):
        return int(s == "True")
    if s.lower().startswith("0x"):
        return int(s, 16)
    return int(s, 10)


def compare_field(spec: FieldSpec, row: Row, decoded: DecodedFrame) -> tuple[str, str]:
    """Return (status, category).  category is one of
    match / mismatch / missing_lua / missing_python / not_implemented / n/a."""
    lua_vals = spec.lua(row)
    if spec.py is None:
        return (NOT_IMPLEMENTED, "not_implemented") if lua_vals else (NA, "n/a")
    py_vals = spec.py(decoded)
    if not lua_vals and not py_vals:
        return NA, "n/a"
    if not py_vals:
        return FAIL, "missing_python"
    if not lua_vals:
        return FAIL, "missing_lua"
    a = [normalize(v, spec.kind) for v in lua_vals]
    b = [normalize(v, spec.kind) for v in py_vals]
    return (PASS, "match") if a == b else (FAIL, "mismatch")


# ---------------------------------------------------------------------------
# tshark execution and Python-side decoding
# ---------------------------------------------------------------------------

def tshark_command(tshark: Path, pcap: Path, lua: Path, frames: Iterable[int] | None) -> list[str]:
    cmd = [str(tshark), "-r", str(pcap), "-X", f"lua_script:{lua}", "-T", "fields",
           "-E", "header=y", "-E", "separator=/t", "-E", "occurrence=a",
           "-E", "aggregator=|", "-E", "quote=n"]
    if frames is not None:
        cmd += ["-Y", "frame.number in {" + ", ".join(str(n) for n in sorted(frames)) + "}"]
    for f in tshark_fields():
        cmd += ["-e", f]
    return cmd


def run_tshark(tshark: Path, pcap: Path, lua: Path, frames: Iterable[int] | None = None) -> str:
    proc = subprocess.run(tshark_command(tshark, pcap, lua, frames), capture_output=True,
                          text=True, encoding="utf-8", errors="strict")
    if proc.returncode != 0 or "lua" in proc.stderr.lower():
        raise RuntimeError(f"tshark failed (exit {proc.returncode}); stderr: {proc.stderr.strip()[:500]}")
    return proc.stdout


def parse_tshark_tsv(text: str) -> dict[int, Row]:
    lines = text.splitlines()
    header = lines[0].split("\t")
    rows: dict[int, Row] = {}
    for line in lines[1:]:
        if not line:
            continue
        cols = line.split("\t")
        row = {h: (c.split("|") if c else []) for h, c in zip(header, cols)}
        rows[int(row[FRAME_NUMBER_FIELD][0])] = row
    return rows


def decode_frames(pcap: Path, frames: Iterable[int] | None = None) -> dict[int, DecodedFrame]:
    wanted = None if frames is None else set(frames)
    out: dict[int, DecodedFrame] = {}
    for rec in iter_pcap(pcap):
        if wanted is not None and rec.frame_number not in wanted:
            continue
        out[rec.frame_number] = decode_frame(rec.data, frame_number=rec.frame_number,
                                             capture_time_ns=rec.capture_time_ns,
                                             original_len=rec.original_len)
        if wanted is not None and len(out) == len(wanted):
            break
    return out


def load_reference_frames(path: Path) -> list[int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [int(entry["frame_number"]) for entry in data["frames"]]
