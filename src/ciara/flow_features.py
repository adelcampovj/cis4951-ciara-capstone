"""Flow-level features (Sprint 3, card #746).

One ordered dict per ``Flow``; ``FLOW_FEATURE_COLUMNS`` is the column contract.

Definitions (see docs/sprint-3/PHASE1_DATA_PROCESSING.md for the rationale):
  * Every count is per telemetry REPORT.  Repeated reports of the same inner
    packet are kept and measured (``reports_repeated``), not removed.
  * Bytes = declared inner IPv4 Total Length.  The captured inner copy is
    often truncated, so captured bytes are reported separately.  Whether the
    declared length includes the 36 INT bytes is an open PO question.
  * Time = PCAP capture time (collector clock), in seconds.  Switch INT
    timestamps have unknown units and are only summarised as raw values.
  * Rates are None for zero-duration flows (no invented epsilon).
  * Standard deviations are population standard deviations.
  * ``direction_basis`` states what the first packet shows (TCP_SYN,
    TCP_SYN_ACK or FIRST_SEEN); it is evidence, not an initiator claim.
"""
from __future__ import annotations

from dataclasses import fields, replace
from statistics import fmean, pstdev

from .flows import BWD, FWD, TCP, Flow
from .packet_record import NormalizedPacket

TCP_FLAGS = (("fin", 0x001), ("syn", 0x002), ("rst", 0x004), ("psh", 0x008), ("ack", 0x010),
             ("urg", 0x020), ("ece", 0x040), ("cwr", 0x080), ("ns_ae", 0x100))
DIRECTIONAL_FLAGS = ("syn", "ack", "fin", "rst", "psh")
NS = 1_000_000_000

_STAT_NAMES = ("min", "max", "mean", "std")


def _stats(values: list[float]) -> tuple:
    if not values:
        return (None, None, None, None)
    return (min(values), max(values), fmean(values), pstdev(values))


def _gaps_s(times_ns: list[int]) -> list[float]:
    return [(b - a) / NS for a, b in zip(times_ns, times_ns[1:])]


def _inner_signature(p) -> tuple:
    # Header fields that identify one inner packet; TTL is left out because a
    # re-report from another hop could legitimately differ there.
    return (p.inner_src_ip, p.inner_dst_ip, p.inner_protocol, p.inner_src_port, p.inner_dst_port,
            p.inner_ip_id, p.inner_tcp_seq, p.inner_tcp_ack, p.inner_tcp_flags, p.inner_l4_checksum,
            p.inner_ipv4_total_length_declared)


def _direction_basis(flow: Flow) -> str:
    flags = flow.packets[0].inner_tcp_flags
    if flow.protocol != TCP or flags is None or not flags & 0x002:
        return "FIRST_SEEN"
    return "TCP_SYN_ACK" if flags & 0x010 else "TCP_SYN"


def flow_features(flow: Flow) -> dict:
    pk, dirs = flow.packets, flow.directions
    times = [p.capture_time_ns for p in pk]
    lens = [p.inner_ipv4_total_length_declared or 0 for p in pk]
    by_dir = {d: [i for i, x in enumerate(dirs) if x == d] for d in (FWD, BWD)}
    duration_s = (flow.last_seen_ns - flow.first_seen_ns) / NS
    total_bytes = sum(lens)

    f: dict = {
        "flow_id": flow.flow_id,
        "protocol": flow.protocol,
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "direction_basis": _direction_basis(flow),
        "end_reason": flow.end_reason,
        "first_seen_ns": flow.first_seen_ns,
        "last_seen_ns": flow.last_seen_ns,
        "duration_s": duration_s,
        "packets_total": len(pk),
        "packets_fwd": len(by_dir[FWD]),
        "packets_bwd": len(by_dir[BWD]),
        "bytes_ip_declared_total": total_bytes,
        "bytes_ip_declared_fwd": sum(lens[i] for i in by_dir[FWD]),
        "bytes_ip_declared_bwd": sum(lens[i] for i in by_dir[BWD]),
        "bytes_ip_captured_total": sum(p.inner_ipv4_captured_len or 0 for p in pk),
    }
    f.update(zip((f"pkt_len_{s}" for s in _STAT_NAMES), _stats(lens)))
    for d in (FWD, BWD):
        f.update(zip((f"{d}_pkt_len_{s}" for s in _STAT_NAMES), _stats([lens[i] for i in by_dir[d]])))
    f.update(zip((f"iat_{s}_s" for s in _STAT_NAMES), _stats(_gaps_s(times))))
    for d in (FWD, BWD):
        f.update(zip((f"{d}_iat_{s}_s" for s in _STAT_NAMES), _stats(_gaps_s([times[i] for i in by_dir[d]]))))
    f["packets_per_s"] = len(pk) / duration_s if duration_s > 0 else None
    f["bytes_per_s"] = total_bytes / duration_s if duration_s > 0 else None
    f["bwd_fwd_packet_ratio"] = len(by_dir[BWD]) / len(by_dir[FWD]) if by_dir[FWD] else None

    is_tcp = flow.protocol == TCP
    flags = [p.inner_tcp_flags or 0 for p in pk]
    for name, bit in TCP_FLAGS:
        f[f"tcp_{name}_total"] = sum(1 for x in flags if x & bit) if is_tcp else None
    for name in DIRECTIONAL_FLAGS:
        bit = dict(TCP_FLAGS)[name]
        for d in (FWD, BWD):
            f[f"tcp_{name}_{d}"] = sum(1 for i in by_dir[d] if flags[i] & bit) if is_tcp else None
    f["tcp_syn_only"] = sum(1 for x in flags if x & 0x002 and not x & 0x010) if is_tcp else None
    f["tcp_syn_ack"] = sum(1 for x in flags if x & 0x002 and x & 0x010) if is_tcp else None
    union = 0
    for x in flags:
        union |= x
    f["tcp_flags_union"] = "|".join(n.upper() for n, b in TCP_FLAGS if union & b) if is_tcp else None

    distinct = len({_inner_signature(p) for p in pk})
    latencies = [p.first_hop_latency_lua for p in pk if p.first_hop_latency_lua is not None]
    lat = _stats(latencies)
    f.update({
        "inner_packets_distinct": distinct,
        "reports_repeated": len(pk) - distinct,
        "reports_non_pass": sum(1 for p in pk if p.parse_status != "PASS"),
        "inner_truncated_copies": sum(1 for p in pk if p.inner_ipv4_total_length_declared is not None
                                      and p.inner_ipv4_captured_len is not None
                                      and p.inner_ipv4_total_length_declared > p.inner_ipv4_captured_len),
        "inner_first_fragments": sum(1 for p in pk if p.inner_ip_more_fragments),
        "reporting_switches": len({p.report_switch_id for p in pk if p.report_switch_id is not None}),
        "hop_latency_raw_min": lat[0],
        "hop_latency_raw_max": lat[1],
        "hop_latency_raw_mean": lat[2],
    })
    return f


def _columns() -> list[str]:
    """Column order, taken from one probe flow so it cannot drift from the code."""
    probe = NormalizedPacket(**{fl.name: None for fl in fields(NormalizedPacket)})
    flow = Flow(0, TCP, "probe", None, "probe", None)
    flow.add(replace(probe, capture_time_ns=0))
    return list(flow_features(flow))


FLOW_FEATURE_COLUMNS: list[str] = _columns()
