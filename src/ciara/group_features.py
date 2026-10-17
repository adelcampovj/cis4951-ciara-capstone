"""Group-level features over flows (Sprint 3, card #778).

A *group* is a set of flows sharing a host key inside a fixed time window:

  src_host   flows whose forward (first-seen) sender is the host
  dst_host   flows whose forward receiver is the host
  host_pair  flows between the two hosts, either direction

Because "forward" means first seen, the src_host of a flow captured mid-
conversation may be the side that answered (e.g. a server), not the initiator.

Windows are tumbling, ``window_s`` long, aligned to ``capture_start_ns`` (the
pipeline passes the first frame's capture time; default: the first flow start);
a flow belongs to the window of its first packet.  With no window the
whole input is one window.  Groups and windows are analysis units only: they
are NOT episodes (EPISODE BOUNDARY = UNKNOWN / NOT PROVIDED) and carry no label.

Entropy is Shannon entropy in bits over flows (each flow counts once for its
value); None when no flow in the group has the field (e.g. ports for ICMP).
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Mapping
from statistics import fmean, pstdev

GROUP_KEYS = ("src_host", "dst_host", "host_pair")
NS = 1_000_000_000
TCP, UDP = 6, 17


def shannon_entropy(counts: Mapping) -> float | None:
    total = sum(counts.values())
    if total == 0:
        return None
    h = -sum((c / total) * math.log2(c / total) for c in counts.values() if c)
    return h + 0.0  # normalise -0.0


def _group_key(row: dict, by: str) -> str:
    if by == "src_host":
        return row["src_ip"]
    if by == "dst_host":
        return row["dst_ip"]
    return "|".join(sorted((row["src_ip"], row["dst_ip"])))


def _sum(rows, col):
    vals = [r[col] for r in rows if r[col] is not None]
    return sum(vals) if vals else None


def _summary(values: list[float], prefix: str, unit: str = "") -> dict:
    return {f"{prefix}_mean{unit}": fmean(values), f"{prefix}_std{unit}": pstdev(values),
            f"{prefix}_max{unit}": max(values)}


def _features(by: str, key: str, window: int, start: int, end: int, rows: list[dict]) -> dict:
    ports = lambda col: Counter(r[col] for r in rows if r[col] is not None)
    dst_ports, src_ports = ports("dst_port"), ports("src_port")
    dst_ips, src_ips = Counter(r["dst_ip"] for r in rows), Counter(r["src_ip"] for r in rows)
    first = min(r["first_seen_ns"] for r in rows)
    last = max(r["last_seen_ns"] for r in rows)
    duration = (last - first) / NS
    packets = sum(r["packets_total"] for r in rows)
    g = {
        "group_by": by,
        "group_key": key,
        "window_index": window,
        "window_start_ns": start,
        "window_end_ns": end,
        "first_seen_ns": first,
        "last_seen_ns": last,
        "group_duration_s": duration,
        "flows": len(rows),
        "flows_tcp": sum(1 for r in rows if r["protocol"] == TCP),
        "flows_udp": sum(1 for r in rows if r["protocol"] == UDP),
        "flows_other": sum(1 for r in rows if r["protocol"] not in (TCP, UDP)),
        "packets_total": packets,
        "packets_fwd": sum(r["packets_fwd"] for r in rows),
        "packets_bwd": sum(r["packets_bwd"] for r in rows),
        "bytes_ip_declared_total": sum(r["bytes_ip_declared_total"] for r in rows),
        "packets_per_s": packets / duration if duration > 0 else None,
        "unique_src_ips": len(src_ips),
        "unique_dst_ips": len(dst_ips),
        "unique_src_ports": len(src_ports),
        "unique_dst_ports": len(dst_ports),
        "unique_dst_endpoints": len({(r["dst_ip"], r["dst_port"]) for r in rows}),
        "entropy_src_ips_bits": shannon_entropy(src_ips),
        "entropy_dst_ips_bits": shannon_entropy(dst_ips),
        "entropy_src_ports_bits": shannon_entropy(src_ports),
        "entropy_dst_ports_bits": shannon_entropy(dst_ports),
    }
    g.update(_summary([r["packets_total"] for r in rows], "flow_packets"))
    g.update(_summary([r["bytes_ip_declared_total"] for r in rows], "flow_bytes"))
    g.update(_summary([r["duration_s"] for r in rows], "flow_duration", "_s"))
    g.update({
        "single_packet_flows": sum(1 for r in rows if r["packets_total"] == 1),
        "flows_without_bwd_packets": sum(1 for r in rows if r["packets_bwd"] == 0),
        "tcp_syn_only_total": _sum(rows, "tcp_syn_only"),
        "tcp_syn_ack_total": _sum(rows, "tcp_syn_ack"),
        "tcp_rst_total": _sum(rows, "tcp_rst_total"),
        "tcp_fin_total": _sum(rows, "tcp_fin_total"),
        "reports_repeated_total": sum(r["reports_repeated"] for r in rows),
    })
    return g


def group_features(flow_rows: list[dict], by: str, window_s: float | None = None,
                   capture_start_ns: int | None = None) -> list[dict]:
    """Groups of ``flow_features`` rows -> one feature dict per (window, host key)."""
    if by not in GROUP_KEYS:
        raise ValueError(f"unknown grouping {by!r}; expected one of {GROUP_KEYS}")
    window_ns = None
    if window_s is not None:
        if not window_s > 0:  # 0 must not silently mean "no window"; also rejects NaN
            raise ValueError("window_s must be positive")
        window_ns = int(window_s * NS)
        if window_ns < 1:
            raise ValueError("window_s must be at least 1 ns")
    if not flow_rows:
        return []
    start = min(r["first_seen_ns"] for r in flow_rows) if capture_start_ns is None else capture_start_ns
    buckets: dict[tuple[int, str], list[dict]] = defaultdict(list)
    for r in flow_rows:
        w = (r["first_seen_ns"] - start) // window_ns if window_ns is not None else 0
        buckets[(w, _group_key(r, by))].append(r)
    capture_end = max(r["last_seen_ns"] for r in flow_rows)
    out = []
    for (w, key), rows in sorted(buckets.items()):
        w_start = start + w * window_ns if window_ns is not None else start
        w_end = w_start + window_ns if window_ns is not None else capture_end
        out.append(_features(by, key, w, w_start, w_end, rows))
    return out


def _columns() -> list[str]:
    probe = {"src_ip": "a", "dst_ip": "b", "src_port": 1, "dst_port": 2, "protocol": TCP,
             "first_seen_ns": 0, "last_seen_ns": 0, "duration_s": 0.0, "packets_total": 1,
             "packets_fwd": 1, "packets_bwd": 0, "bytes_ip_declared_total": 0, "reports_repeated": 0,
             "tcp_syn_only": 0, "tcp_syn_ack": 0, "tcp_rst_total": 0, "tcp_fin_total": 0}
    return list(group_features([probe], "src_host")[0])


GROUP_FEATURE_COLUMNS: list[str] = _columns()
