"""Bidirectional flow builder over decoded inner packet headers (Sprint 3, card #745).

Input: ``NormalizedPacket`` records from the validated Sprint 2 decoder (one per
telemetry report).  The flow key is the INNER (original) packet's
protocol + both endpoints; outer UDP/5900 transport is never used.

Decisions (documented in docs/sprint-3/PHASE1_DATA_PROCESSING.md):
  * Bidirectional: A->B and B->A share a flow.  "Forward" is the direction of
    the first packet observed by capture time.  This is NOT proof of who
    initiated the conversation (the capture may start mid-flow).
  * Packets are processed in (capture time, frame number) order, because the
    capture is not strictly time-ordered.  The whole capture is held in memory.
  * A flow ends on an idle gap or an active-lifetime cap (NFStream-style
    defaults: 120 s idle, 1800 s active), or at the end of the capture.
    TCP FIN/RST do not end flows: repeated reports and reordering make them
    an unreliable boundary in this data.
  * Repeated reports of the same inner packet are kept (DEDUPLICATION POLICY =
    NOT YET JUSTIFIED); features count them separately.
  * Packets without a usable key are excluded and counted by reason, never
    guessed: no inner IPv4, TCP/UDP header not captured, non-first IPv4
    fragment (no L4 header), no capture time.
  * Protocols other than TCP/UDP form address-only flows (ports None).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from .packet_record import NormalizedPacket

TCP, UDP = 6, 17
FWD, BWD = "fwd", "bwd"
NS = 1_000_000_000


@dataclass(frozen=True)
class FlowConfig:
    # Initial defaults, not yet approved by the Product Owners; configurable.
    idle_timeout_s: float = 120.0
    active_timeout_s: float = 1800.0

    def __post_init__(self) -> None:
        if not (self.idle_timeout_s > 0 and self.active_timeout_s > 0):  # also rejects NaN
            raise ValueError("flow timeouts must be positive")


@dataclass
class Flow:
    flow_id: int
    protocol: int
    # forward direction = first observed packet
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    packets: list[NormalizedPacket] = field(default_factory=list)
    directions: list[str] = field(default_factory=list)  # FWD/BWD, parallel to packets
    end_reason: str = "END_OF_CAPTURE"

    @property
    def first_seen_ns(self) -> int:
        return self.packets[0].capture_time_ns

    @property
    def last_seen_ns(self) -> int:
        return self.packets[-1].capture_time_ns

    def add(self, p: NormalizedPacket) -> None:
        self.packets.append(p)
        is_fwd = (p.inner_src_ip, p.inner_src_port) == (self.src_ip, self.src_port)
        self.directions.append(FWD if is_fwd else BWD)


@dataclass
class FlowBuildResult:
    flows: list[Flow]
    excluded: Counter
    packets_in: int
    config: FlowConfig


def exclusion_reason(p: NormalizedPacket) -> str | None:
    """Why a packet cannot be placed in a flow, or None if it can."""
    if p.inner_src_ip is None or p.inner_dst_ip is None or p.inner_protocol is None:
        return "NO_INNER_IPV4"
    if p.inner_ip_fragment_offset:
        return "NON_FIRST_FRAGMENT"
    if p.inner_protocol in (TCP, UDP) and (p.inner_src_port is None or p.inner_dst_port is None):
        return "INNER_L4_PORTS_MISSING"
    if p.capture_time_ns is None:
        return "NO_CAPTURE_TIME"
    return None


def flow_key(p: NormalizedPacket) -> tuple:
    """Direction-independent key: protocol + the two (ip, port) endpoints, sorted."""
    a = (p.inner_src_ip, p.inner_src_port if p.inner_src_port is not None else -1)
    b = (p.inner_dst_ip, p.inner_dst_port if p.inner_dst_port is not None else -1)
    return (p.inner_protocol, *sorted((a, b)))


def build_flows(packets: Iterable[NormalizedPacket], config: FlowConfig = FlowConfig()) -> FlowBuildResult:
    excluded: Counter = Counter()
    eligible: list[tuple[int, int, int, NormalizedPacket]] = []
    n_in = 0
    for index, p in enumerate(packets):
        n_in += 1
        reason = exclusion_reason(p)
        if reason:
            excluded[reason] += 1
            continue
        frame = p.frame_number if p.frame_number is not None else -1
        eligible.append((p.capture_time_ns, frame, index, p))
    eligible.sort(key=lambda e: e[:3])

    idle_ns = int(config.idle_timeout_s * NS)
    active_ns = int(config.active_timeout_s * NS)
    open_flows: dict[tuple, Flow] = {}
    flows: list[Flow] = []
    for t, _, _, p in eligible:
        key = flow_key(p)
        f = open_flows.get(key)
        if f is not None:
            if t - f.last_seen_ns > idle_ns:
                f.end_reason = "IDLE_TIMEOUT"
                f = None
            elif t - f.first_seen_ns > active_ns:
                f.end_reason = "ACTIVE_TIMEOUT"
                f = None
        if f is None:
            f = Flow(len(flows), p.inner_protocol, p.inner_src_ip, p.inner_src_port,
                     p.inner_dst_ip, p.inner_dst_port)
            flows.append(f)
            open_flows[key] = f
        f.add(p)
    return FlowBuildResult(flows, excluded, n_in, config)
