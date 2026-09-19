from __future__ import annotations

import argparse
import ipaddress
import json
import math
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import BinaryIO


TCP_FLAG_NAMES = {
    0x01: "FIN",
    0x02: "SYN",
    0x04: "RST",
    0x08: "PSH",
    0x10: "ACK",
    0x20: "URG",
    0x40: "ECE",
    0x80: "CWR",
}


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None
    packet_length: int
    tcp_flags: list[str]


def _read_exact(f: BinaryIO, n: int) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise EOFError
    return data


def read_pcap(path: Path) -> list[tuple[float, bytes]]:
    packets: list[tuple[float, bytes]] = []
    with path.open("rb") as f:
        global_header = _read_exact(f, 24)
        magic = global_header[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, ts_scale = "<", 1_000_000
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, ts_scale = ">", 1_000_000
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, ts_scale = "<", 1_000_000_000
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, ts_scale = ">", 1_000_000_000
        else:
            raise ValueError("Unsupported file format. Sprint 1 parser expects classic PCAP, not PCAPNG.")

        network = struct.unpack(endian + "I", global_header[20:24])[0]
        if network != 1:
            raise ValueError(f"Unsupported link type {network}. Sprint 1 parser expects Ethernet (DLT_EN10MB).")

        while True:
            packet_header = f.read(16)
            if not packet_header:
                break
            if len(packet_header) != 16:
                raise ValueError("Truncated PCAP packet header.")
            ts_sec, ts_fraction, incl_len, _orig_len = struct.unpack(endian + "IIII", packet_header)
            packet = f.read(incl_len)
            if len(packet) != incl_len:
                raise ValueError("Truncated packet data in PCAP.")
            packets.append((ts_sec + ts_fraction / ts_scale, packet))
    return packets


def parse_packet(timestamp: float, raw: bytes) -> PacketRecord | None:
    if len(raw) < 14:
        return None

    offset = 14
    ether_type = struct.unpack("!H", raw[12:14])[0]

    # Support one or more common VLAN tags.
    while ether_type in (0x8100, 0x88A8, 0x9100):
        if len(raw) < offset + 4:
            return None
        ether_type = struct.unpack("!H", raw[offset + 2:offset + 4])[0]
        offset += 4

    if ether_type != 0x0800 or len(raw) < offset + 20:
        return None

    version_ihl = raw[offset]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(raw) < offset + ihl:
        return None

    protocol_num = raw[offset + 9]
    src_ip = str(ipaddress.IPv4Address(raw[offset + 12:offset + 16]))
    dst_ip = str(ipaddress.IPv4Address(raw[offset + 16:offset + 20]))
    transport = offset + ihl

    src_port = dst_port = None
    tcp_flags: list[str] = []
    protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(protocol_num, f"IP-{protocol_num}")

    if protocol_num == 6 and len(raw) >= transport + 20:
        src_port, dst_port = struct.unpack("!HH", raw[transport:transport + 4])
        flags_byte = raw[transport + 13]
        tcp_flags = [name for bit, name in TCP_FLAG_NAMES.items() if flags_byte & bit]
    elif protocol_num == 17 and len(raw) >= transport + 8:
        src_port, dst_port = struct.unpack("!HH", raw[transport:transport + 4])

    return PacketRecord(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        packet_length=len(raw),
        tcp_flags=tcp_flags,
    )


def canonical_flow_key(p: PacketRecord) -> tuple:
    left = (p.src_ip, p.src_port or 0)
    right = (p.dst_ip, p.dst_port or 0)
    a, b = sorted((left, right))
    return (p.protocol, a[0], a[1], b[0], b[1])


def summarize(records: list[PacketRecord]) -> dict:
    if not records:
        return {
            "packets_parsed": 0,
            "flow_count": 0,
            "label": "UNKNOWN",
            "evidence": ["No IPv4 packets were parsed."],
        }

    records = sorted(records, key=lambda p: p.timestamp)
    start = records[0].timestamp
    end = records[-1].timestamp
    duration = max(end - start, 0.000001)

    protocol_counts = Counter(p.protocol for p in records)
    flag_counts = Counter(flag for p in records for flag in p.tcp_flags)
    flows: dict[tuple, list[PacketRecord]] = defaultdict(list)
    for p in records:
        flows[canonical_flow_key(p)].append(p)

    unique_src_ips = sorted({p.src_ip for p in records})
    unique_dst_ips = sorted({p.dst_ip for p in records})
    unique_src_ports = sorted({p.src_port for p in records if p.src_port is not None})
    unique_dst_ports = sorted({p.dst_port for p in records if p.dst_port is not None})
    total_bytes = sum(p.packet_length for p in records)

    # Preliminary Sprint 1 rule: detect a scan-like SYN pattern from one source to one destination.
    pair_stats: dict[tuple[str, str], dict] = defaultdict(lambda: {"syn_count": 0, "ack_count": 0, "dst_ports": set()})
    for p in records:
        if p.protocol != "TCP":
            continue
        key = (p.src_ip, p.dst_ip)
        if "SYN" in p.tcp_flags and "ACK" not in p.tcp_flags:
            pair_stats[key]["syn_count"] += 1
        if "ACK" in p.tcp_flags:
            pair_stats[key]["ack_count"] += 1
        if p.dst_port is not None:
            pair_stats[key]["dst_ports"].add(p.dst_port)

    suspicious_pair = None
    for pair, stats in pair_stats.items():
        if stats["syn_count"] >= 20 and len(stats["dst_ports"]) >= 20:
            suspicious_pair = (pair, stats)
            break

    if suspicious_pair:
        (src, dst), stats = suspicious_pair
        label = "TCP_SCAN_LIKE"
        evidence = [
            f"Source {src} contacted {len(stats['dst_ports'])} unique destination ports on {dst}.",
            f"Observed {stats['syn_count']} SYN packets without the ACK flag from that source to that destination.",
            "Sprint 1 rule threshold: at least 20 SYN packets and at least 20 unique destination ports.",
        ]
    else:
        label = "BENIGN_OR_NO_SCAN_PATTERN"
        evidence = [
            "No source/destination pair met the Sprint 1 scan-like rule threshold.",
            "This is only a walking-skeleton rule and is not a final attack classifier.",
        ]

    flow_summaries = []
    for key, pkts in sorted(flows.items(), key=lambda item: item[0]):
        first = min(p.timestamp for p in pkts)
        last = max(p.timestamp for p in pkts)
        flow_summaries.append({
            "protocol": key[0],
            "endpoint_a_ip": key[1],
            "endpoint_a_port": key[2],
            "endpoint_b_ip": key[3],
            "endpoint_b_port": key[4],
            "duration_seconds": round(max(last - first, 0.0), 6),
            "packet_count": len(pkts),
            "byte_count": sum(p.packet_length for p in pkts),
        })

    return {
        "episode": {
            "start_timestamp": start,
            "end_timestamp": end,
            "duration_seconds": round(duration, 6),
            "packets_parsed": len(records),
            "flow_count": len(flows),
            "total_bytes": total_bytes,
            "unique_src_ips": len(unique_src_ips),
            "unique_dst_ips": len(unique_dst_ips),
            "unique_src_ports": len(unique_src_ports),
            "unique_dst_ports": len(unique_dst_ports),
            "protocol_counts": dict(protocol_counts),
            "tcp_flag_counts": dict(flag_counts),
            "packets_per_second": round(len(records) / duration, 3),
            "bytes_per_second": round(total_bytes / duration, 3),
        },
        "flow_summaries": flow_summaries,
        "label": label,
        "evidence": evidence,
        "rule": "TCP_SCAN_LIKE if one src/dst pair has >=20 SYN-without-ACK packets and >=20 unique destination ports",
        "limitations": [
            "Sprint 1 walking skeleton only; the rule is intentionally simple.",
            "Classic Ethernet/IPv4 PCAP is supported; PCAPNG and CIARA-specific INT decoding are not implemented yet.",
            "The real CIARA telemetry PCAP is still required to validate encapsulation and telemetry fields.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Sprint 1 PCAP walking skeleton")
    parser.add_argument("pcap", type=Path, help="Path to a classic Ethernet PCAP file")
    parser.add_argument("--output", type=Path, help="Optional JSON output file")
    parser.add_argument("--show-packets", action="store_true", help="Include parsed packet records in JSON output")
    args = parser.parse_args()

    raw_packets = read_pcap(args.pcap)
    parsed = [record for ts, raw in raw_packets if (record := parse_packet(ts, raw)) is not None]
    result = summarize(parsed)
    result["capture"] = str(args.pcap)
    result["raw_packets_read"] = len(raw_packets)
    if args.show_packets:
        result["packets"] = [asdict(p) for p in parsed]

    text = json.dumps(result, indent=2)
    print(text)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
        print(f"\nSaved JSON output to {args.output}")


if __name__ == "__main__":
    main()
