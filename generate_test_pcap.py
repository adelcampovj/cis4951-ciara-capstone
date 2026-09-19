from __future__ import annotations

import ipaddress
import struct
import time
from pathlib import Path

OUTPUT = Path(__file__).parent / "data" / "synthetic" / "sprint1_scan_like.pcap"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def mac_bytes(mac: str) -> bytes:
    return bytes(int(part, 16) for part in mac.split(":"))


def ipv4_bytes(ip: str) -> bytes:
    return ipaddress.IPv4Address(ip).packed


def build_tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    seq: int,
    ack: int = 0,
) -> bytes:
    src_mac = mac_bytes("02:00:00:00:00:01")
    dst_mac = mac_bytes("02:00:00:00:00:02")
    ethernet = dst_mac + src_mac + struct.pack("!H", 0x0800)

    src_ip_b = ipv4_bytes(src_ip)
    dst_ip_b = ipv4_bytes(dst_ip)

    version_ihl = 0x45
    dscp_ecn = 0
    total_length = 20 + 20
    identification = seq & 0xFFFF
    flags_fragment = 0x4000
    ttl = 64
    protocol = 6

    ip_header_wo_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        dscp_ecn,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        0,
        src_ip_b,
        dst_ip_b,
    )
    ip_checksum = checksum(ip_header_wo_checksum)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        dscp_ecn,
        total_length,
        identification,
        flags_fragment,
        ttl,
        protocol,
        ip_checksum,
        src_ip_b,
        dst_ip_b,
    )

    data_offset_reserved = 5 << 4
    window = 64240
    urgent = 0
    tcp_header_wo_checksum = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        data_offset_reserved,
        flags,
        window,
        0,
        urgent,
    )
    pseudo_header = src_ip_b + dst_ip_b + struct.pack("!BBH", 0, protocol, len(tcp_header_wo_checksum))
    tcp_checksum = checksum(pseudo_header + tcp_header_wo_checksum)
    tcp_header = struct.pack(
        "!HHLLBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        data_offset_reserved,
        flags,
        window,
        tcp_checksum,
        urgent,
    )
    return ethernet + ip_header + tcp_header


def write_pcap(packets: list[tuple[float, bytes]]) -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("wb") as f:
        # Classic PCAP, little-endian, microsecond timestamps, Ethernet link type.
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, packet in packets:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(packet), len(packet)))
            f.write(packet)


def main() -> None:
    packets: list[tuple[float, bytes]] = []
    t = time.time()

    # Small benign-looking TCP exchange on HTTPS.
    benign = [
        ("10.0.0.10", "10.0.0.20", 51515, 443, 0x02),  # SYN
        ("10.0.0.20", "10.0.0.10", 443, 51515, 0x12),  # SYN-ACK
        ("10.0.0.10", "10.0.0.20", 51515, 443, 0x10),  # ACK
        ("10.0.0.10", "10.0.0.20", 51515, 443, 0x18),  # PSH-ACK
        ("10.0.0.20", "10.0.0.10", 443, 51515, 0x10),  # ACK
        ("10.0.0.20", "10.0.0.10", 443, 51515, 0x18),  # PSH-ACK
        ("10.0.0.10", "10.0.0.20", 51515, 443, 0x11),  # FIN-ACK
        ("10.0.0.20", "10.0.0.10", 443, 51515, 0x11),  # FIN-ACK
    ]
    for i, (src, dst, sport, dport, flags) in enumerate(benign):
        packets.append((t + i * 0.02, build_tcp_packet(src, dst, sport, dport, flags, 100 + i)))

    # Offline synthetic scan-like pattern: one source sends SYN packets to many destination ports.
    scan_src = "10.0.0.50"
    scan_dst = "10.0.0.20"
    for i, port in enumerate(range(1000, 1030)):
        packets.append(
            (
                t + 1 + i * 0.01,
                build_tcp_packet(scan_src, scan_dst, 40000 + i, port, 0x02, 1000 + i),
            )
        )

    write_pcap(packets)
    print(f"Created {OUTPUT}")
    print(f"Packets written: {len(packets)}")


if __name__ == "__main__":
    main()
