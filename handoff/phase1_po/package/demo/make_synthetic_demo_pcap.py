"""Write a small, ENTIRELY SYNTHETIC CIARA-style telemetry PCAP for the installation check.

    py -3.12 demo\\make_synthetic_demo_pcap.py <output.pcap>

Nothing in this file comes from real traffic:
  * every IP address is from the documentation ranges reserved by RFC 5737
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24);
  * MAC addresses are locally administered placeholders (02:00:00:...);
  * switch IDs, ports, timestamps and INT values are made up.

Each frame mimics a CIARA telemetry report: outer Ethernet + VLAN + IPv4 + UDP
(destination port 5900) + 16-byte telemetry report + inner Ethernet + VLAN +
IPv4 + TCP/UDP + INT shim/metadata + one INT hop.  The output is byte-for-byte
deterministic, so its SHA-256 can be compared with EXPECTED_DEMO_RESULTS.md.

Synthetic scenario (16 frames, 1 ms apart):
  1-8   TCP conversation  client 192.0.2.10:50001 <-> server 198.51.100.20:443
        (handshake, data both ways, FIN both ways; frame 4 is reported twice)
  9-10  UDP request/response  client 192.0.2.10:53000 <-> 203.0.113.53:53
  11-15 five single TCP SYNs  192.0.2.66 -> 198.51.100.20 ports 20-24, no replies
  16    a frame that is NOT a telemetry report (outer UDP port 53): the tool
        must exclude it rather than guess
"""
from __future__ import annotations

import hashlib
import socket
import struct
import sys
from pathlib import Path

MAC_A, MAC_B = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
REPORT_SWITCH = 0x0A0B0C0D   # made-up switch ID
HOP_SWITCH = 0x0BADCAFE      # made-up switch ID
BASE_SECONDS = 1_700_000_000  # fixed synthetic capture time
FIN, SYN, PSH, ACK = 0x01, 0x02, 0x08, 0x10

CLIENT, SERVER, DNS, PROBE = "192.0.2.10", "198.51.100.20", "203.0.113.53", "192.0.2.66"


def _eth(ethertype: int = 0x0800, vlan: int = 10) -> bytes:
    return MAC_A + MAC_B + struct.pack("!HH", 0x8100, vlan) + struct.pack("!H", ethertype)


def _ipv4(total_len: int, proto: int, src: str, dst: str, ident: int) -> bytes:
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ident, 0x4000, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))


def _int_block(ingress_ts: int) -> bytes:
    shim = bytes([1, 0, 9, 0])                                 # INT shim: 9 words
    md = bytes([0x10, 0x00, 6, 9, 0xFC, 0, 0, 0])             # Hop ML 6, bits 0-5
    hop = [HOP_SWITCH, (1 << 16) | 2, 0xFFFFFFFF, 0x00000123, ingress_ts, ingress_ts + 1391]
    return shim + md + b"".join(struct.pack("!I", w) for w in hop)


def telemetry_frame(src: str, sport: int, dst: str, dport: int, *, proto: int = 6, flags: int = ACK,
                    payload: int = 0, ident: int = 1, seq: int = 1000, ack: int = 2000,
                    outer_udp_dst: int = 5900) -> bytes:
    int_bytes = _int_block(ingress_ts=5000 + ident)
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 512, 0xBEEF, 0)
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(int_bytes) + payload, 0xCAFE)
    l3_payload = l4 + int_bytes + bytes(payload)
    inner = _eth(vlan=20) + _ipv4(20 + len(l3_payload), proto, src, dst, ident) + l3_payload
    report = bytes([0x14, 0x00, 0x00, 0x40]) + struct.pack("!III", REPORT_SWITCH, ident, 4000 + ident)
    udp_payload = report + inner
    declared = 20 + 8 + len(udp_payload) - 4  # CIARA quirk: outer lengths 4 bytes short
    return (_eth() + _ipv4(declared, 17, "203.0.113.200", "203.0.113.201", ident)
            + struct.pack("!HHHH", 40000, outer_udp_dst, declared - 20, 0) + udp_payload)


def demo_frames() -> list[bytes]:
    tcp = lambda s, sp, d, dp, fl, ident, payload=0: telemetry_frame(s, sp, d, dp, flags=fl, ident=ident,
                                                                    payload=payload)
    ack_frame = tcp(CLIENT, 50001, SERVER, 443, ACK, 3)
    frames = [
        tcp(CLIENT, 50001, SERVER, 443, SYN, 1),
        tcp(SERVER, 443, CLIENT, 50001, SYN | ACK, 2),
        ack_frame,
        ack_frame,                                    # same inner packet reported twice
        tcp(CLIENT, 50001, SERVER, 443, PSH | ACK, 4, payload=100),
        tcp(SERVER, 443, CLIENT, 50001, PSH | ACK, 5, payload=300),
        tcp(CLIENT, 50001, SERVER, 443, FIN | ACK, 6),
        tcp(SERVER, 443, CLIENT, 50001, FIN | ACK, 7),
        telemetry_frame(CLIENT, 53000, DNS, 53, proto=17, payload=30, ident=8),
        telemetry_frame(DNS, 53, CLIENT, 53000, proto=17, payload=120, ident=9),
        *[tcp(PROBE, 41000 + p, SERVER, p, SYN, 10 + p) for p in range(20, 25)],
        telemetry_frame(CLIENT, 50002, SERVER, 443, ident=40, outer_udp_dst=53),  # not telemetry
    ]
    return frames


def write_pcap(path: Path, frames: list[bytes]) -> None:
    out = b"\x4d\x3c\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1)  # ns-resolution PCAP
    for n, data in enumerate(frames):
        out += struct.pack("<IIII", BASE_SECONDS, n * 1_000_000, len(data), len(data)) + data
    path.write_bytes(out)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: make_synthetic_demo_pcap.py <output.pcap>", file=sys.stderr)
        return 2
    path = Path(argv[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    frames = demo_frames()
    write_pcap(path, frames)
    print(f"Wrote {len(frames)} SYNTHETIC frames to {path}")
    print(f"SHA-256: {hashlib.sha256(path.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
