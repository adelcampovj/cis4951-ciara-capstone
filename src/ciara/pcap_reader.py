"""Streaming classic-PCAP reader for the CIARA pipeline (standard library only).

Sprint 1's ``walking_skeleton.read_pcap`` is frozen and returns float timestamps
in a fully materialised list.  The CIARA decoder needs exact nanosecond
timestamps, the original (on-wire) length and frame numbers that match
Wireshark, and must stream large captures, so this reader is separate.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

LINKTYPE_ETHERNET = 1
# Defensive upper bound for one record; a corrupt header must not make us
# allocate an arbitrary amount of memory.
MAX_RECORD_LEN = 262_144

_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class PcapFormatError(ValueError):
    """The file is not a classic Ethernet PCAP this reader supports."""


@dataclass(frozen=True)
class PcapRecord:
    frame_number: int  # 1-based, identical to Wireshark's frame.number
    ts_sec: int
    ts_frac: int
    ts_resolution: int  # fractions per second: 10**6 or 10**9
    captured_len: int
    original_len: int
    data: bytes

    @property
    def capture_time_ns(self) -> int:
        return self.ts_sec * 1_000_000_000 + self.ts_frac * (1_000_000_000 // self.ts_resolution)


def _read_exact(f: BinaryIO, n: int, what: str) -> bytes:
    data = f.read(n)
    if len(data) != n:
        raise PcapFormatError(f"Truncated {what}.")
    return data


def iter_pcap(path: str | Path) -> Iterator[PcapRecord]:
    with Path(path).open("rb") as f:
        header = f.read(24)
        if len(header) != 24:
            raise PcapFormatError("File is shorter than a PCAP global header.")
        if header[:4] == b"\x0a\x0d\x0d\x0a":
            raise PcapFormatError("PCAPNG is not supported; convert with editcap -F pcap.")
        if header[:4] not in _MAGIC:
            raise PcapFormatError("Unrecognised PCAP magic number.")
        endian, resolution = _MAGIC[header[:4]]
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
        if linktype != LINKTYPE_ETHERNET:
            raise PcapFormatError(f"Unsupported link type {linktype}; Ethernet (1) is required.")

        frame_number = 0
        while True:
            rec = f.read(16)
            if not rec:
                return
            if len(rec) != 16:
                raise PcapFormatError("Truncated PCAP record header.")
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", rec)
            if incl_len > MAX_RECORD_LEN:
                raise PcapFormatError(f"Record length {incl_len} exceeds the {MAX_RECORD_LEN}-byte safety limit.")
            frame_number += 1
            data = _read_exact(f, incl_len, f"record data for frame {frame_number}")
            yield PcapRecord(frame_number, ts_sec, ts_frac, resolution, incl_len, orig_len, data)
