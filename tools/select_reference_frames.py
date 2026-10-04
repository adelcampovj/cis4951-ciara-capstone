"""Re-derive the reference frames with the project decoder and check them
against validation/reference_frames.json.  Prints frame numbers only.

    python tools/select_reference_frames.py            (uses CIARA_PCAP)

C08 (Wireshark 'malformed') is a tshark criterion and is not re-derived here;
its frame is also selected by C04.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from ciara.int_decoder import ParseStatus, decode_frame  # noqa: E402
from ciara.local_paths import sponsor_pcap  # noqa: E402
from ciara.pcap_reader import iter_pcap  # noqa: E402


def select(pcap: Path) -> dict[str, int]:
    first: dict[str, int] = {}
    reporters: dict[int, int] = {}
    prev_ns = None

    def mark(key: str, fn: int) -> None:
        first.setdefault(key, fn)

    for rec in iter_pcap(pcap):
        fn = rec.frame_number
        d = decode_frame(rec.data, frame_number=fn, capture_time_ns=rec.capture_time_ns,
                         original_len=rec.original_len)
        ln, i, r = d.lengths, d.inner, d.report
        if d.status is ParseStatus.PASS and d.hops and d.hops[0].complete:
            mark("C01", fn)
        if i and i.protocol == 6 and ln.inner_tcp_data_offset_bytes == 20:
            mark("C02", fn)
        if i and i.protocol == 6 and (ln.inner_tcp_data_offset_bytes or 0) > 20:
            mark("C03", fn)
        if i and i.protocol == 17:
            mark("C04", fn)
        if ln.int_extends_beyond_outer_declared_end:
            mark("C05", fn)
        if ln.inner_ipv4_total_length_declared is not None:
            if ln.inner_ipv4_captured_len > ln.inner_ipv4_total_length_declared:
                mark("C06", fn)
            if ln.inner_ipv4_captured_len == ln.inner_ipv4_total_length_declared:
                mark("C06b", fn)
        if r and d.hops and d.hops[0].switch_id is not None and d.hops[0].switch_id != r.switch_id:
            mark("C07", fn)
        if i and (i.ip_more_fragments or i.ip_fragment_offset):
            mark("C09", fn)
        if prev_ns is not None and rec.capture_time_ns < prev_ns:
            mark("C10", fn)
        prev_ns = rec.capture_time_ns
        if r and r.switch_id not in reporters:
            reporters[r.switch_id] = len(reporters) + 1
            mark(f"C1{reporters[r.switch_id]}", fn)
    return first


def main() -> int:
    derived = select(sponsor_pcap())
    spec = json.loads((REPO / "validation" / "reference_frames.json").read_text(encoding="utf-8"))
    expected = {c.split()[0]: f["frame_number"] for f in spec["frames"] for c in f["criteria"]}
    ok = True
    for key in sorted(expected):
        got = derived.get(key)
        status = "tshark-only" if key == "C08" else ("OK" if got == expected[key] else "MISMATCH")
        ok &= status != "MISMATCH"
        print(f"{key:5} expected={expected[key]:>6} derived={got if got is not None else '-':>6} {status}")
    print("reference set:", sorted(set(expected.values())))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
