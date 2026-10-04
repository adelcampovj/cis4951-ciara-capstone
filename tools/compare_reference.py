"""Field-by-field comparison: Product Owner Lua / Wireshark vs Python decoder.

    python tools/compare_reference.py --frames reference
    python tools/compare_reference.py --frames all

Requires a matching export from tools/export_lua_reference.py in CIARA_LOCAL_OUT.

Writes
  CIARA_LOCAL_OUT/comparison_<mode>_raw.csv          RAW values (local only)
  validation/results/<mode>_comparison.json / .md    SANITIZED: statuses, counts,
                                                     tokens -- no sponsor values
Exit code 1 if any field FAILs.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from ciara import lua_parity as lp  # noqa: E402
from ciara.int_decoder import DecodedFrame, candidate_spec_report_flags  # noqa: E402
from ciara.local_paths import (LocalPathError, lua_reference, raw_output_dir,  # noqa: E402
                               sha256_file, sponsor_pcap)
from ciara.sanitize import Tokenizer  # noqa: E402

RESULTS = REPO / "validation" / "results"
CATEGORIES = ("match", "mismatch", "missing_lua", "missing_python", "not_implemented")
PROTO_NAMES = {6: "TCP", 17: "UDP"}


def load_reference(out_dir: Path, mode: str, pcap_sha: str, lua_sha: str) -> dict[int, lp.Row]:
    tsv = out_dir / f"lua_reference_{mode}.tsv"
    meta_path = out_dir / f"lua_reference_{mode}_meta.json"
    if not tsv.is_file() or not meta_path.is_file():
        raise LocalPathError(f"Run tools/export_lua_reference.py --frames {mode} first.")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if meta["pcap"]["sha256"] != pcap_sha or meta["lua"]["sha256"] != lua_sha:
        raise LocalPathError("Reference export was produced from a different PCAP or Lua file.")
    if meta["fields"] != lp.tshark_fields():
        raise LocalPathError("Reference export field list is stale; re-run the export.")
    return lp.parse_tshark_tsv(tsv.read_text(encoding="utf-8")), meta


def frame_context(d: DecodedFrame, tok: Tokenizer) -> dict:
    hop = d.hops[0] if d.hops else None
    return {
        "decoder_status": d.status.value,
        "decoder_reason": d.reason,
        "decoder_warnings": d.warnings,
        "reporting_switch": tok.token("SW", d.report.switch_id) if d.report else None,
        "hop_switch": tok.token("SW", hop.switch_id) if hop else None,
        "hop_ingress_port": tok.token("PORT", (hop.switch_id, hop.ingress_port)) if hop else None,
        "hop_egress_port": tok.token("PORT", (hop.switch_id, hop.egress_port)) if hop else None,
        "inner_protocol": PROTO_NAMES.get(d.inner.protocol, "OTHER") if d.inner else None,
        "inner_endpoints": [tok.token("ENDPOINT", d.inner.src_ip), tok.token("ENDPOINT", d.inner.dst_ip)] if d.inner else None,
    }


def capture_findings(decoded: dict[int, DecodedFrame], tok: Tokenizer) -> dict:
    """Sanitized format characterisation recomputed with the project decoder."""
    c: dict[str, Counter] = defaultdict(Counter)
    prev = None
    backward = 0
    hop_vs_report = Counter()
    for fn in sorted(decoded):
        d = decoded[fn]
        ln = d.lengths
        c["decoder_status"][f"{d.status.value}/{d.reason}"] += 1
        for w in d.warnings:
            c["decoder_warnings"][w] += 1
        c["outer_vlan_tags"][ln.outer_vlan_tags] += 1
        c["inner_vlan_tags"][ln.inner_vlan_tags] += 1
        c["outer_captured_bytes_beyond_declared_ipv4_end"][ln.outer_captured_beyond_declared_ipv4_end] += 1
        c["int_extends_beyond_outer_declared_end"][ln.int_extends_beyond_outer_declared_end] += 1
        c["int_within_declared_inner_ipv4"][ln.int_within_declared_inner_ipv4] += 1
        if ln.inner_ipv4_total_length_declared is not None:
            delta = ln.inner_ipv4_total_length_declared - ln.inner_ipv4_captured_len
            c["inner_ipv4_declared_vs_captured"]["declared>captured" if delta > 0 else
                                                  "equal" if delta == 0 else "declared<captured"] += 1
        if d.inner:
            c["inner_protocol"][PROTO_NAMES.get(d.inner.protocol, "OTHER")] += 1
        if ln.inner_tcp_data_offset_bytes is not None:
            c["inner_tcp_data_offset"]["=20" if ln.inner_tcp_data_offset_bytes == 20 else ">20"] += 1
        if d.metadata:
            bits = "".join(map(str, d.metadata.instruction_bits))
            c["instruction_bits_0to7 / hop_ml / shim_len_words"][f"{bits} / {d.metadata.hop_ml} / {d.shim.length_words}"] += 1
            c["hop_count"][d.hop_count] += 1
        for h in d.hops:
            c["hop_latency_onwire_is_0xFFFFFFFF"][h.hop_latency_onwire == 0xFFFFFFFF] += 1
            c["hop_latency_lua_from_timestamps"][h.hop_latency_from_timestamps] += 1
            if h.ingress_timestamp is not None and h.egress_timestamp is not None:
                c["hop_timestamp_wraparound"][h.egress_timestamp < h.ingress_timestamp] += 1
        if d.report:
            r = d.report
            c["report_lua_drop/queue/flow"][f"{r.drop}/{r.queue}/{r.flow}"] += 1
            s = candidate_spec_report_flags(r.raw_header)
            c["report_candidate_spec_drop/queue/flow (UNCONFIRMED)"][f"{s['drop']}/{s['queue']}/{s['flow']}"] += 1
            sw = tok.token("SW", r.switch_id)
            c["reports_per_reporting_switch"][sw] += 1
            if d.hops and d.hops[0].switch_id is not None:
                hop_vs_report[(sw, tok.token("SW", d.hops[0].switch_id) == sw)] += 1
        if prev is not None and d.capture_time_ns < prev:
            backward += 1
        prev = d.capture_time_ns
    out = {k: {str(kk): vv for kk, vv in sorted(v.items(), key=lambda kv: str(kv[0]))} for k, v in c.items()}
    out["hop_switch_equals_report_switch_by_reporter"] = {f"{sw} {'same' if same else 'different'}": n
                                                          for (sw, same), n in sorted(hop_vs_report.items())}
    out["capture_time_backward_steps"] = backward
    out["distinct_switch_tokens"] = tok.count("SW")
    return out


def write_md(path: Path, mode: str, summary: dict) -> None:
    lines = [f"# CIARA Lua-parity comparison: {mode} frames", "",
             "Sanitized output of `tools/compare_reference.py`. Statuses and counts only; "
             "no IP/MAC addresses, switch IDs, port IDs, inner ports or raw timestamps.", "",
             f"- PCAP: `{summary['pcap']['filename']}` SHA-256 `{summary['pcap']['sha256']}`",
             f"- Lua: `{summary['lua']['filename']}` SHA-256 `{summary['lua']['sha256']}`",
             f"- {summary['tshark_version']}",
             f"- Frames compared: {summary['frames_compared']}", ""]
    if mode == "reference":
        frames = summary["frames"]
        fns = [str(f["frame_number"]) for f in frames]
        lines += ["## Frame context (tokens)", "",
                  "| Frame | Decoder status | Inner | Reporter | Hop switch |", "|---|---|---|---|---|"]
        for f in frames:
            ctx = f["context"]
            lines.append(f"| {f['frame_number']} | {ctx['decoder_status']} ({ctx['decoder_reason']}) | "
                         f"{ctx['inner_protocol']} | {ctx['reporting_switch']} | {ctx['hop_switch']} |")
        lines += ["", "## Field status per frame", "",
                  "| Field | Source | " + " | ".join(fns) + " |", "|---|---|" + "---|" * len(fns)]
        for spec in lp.SPECS:
            cells = [f["fields"][spec.name] for f in frames]
            lines.append(f"| {spec.name} | {spec.source} | " + " | ".join(cells) + " |")
    lines += ["", "## Aggregate per field", "",
              "| Field | Source | Frames with value on both sides | Match | Mismatch | Missing Lua | Missing Python | Not implemented |",
              "|---|---|---|---|---|---|---|---|"]
    for name, agg in summary["fields"].items():
        lines.append(f"| {name} | {agg['source']} | {agg['match'] + agg['mismatch']} | {agg['match']} | "
                     f"{agg['mismatch']} | {agg['missing_lua']} | {agg['missing_python']} | {agg['not_implemented']} |")
    lines += ["", f"**Overall: {summary['overall']}**", ""]
    if "capture_findings" in summary:
        lines += ["## Capture-format findings (project decoder, sanitized)", "", "```json",
                  json.dumps(summary["capture_findings"], indent=2), "```", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--frames", choices=("reference", "all"), default="reference")
    ap.add_argument("--reference-file", type=Path, default=REPO / "validation" / "reference_frames.json")
    ap.add_argument("--allow-unsafe-output", action="store_true")
    args = ap.parse_args()

    pcap, lua = sponsor_pcap(), lua_reference()
    out_dir = raw_output_dir(args.allow_unsafe_output)
    pcap_sha, lua_sha = sha256_file(pcap), sha256_file(lua)
    rows, meta = load_reference(out_dir, args.frames, pcap_sha, lua_sha)

    wanted = lp.load_reference_frames(args.reference_file) if args.frames == "reference" else None
    decoded = lp.decode_frames(pcap, wanted)
    frame_numbers = sorted(decoded) if wanted is None else sorted(wanted)
    missing_rows = [fn for fn in frame_numbers if fn not in rows]
    if missing_rows:
        raise SystemExit(f"{len(missing_rows)} frame(s) missing from the Lua export")

    tok = Tokenizer()
    agg = {s.name: dict.fromkeys(CATEGORIES, 0) | {"source": s.source} for s in lp.SPECS}
    frames_out = []
    raw_csv = out_dir / f"comparison_{args.frames}_raw.csv"
    with raw_csv.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["frame", "field", "status", "category", "lua_value", "python_value"])
        for fn in frame_numbers:
            d, row = decoded[fn], rows[fn]
            ctx = frame_context(d, tok)
            statuses = {}
            for spec in lp.SPECS:
                status, cat = lp.compare_field(spec, row, d)
                statuses[spec.name] = status
                if cat in agg[spec.name]:
                    agg[spec.name][cat] += 1
                if args.frames == "reference" or status not in (lp.PASS, lp.NA):
                    py = spec.py(d) if spec.py else None
                    w.writerow([fn, spec.name, status, cat, "|".join(spec.lua(row) or []),
                                "|".join(map(str, py or []))])
            frames_out.append({"frame_number": fn, "context": ctx, "fields": statuses})

    any_fail = any(a["mismatch"] or a["missing_lua"] or a["missing_python"] for a in agg.values())
    any_ni = any(a["not_implemented"] for a in agg.values())
    summary = {
        "mode": args.frames,
        "pcap": {"filename": pcap.name, "sha256": pcap_sha},
        "lua": {"filename": lua.name, "sha256": lua_sha},
        "tshark_version": meta["tshark_version"],
        "frames_compared": len(frame_numbers),
        "overall": "FAIL" if any_fail else ("PASS (with NOT_IMPLEMENTED fields)" if any_ni else "PASS"),
        "fields": agg,
    }
    if args.frames == "reference":
        summary["frames"] = frames_out
    else:
        summary["capture_findings"] = capture_findings(decoded, Tokenizer())

    RESULTS.mkdir(parents=True, exist_ok=True)
    stem = "reference" if args.frames == "reference" else "full_capture"
    (RESULTS / f"{stem}_comparison.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_md(RESULTS / f"{stem}_comparison.md", args.frames, summary)

    print(f"{summary['frames_compared']} frame(s) compared -> {summary['overall']}")
    print(f"{'field':40} {'both':>6} {'match':>6} {'mism':>5} {'noLua':>6} {'noPy':>5} {'NI':>3}")
    for name, a in agg.items():
        print(f"{name:40} {a['match'] + a['mismatch']:>6} {a['match']:>6} {a['mismatch']:>5} "
              f"{a['missing_lua']:>6} {a['missing_python']:>5} {a['not_implemented']:>3}")
    print(f"Sanitized results: validation/results/{stem}_comparison.(json|md); raw diff: CIARA_LOCAL_OUT/{raw_csv.name}")
    return 1 if any_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
