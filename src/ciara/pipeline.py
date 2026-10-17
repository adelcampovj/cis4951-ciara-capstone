"""Phase I pipeline: PCAP -> decoded reports -> flows -> features -> anonymized files
(Sprint 3, card #780).  CLI: ``tools/run_phase1_pipeline.py``.

Outputs, all written to ``out_dir`` (must be local-only: outside the
repository and outside cloud-synced folders, because even anonymized
per-flow rows are sponsor-derived):

  flows.csv                    one anonymized row per flow (#746 features)
  groups_<grouping>.csv        one anonymized row per group (#778 features)
  manifest.json                input/output SHA-256, code hash, config, key
                               fingerprint, counts (no paths, no clock time)
  summary.json                 sanitized aggregates only (no pseudonyms, no
                               ports, no absolute times): safe as evidence
  flows_raw.csv, groups_*_raw.csv   only with write_raw=True: RAW identifiers

Every sanitized text is leak-scanned before it is written; any finding stops
the run (fail closed).  Output bytes depend only on input, code, config and
key, so a re-run reproduces them exactly.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import platform
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .anonymize import (FLOW_COLUMN_POLICY, GROUP_COLUMN_POLICY, AnonymizationError, Anonymizer,
                        key_fingerprint, sanitize_flow_row, sanitize_group_row, sanitized_columns,
                        scan_for_leaks)
from .flow_features import FLOW_FEATURE_COLUMNS, flow_features
from .flows import FlowConfig, build_flows
from .group_features import GROUP_FEATURE_COLUMNS, GROUP_KEYS, group_features
from .int_decoder import decode_frame
from .local_paths import assert_local_only, sha256_file
from .packet_record import to_normalized
from .pcap_reader import iter_pcap

PIPELINE_VERSION = "sprint-3-phase1"
SRC_DIR = Path(__file__).resolve().parent
QUANTILES = (0.0, 0.5, 0.9, 0.99, 1.0)
NS = 1_000_000_000
PROTO_NAMES = {6: "TCP", 17: "UDP", 1: "ICMP"}


@dataclass(frozen=True)
class PipelineConfig:
    idle_timeout_s: float = 120.0
    active_timeout_s: float = 1800.0
    window_s: float | None = None
    group_by: tuple[str, ...] = GROUP_KEYS
    write_raw: bool = False


@dataclass
class PipelineResult:
    out_dir: Path
    summary: dict
    manifest: dict
    files: dict[str, str] = field(default_factory=dict)  # name -> sha256


def code_sha256() -> str:
    """Hash of the pipeline source files, so evidence names the exact code."""
    h = hashlib.sha256()
    for p in sorted(SRC_DIR.glob("*.py")):
        h.update(p.name.encode() + b"\0" + p.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def _csv_text(rows: list[dict], columns: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, lineterminator="\n", extrasaction="raise")
    w.writeheader()
    for r in rows:
        w.writerow({k: ("" if v is None else v) for k, v in r.items()})
    return buf.getvalue()


def _quantiles(values: list[float]) -> dict | None:
    if not values:
        return None
    s = sorted(values)
    return {f"p{int(q * 100)}": s[min(len(s) - 1, int(q * (len(s) - 1) + 0.5))] for q in QUANTILES}


def _summary(n_frames, statuses, build, flow_rows, groups, capture_start, capture_end) -> dict:
    """Sanitized aggregates: counts and distributions, no identifiers of any kind."""
    eligible = sum(len(f.packets) for f in build.flows)
    out = {
        "frames_read": n_frames,
        "decoder_status": dict(sorted(statuses.items())),
        "capture_span_s": None if capture_start is None else (capture_end - capture_start) / NS,
        "packets_eligible_for_flows": eligible,
        "packets_excluded": dict(sorted(build.excluded.items())),
        "flows": len(flow_rows),
        "flows_by_protocol": dict(sorted(Counter(PROTO_NAMES.get(r["protocol"], "OTHER") for r in flow_rows).items())),
        "flows_by_end_reason": dict(sorted(Counter(r["end_reason"] for r in flow_rows).items())),
        "flows_by_direction_basis": dict(sorted(Counter(r["direction_basis"] for r in flow_rows).items())),
        "single_packet_flows": sum(1 for r in flow_rows if r["packets_total"] == 1),
        "flows_without_bwd_packets": sum(1 for r in flow_rows if r["packets_bwd"] == 0),
        "flows_with_repeated_reports": sum(1 for r in flow_rows if r["reports_repeated"]),
        "reports_repeated_total": sum(r["reports_repeated"] for r in flow_rows),
        "flows_reported_by_multiple_switches": sum(1 for r in flow_rows if r["reporting_switches"] > 1),
        "inner_truncated_copies_total": sum(r["inner_truncated_copies"] for r in flow_rows),
        "flow_packets_quantiles": _quantiles([r["packets_total"] for r in flow_rows]),
        "flow_bytes_ip_declared_quantiles": _quantiles([r["bytes_ip_declared_total"] for r in flow_rows]),
        "flow_duration_s_quantiles": _quantiles([r["duration_s"] for r in flow_rows]),
        "groups": {},
    }
    for by, rows in groups.items():
        ent = [g["entropy_dst_ports_bits"] for g in rows if g["entropy_dst_ports_bits"] is not None]
        out["groups"][by] = {
            "groups": len(rows),
            "windows": len({g["window_index"] for g in rows}),
            "flows_per_group_quantiles": _quantiles([g["flows"] for g in rows]),
            "unique_dst_ports_quantiles": _quantiles([g["unique_dst_ports"] for g in rows]),
            "unique_dst_ips_quantiles": _quantiles([g["unique_dst_ips"] for g in rows]),
            "entropy_dst_ports_bits_quantiles": _quantiles(ent),
        }
    return out


def run_pipeline(pcap: str | Path, out_dir: str | Path, key: bytes,
                 config: PipelineConfig = PipelineConfig()) -> PipelineResult:
    pcap = Path(pcap)
    out_dir = assert_local_only(Path(out_dir), "Pipeline output directory")
    anon = Anonymizer(key)
    # validate the whole configuration before reading any data
    flow_config = FlowConfig(config.idle_timeout_s, config.active_timeout_s)
    for by in config.group_by:
        group_features([], by, config.window_s)  # raises ValueError on a bad grouping/window

    # 1. decode every frame with the validated Sprint 2 decoder
    statuses: Counter = Counter()
    packets = []
    switch_ids: set[int] = set()
    capture_start = capture_end = None  # over ALL frames, not only those placed in flows
    for rec in iter_pcap(pcap):
        d = decode_frame(rec.data, frame_number=rec.frame_number, capture_time_ns=rec.capture_time_ns,
                         original_len=rec.original_len)
        statuses[f"{d.status.value}/{d.reason}"] += 1
        if d.report:
            switch_ids.add(d.report.switch_id)
        switch_ids.update(h.switch_id for h in d.hops if h.switch_id is not None)
        packets.append(to_normalized(d))
        t = rec.capture_time_ns
        capture_start = t if capture_start is None else min(capture_start, t)
        capture_end = t if capture_end is None else max(capture_end, t)
    n_frames = len(packets)

    # 2-4. flows, flow features, group features (windows aligned to the first frame)
    build = build_flows(packets, flow_config)
    flow_rows = [flow_features(f) for f in build.flows]
    groups = {by: group_features(flow_rows, by, config.window_s, capture_start) for by in config.group_by}

    # 5. anonymize; sanitized rows are ordered by flow id / pseudonym, never by raw value.
    # Relative times are offsets from the first frame's capture time.
    start = capture_start or 0
    texts: dict[str, str] = {}
    san_flows = [sanitize_flow_row(r, anon, start) for r in flow_rows]
    texts["flows.csv"] = _csv_text(san_flows, sanitized_columns(FLOW_FEATURE_COLUMNS, FLOW_COLUMN_POLICY))
    group_cols = sanitized_columns(GROUP_FEATURE_COLUMNS, GROUP_COLUMN_POLICY)
    for by, rows in groups.items():
        san = sorted((sanitize_group_row(g, anon, start) for g in rows),
                     key=lambda g: (g["window_index"], g["group_key"]))
        texts[f"groups_{by}.csv"] = _csv_text(san, group_cols)
    summary = _summary(n_frames, statuses, build, flow_rows, groups, capture_start, capture_end)
    texts["summary.json"] = json.dumps(summary, indent=2, sort_keys=False) + "\n"

    # 6. leak scan, fail closed.  Switch IDs with < 5 digits are skipped: they
    # would collide with ordinary counts (documented limitation).
    raw = anon.raw_values("IP") | {str(s) for s in switch_ids if s >= 10_000}
    for name, text in texts.items():
        findings = scan_for_leaks(text, raw)
        if findings:
            raise AnonymizationError(f"Leak scan failed for {name}: {findings}; nothing was written.")

    if config.write_raw:
        texts["flows_raw.csv"] = _csv_text(flow_rows, FLOW_FEATURE_COLUMNS)
        for by, rows in groups.items():
            texts[f"groups_{by}_raw.csv"] = _csv_text(rows, GROUP_FEATURE_COLUMNS)

    # 7. write, then the manifest over what was written
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {}
    for name, text in texts.items():
        data = text.encode("utf-8")
        (out_dir / name).write_bytes(data)
        files[name] = hashlib.sha256(data).hexdigest()
    manifest = {
        "pipeline_version": PIPELINE_VERSION,
        "code_sha256": code_sha256(),
        "python": platform.python_version(),
        "input": {"filename": pcap.name, "sha256": sha256_file(pcap), "frames": n_frames},
        "config": {**asdict(config), "group_by": list(config.group_by)},
        "anonymization": {"method": "HMAC-SHA256, 48-bit truncated pseudonyms", "key_fingerprint": key_fingerprint(key)},
        "outputs": {k: {"sha256": v, "contains_raw_identifiers": k.endswith("_raw.csv")} for k, v in files.items()},
        "counts": {"flows": len(flow_rows), **{f"groups_{by}": len(rows) for by, rows in groups.items()}},
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return PipelineResult(out_dir, summary, manifest, files)
