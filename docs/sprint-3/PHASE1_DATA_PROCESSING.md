# Sprint 3 — Phase I Data Processing (cards #745, #746, #778, #779, #780)

Status: **implemented and tested on synthetic data and on the CIARA sample.** No Phase II
labeling. This report is sanitized: no IP/MAC addresses, ports, switch IDs, pseudonyms or
absolute timestamps.

```text
PCAP ─► pcap_reader ─► int_decoder (Sprint 2, Lua-validated) ─► NormalizedPacket
     ─► flows (#745) ─► flow_features (#746) ─► group_features (#778)
     ─► anonymize (#779) ─► pipeline + CLI (#780) ─► local CSV/JSON + sanitized evidence
```

| Card | Module | Tests (pytest cases) |
|---|---|---|
| #745 Bidirectional flow builder | `src/ciara/flows.py` | `tests/test_flows.py` (17) |
| #746 Flow-level features | `src/ciara/flow_features.py` | `tests/test_flow_features.py` (12) |
| #778 Group-level features | `src/ciara/group_features.py` | `tests/test_group_features.py` (17) |
| #779 Anonymization / data protection | `src/ciara/anonymize.py`, `local_paths.assert_local_only` | `tests/test_anonymize.py` (41), [NIST mapping](DATA_PROTECTION_NIST.md) |
| #780 Pipeline, CLI, evidence | `src/ciara/pipeline.py`, `tools/run_phase1_pipeline.py` | `tests/test_pipeline.py` (16, incl. the Sprint 1 regression test), `tests/test_phase1_sponsor_integration.py` (1) |

Sprint 1 and Sprint 2 code paths are unchanged. `NormalizedPacket` gained two optional
fields (inner IPv4 more-fragments flag and fragment offset), and the test frame builder gained
optional address/port/timestamp arguments whose defaults reproduce the old frames byte for
byte. The 27 synthetic frames still match the real PO Lua after that change.

## 1. Card #745 — Bidirectional flow builder

**Key:** inner protocol + the two inner (IP, port) endpoints, order-independent. The outer
UDP/5900 transport is never used.

| Decision | Choice | Why |
|---|---|---|
| Direction | "Forward" is the sender of the first packet by capture time | The capture is a window (≈1 s for the sample): many flows started earlier, so the true initiator is often unobservable. `direction_basis` (#746) says what the first packet shows. |
| Ordering | Sort by (capture time, frame number) | The sample has 16 backward timestamp steps (Sprint 2 §5). |
| Flow end | Idle gap > 120 s or lifetime > 1800 s, otherwise end of capture | **Initial defaults, not approved by the Product Owners**; configurable (`--idle-timeout`, `--active-timeout`; values must be positive). Chosen as common NFStream-style defaults. TCP FIN/RST do not end flows: repeated reports and reordering make them unreliable here. |
| Repeated reports | Kept | DEDUPLICATION POLICY = NOT YET JUSTIFIED (Sprint 2). Counted in #746. |
| Unusable packets | Excluded and counted by reason | `NO_INNER_IPV4`, `INNER_L4_PORTS_MISSING`, `NON_FIRST_FRAGMENT` (no L4 header), `NO_CAPTURE_TIME`. Never guessed. |
| Non-TCP/UDP | Address-only flows (ports empty) | Kept rather than dropped; none occur in the sample. |
| First fragments | Kept in their flow, counted | 2 in the sample. |

Memory: the whole capture is held in memory (fine for 50,000 frames; a streaming
implementation would be needed for very large captures).

## 2. Card #746 — Flow-level features

76 columns per flow (`FLOW_FEATURE_COLUMNS`). Definitions:

| Group | Columns | Definition |
|---|---|---|
| Identity | `flow_id protocol src_ip src_port dst_ip dst_port direction_basis end_reason` | Forward endpoints = first observed packet. `direction_basis` = `TCP_SYN`, `TCP_SYN_ACK` or `FIRST_SEEN`: evidence, not an initiator claim. |
| Time | `first_seen_ns last_seen_ns duration_s` | PCAP capture time (collector clock). |
| Counts | `packets_total/fwd/bwd` | Per telemetry report. |
| Bytes | `bytes_ip_declared_total/fwd/bwd`, `bytes_ip_captured_total` | See §2.1. Captured inner bytes are reported separately because the copy is truncated in 42,580/50,000 frames. |
| Sizes | `pkt_len_*`, `fwd_pkt_len_*`, `bwd_pkt_len_*` (min/max/mean/std) | Declared IPv4 length; population std. |
| Gaps | `iat_*_s`, `fwd_iat_*_s`, `bwd_iat_*_s` | Inter-arrival times; empty if fewer than 2 packets. |
| Rates | `packets_per_s bytes_per_s bwd_fwd_packet_ratio` | Empty for zero-duration flows (no invented epsilon). |
| TCP flags | `tcp_<flag>_total` for FIN SYN RST PSH ACK URG ECE CWR NS/AE; `tcp_{syn,ack,fin,rst,psh}_{fwd,bwd}`; `tcp_syn_only tcp_syn_ack tcp_flags_union` | From the 12-bit Wireshark-equivalent flags field; empty for non-TCP. |
| Data quality / telemetry | `inner_packets_distinct reports_repeated reports_non_pass inner_truncated_copies inner_first_fragments reporting_switches hop_latency_raw_min/max/mean` | Repeats = reports minus distinct inner headers (src, dst, protocol, ports, IP ID, TCP seq/ack/flags, L4 checksum, declared length). Hop latency is the Lua-derived value of the **first INT hop only** (the sample has exactly one hop per report), in **unknown units**. |

### 2.1 What the byte counts measure

`bytes_ip_declared_*` is the sum, over the flow's telemetry reports, of the **Total Length
field of the inner IPv4 header as carried in each report** (IP header + L4 header + everything
the header declares after it). It excludes Ethernet/VLAN headers, and a packet reported more
than once is counted once per report.

Unresolved interpretation: it is not confirmed whether this length includes the 36 INT bytes
(shim + metadata + one hop) carried after the L4 header (PO question, Sprint 2 Q5). The sample
is consistent with "included" but does not prove it. In all 50,000 frames the declared length is
at least IP header + fixed L4 header + 36. The minimum is 76 for TCP and 64 for UDP, and 2,895
TCP frames equal exactly headers + 36. In 16,818 of 16,820 UDP frames the declared UDP length
equals the IPv4 length minus the IPv4 header. If the INT bytes are included, the original
packet size would be 36 bytes smaller per report. **No such correction is applied** until the
POs confirm.

## 3. Card #778 — Group-level features

42 columns per group (`GROUP_FEATURE_COLUMNS`). Groupings: `src_host` (forward sender),
`dst_host` (forward receiver), `host_pair` (either direction). Because "forward" means first
seen, the `src_host` of a flow captured mid-conversation can be the side that answered (e.g. a
server); 14,006 of the sample's 15,453 flows have `direction_basis = FIRST_SEEN`. Optional
tumbling windows (`--window-seconds`, must be positive) are aligned to the first frame's capture
time; a flow belongs to the window of its first packet; default = whole capture as one window.

Features: flow/packet/byte totals; TCP/UDP/other flow counts; unique source/destination IPs,
ports and destination endpoints; **Shannon entropy in bits** of source/destination IPs and
ports over flows; mean/std/max of packets, bytes and duration per flow; single-packet flows;
flows without backward packets; SYN-only, SYN-ACK, RST and FIN totals; repeated reports.

**Groups and windows are analysis units, not episodes** (EPISODE BOUNDARY = UNKNOWN /
NOT PROVIDED). Requesting any other grouping (e.g. `episode`) raises an error.

## 4. Card #779 — Consistent anonymization and data protection

- Pseudonyms: HMAC-SHA256 with a local 256-bit key, truncated to 48 bits: `IP-…`, `PORT-…`.
  Same key gives the same pseudonym across runs and files; a different key makes the outputs
  unlinkable. Keyed hashing blocks brute force over the small IPv4/port spaces.
- Ports also get a coarse `*_port_class` (well_known / registered / dynamic). Absolute times
  become offsets from the first frame's capture time (`*_rel_ns`).
- **Fail-closed column policy:** every output column is classified explicitly. An
  unclassified column stops the run, and a test fails until the policy is reviewed.
- **Leak scan before every write:** IPv4/MAC-shaped strings, raw IPs and raw switch IDs
  (≥ 5 digits). Any finding stops the run and nothing is written.
- Output and key paths are refused inside the repository or a cloud-synced folder; the
  sponsor PCAP from `CIARA_PCAP` is refused inside the repository. Raw-identifier files are
  opt-in (`--write-raw`).
- Control mapping and tests: [DATA_PROTECTION_NIST.md](DATA_PROTECTION_NIST.md).

## 5. Card #780 — Pipeline, CLI, integration tests, reproducible evidence

```powershell
$env:CIARA_PCAP      = 'C:\CIARA_local\data\student_sample_50000.pcap'
$env:CIARA_LOCAL_OUT = 'C:\CIARA_local\validation_outputs'
$env:CIARA_ANON_KEY  = 'C:\CIARA_local\keys\anonymization_key.hex'
.\.venv\Scripts\python.exe tools\run_phase1_pipeline.py --create-key --evidence-dir validation\results\sprint-3
```

Local outputs (`CIARA_LOCAL_OUT\phase1`, never in Git): `flows.csv`,
`groups_{src_host,dst_host,host_pair}.csv`, `summary.json`, `manifest.json`. The manifest
records input SHA-256, a hash of `src/ciara/*.py`, Python version, config, key
fingerprint and output SHA-256 values. It has no paths and no clock time, so re-runs are
byte-identical. The manifest lists only the current run's files; files from earlier runs in the
same folder are not removed. Invalid configuration (non-positive timeouts or window) is refused
before any data is read (exit code 2). Sanitized evidence in the repository:
`validation/results/sprint-3/phase1_summary.{md,json}`, `phase1_manifest.json`.

## 6. Results on the CIARA sample

Full table: [phase1_summary.md](../../validation/results/sprint-3/phase1_summary.md).

| Measure | Value |
|---|---|
| Frames / decoded PASS / placed in flows / excluded | 50,000 / 50,000 / 50,000 / 0 |
| Capture span | 1.004 s |
| Flows (TCP / UDP) | 15,453 (10,378 / 5,075); all end at end of capture |
| Direction basis | FIRST_SEEN 14,006 · TCP_SYN 1,118 · TCP_SYN_ACK 329 |
| Single-packet flows / flows with no backward packet | 10,670 / 13,166 |
| Repeated reports | 4,528 in 629 flows |
| Flows seen by more than one reporting switch | 149 (different packets of one flow; no single inner packet was reported twice by different switches) |
| Groups: src_host / dst_host / host_pair | 6,114 / 6,445 / 11,861 |
| Run time (this laptop) | 13.5 s (final run); re-run byte-identical |

Independent cross-checks (sponsor integration test, recomputed straight from the decoder):
the flow count equals the number of distinct bidirectional 5-tuples (no timeout can fire in a
1 s capture), packets and declared bytes in `flows.csv` reconcile exactly, and truncated inner
copies (42,580) equal the Sprint 2 figure.

**Discrepancy recorded:** Sprint 2's Phase 1 scratch analysis reported same-switch repeats as
1,580 groups / 6,107 frames. The decoder-based count is 1,581 / 6,109 (4,528 extra reports),
and it does not change whether TTL or switch ID is part of the signature. The scratch script was
not kept, so the one-group difference cannot be traced. The decoder-based figure is the one used.

## 7. Errors found during Sprint 3

| # | Error | Fix |
|---|---|---|
| 1 | Group test expected 260 bytes; correct value is 280 (test arithmetic) | Test corrected before implementation |
| 2 | Window test expected 2 windows; flows at 100 ms fall into a third 50 ms window | Test expectation corrected; code was right |
| 3 | First pipeline draft built empty-output headers by pseudonymizing an empty string, which would have made the leak scan count empty tokens as raw values (false alarm) | Found in review before running; headers now come from `sanitized_columns()`, and the scan ignores empty tokens |
| 4 | Final review: `window_s=0` was treated as "no window" | Rejected now (must be positive), even for empty input; test added |
| 5 | Final review: zero/negative/NaN flow timeouts were accepted | `FlowConfig` rejects them; test added |
| 6 | Final review: `capture_span_s` and relative times used only frames placed in flows | Now based on all frames (no change on the sample, where every frame is in a flow); test added |
| 7 | Final review: invalid CLI configuration ended in a traceback (exit 1) | Validated before reading data; `REFUSED`, exit 2; test added |
| 8 | Final review: the sponsor reconciliation test skipped non-TCP/UDP packets that the pipeline keeps | Test now applies the same documented rules (no effect on the sample) |
| 9 | Final review: the NIST mapping overstated AC-4 (sponsor *input* paths are not checked for synced folders) and cited two untested safeguards (record-size cap, `raw_output_dir`) | Claim narrowed; tests added for both safeguards and for the `.gitignore` patterns |

## 8. Limitations (not validated / open)

- **Direction** is "first seen"; with a 1 s window most flows are mid-conversation, which also
  affects `src_host`/`dst_host` groups.
- **Timeouts** (120 s / 1800 s) are initial defaults not approved by the POs; they never fire on
  the sample and are tested on synthetic data only.
- **Bytes** use the declared inner IPv4 length; whether it includes the 36 INT bytes is an open
  PO question (Sprint 2 Q5, §2.1).
- Output folders keep files from earlier runs; check the manifest for the current run's files.
- **Repeated reports** are counted, not removed; any dedup policy needs PO input.
- **Hop latency / INT timestamps:** units unknown; only raw summaries.
- **TCP data offset > 20** (20,682 frames) is not used, so payload sizes are not computed.
- **NFStream** comparison not done (Sprint 2: generic tools see only outer UDP/5900).
- **Pseudonymization is not anonymization:** timing/size features can fingerprint hosts, and
  anyone holding the key can test candidate IPs. Outputs therefore stay local.
- Leak scan cannot check raw ports or switch IDs below 5 digits; those rely on the column policy.
- In-memory processing; classic PCAP only (no pcapng); inner IPv4 only.
- **No labels, no ground truth, no episodes.** EPISODE BOUNDARY = UNKNOWN / NOT PROVIDED;
  GROUND TRUTH = NOT PROVIDED.

## 9. Acceptance check (final review, 2026-10-16)

Checked against the card scopes as assigned for Sprint 3:

| Card | Scope | Evidence | Result |
|---|---|---|---|
| #745 | Bidirectional flows from the validated decoder's inner headers | `flows.py` keys on inner headers only; 17 tests; sample reconciles with an independent 5-tuple count (15,453) and every eligible packet lands in exactly one flow | Met; timeout defaults await PO approval |
| #746 | Packet/byte counts, duration, direction-specific measures, rates, TCP flags | 76 columns; 12 tests with hand-computed values; sample byte/packet totals reconcile | Met; byte interpretation open (§2.1) |
| #778 | Unique endpoints, ports, traffic statistics, entropy | 42 columns, three groupings, optional windows; 17 tests incl. literal entropy values | Met; groups are not episodes |
| #779 | Consistent anonymization, data protection, documented and tested NIST SP 800-53 controls | Keyed pseudonyms, fail-closed policy, leak scan, path guards; 41 tests; every cited test verified to exist; partial controls labelled as partial | Met within project scope; see residual risks in the NIST document |
| #780 | PCAP-to-structured-output pipeline, CLI, integration tests, reproducible evidence | `run_pipeline` + CLI; 16 synthetic integration tests + 1 sponsor test; byte-identical re-runs; sanitized evidence in `validation/results/sprint-3/` | Met |
