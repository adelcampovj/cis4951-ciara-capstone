# Sprint 5 — Card #1578: Investigate Missing Feature Values

Status: **investigation complete; fixes designed, NOT implemented.** Baseline code: commit
`2f32559` (Phase I v1.0.1, the version the Product Owner tested). Sanitized: no addresses, ports,
pseudonyms, switch IDs or sponsor rows.

Evidence labels used below:

| Label | Meaning |
|---|---|
| **CONFIRMED (code)** | Read in the committed source |
| **CONFIRMED (synthetic)** | Reproduced with synthetic frames through the real decoder and pipeline |
| **CONFIRMED (sample aggregates)** | From the committed, sanitized Sprint 3 summary of our 50,000-frame sample |
| **REPORTED (run2)** | Aggregates of the PO's `run2.zip` relayed by the team; not seen by the author |
| **HYPOTHESIS** | Plausible, not verified |

## 1. What the Product Owner reported

Dr. Sahin ran v1.0.1 on a one-minute CIARA capture (`run2`):

| File | Rows | Missing values reported |
|---|---|---|
| `flows.csv` | 516 | backward packet-length and backward inter-arrival statistics: 516/516 (100%); packet rates and several timing statistics: 383/516 (74.22%); TCP-specific statistics: 17/516 (3.29%) |
| `groups_host_pair.csv` | 409 | `packets_per_s`: 375/409 (91.69%) |
| `groups_src_host.csv` | 213 | `packets_per_s`: 136/213 (63.85%) |
| `groups_dst_host.csv` | 200 | `packets_per_s`: 76/200 (38%) |

His report counted 78 flow features; our Sprint 3 documentation says 76 columns.

## 2. When a cell is empty — CONFIRMED (code)

Empty cells come only from these rules (`src/ciara/flow_features.py`, `src/ciara/group_features.py`).
A frame that cannot be decoded never becomes an empty cell: it is excluded before flow building and
counted in `summary.json` (`packets_excluded`, `decoder_status`).

| Output | Columns | Empty exactly when | Kind |
|---|---|---|---|
| flows | `bwd_pkt_len_*` | `packets_bwd == 0` | not observed |
| flows | `bwd_iat_*_s` | `packets_bwd < 2` | undefined (needs two packets) |
| flows | `fwd_iat_*_s` | `packets_fwd < 2` | undefined |
| flows | `iat_*_s` | `packets_total < 2` | undefined |
| flows | `fwd_pkt_len_*` | `packets_fwd == 0` (cannot happen: the first packet is forward) | — |
| flows | `packets_per_s`, `bytes_per_s` | `duration_s == 0`: every one-packet flow, and multi-packet flows whose packets share one timestamp | undefined (division by zero) |
| flows | `bwd_fwd_packet_ratio` | `packets_fwd == 0` (cannot happen) | — |
| flows | 22 `tcp_*` columns | protocol is not TCP | not applicable |
| flows | `hop_latency_raw_*` | no packet carries a hop latency | not observed |
| groups | `packets_per_s` | `group_duration_s == 0` (all of the group's packets at one instant) | undefined |
| groups | `entropy_*_ports_bits` | no flow in the group has ports | not applicable |
| groups | `tcp_*_total` | no TCP flow in the group | not applicable |

**Hardening item, CONFIRMED (code):** packet length and captured bytes use a `… or 0` fallback. Real
CIARA reports always carry these fields, so the fallback should not trigger, but if it did it
would hide a missing value as 0. The fix makes it fail loudly instead.

**76 vs 78, CONFIRMED (code):** the feature table has 76 columns (`FLOW_FEATURE_COLUMNS`, the number
in our Sprint 3 docs). Anonymization renames 4 columns and adds `src_port_class` and
`dst_port_class`, so the delivered `flows.csv` has **78**, the number in the PO guide and his report.
Both are correct; the docs did not say which table each count describes. Group files have 42
columns either way. REPORTED (run2): the shared copies have 76 flow / 41 group columns, which is
78 − `src_host` − `dst_host` and 42 − `group_key`, the columns the PO removed before sharing.

## 3. Reverse-direction logic — CONFIRMED (synthetic)

Synthetic telemetry frames were built with the repository test builders
(`tests/ciara_synthetic.py`, RFC 5737 documentation addresses), decoded with the validated
decoder, and processed by the unchanged flow, feature and group code. The idle timeout was 5 s.
Hosts are labelled A–E.

| Scenario | Flows produced | fwd / bwd packets | Backward statistics |
|---|---|---|---|
| TCP handshake A→B; one reply has TCP data offset 32; one reply is earlier in the file than its request but later in time | 1 | 2 / 2 | filled (`bwd_pkt_len_mean` 76.0, `bwd_iat_mean_s` 0.4) |
| UDP request/response A→C | 1 | 1 / 1 | `bwd_pkt_len_mean` 64.0; backward gaps empty (one packet) |
| One-way traffic only, A→E (run2-like) | 1 | 2 / 0 | empty; forward gap 0.5 s and rate 4.0 pkt/s filled |
| Reply from a different port (NAT-style) | 2 | 1 / 0 each | empty |
| Reply after the idle timeout | 2 (`IDLE_TIMEOUT`, `END_OF_CAPTURE`) | 1 / 0 each | empty |

Host-pair groups from the same run: A|B and A|C have `unique_src_ips` 1. The NAT-style pair (A|D)
and the timed-out pair (A|E) have `unique_src_ips` **2**. This means traffic seen in both directions
under different flow keys is detectable from group aggregates.

The result was first obtained on 2026-11-07. It was reproduced unchanged on 2026-11-15 with the
same scratch script (kept outside the repository). The 46 existing synthetic tests for flows,
features and the pipeline also passed on 2026-11-07. Converting this probe into a committed
regression test is part of the fix (§6).

**CONFIRMED (sample aggregates):** in our 50,000-frame sample (about 1 s of traffic), 2,287 of
15,453 flows have backward packets. 10,670 (69%) are one-packet and 13,166 (85%) have none. The
backward path therefore produces backward measurements on real CIARA data. The values themselves
have no external reference to compare against.

## 4. Explaining run2

| Observation, REPORTED (run2) | Explanation | Status |
|---|---|---|
| 383/516 flows have one packet and zero duration | Rates and all gap statistics are undefined for them (§2) | **Consistent with code**; counts match exactly |
| 17 flows lack TCP statistics | Those are the 17 UDP flows | **Consistent with code**; counts match exactly |
| All 516 flows have `packets_bwd = 0` | Backward statistics are empty by rule. Why no backward packet was seen is open: | **Cause unverified** |
| | (a) the telemetry reports only one direction of traffic (most likely: a full minute with no replies) | HYPOTHESIS |
| | (b) replies exist but with other addresses or ports (NAT, proxy) | HYPOTHESIS |
| | (c) reply frames were excluded during decoding | HYPOTHESIS; checkable in `summary.json` |
| Missing group `packets_per_s` (host pair 91.69%, source 63.85%, destination 38%) | A group's duration is zero when all its packets share one instant. Most host-pair groups hold one one-packet flow; per-host groups combine more flows. | HYPOTHESIS consistent with code; not counted on run2 |

The idle timeout (120 s) cannot split replies in a one-minute capture.

## 5. Recommended fixes (not implemented)

1. **Never fill undefined measurements with 0 or an invented epsilon.** An empty cell stays empty;
   0 would turn "one packet" into "zero packets per second".
2. **`missing_values` section in `summary.json`:** for each column, counts of empty cells by reason
   (the rules in §2), plus an `unexplained` count that must be 0. Counts only, so it is safe to share.
3. **New group column `packets_per_window_s`** (packets ÷ window length; the whole capture when no
   window is set). It is defined for zero-duration groups. `packets_per_s` keeps its meaning.
4. **Replace the `… or 0` fallbacks** with an explicit failure.
5. **Documentation:** an "empty when…" table in `OUTPUT_GUIDE.md`, and both column counts (76 feature / 78
   delivered) stated with their meaning.
6. **`tools/diagnose_outputs.py`** (local only): reads an output folder, works on the PO's stripped
   copies, and prints only counts. It shows empty cells per column by reason and flags
   contradictions (for example, backward packets present but backward statistics empty). It
   also prints the number of host-pair groups with `unique_src_ips = 2`.
7. **Regression test** built from the §3 scenarios.

## 6. Validation needed

| Check | How | Where it runs |
|---|---|---|
| Rules above hold for every cell | synthetic unit tests per rule; `unexplained == 0` on the synthetic demo | repository |
| Existing columns unchanged | v1.0.1 code vs new code on our sample with the same key; a script prints only "identical: yes/no" per column | locally by the team, sponsor data stays local |
| Cause of run2's zero backward packets | (1) count of host-pair groups with `unique_src_ips = 2` in the shared group file: 0 means no reverse traffic was seen at all, more than 0 means replies under other ports or addresses; (2) run2's `summary.json` (`packets_excluded`, `decoder_status`); (3) PO answer on telemetry direction | team runs the diagnostic locally; PO provides the summary and the answer |

Nothing in this card claims the fixes exist or that run2's backward gap is explained.
