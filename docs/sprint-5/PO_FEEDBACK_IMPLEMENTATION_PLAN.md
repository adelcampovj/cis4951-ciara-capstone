# Sprint 5 — Card #1581: PO Feedback and Implementation Plan

Status: **plan, NOT implemented.** Detailed designs: `MISSING_VALUES_INVESTIGATION.md` (#1578),
`FLOW_GROUP_RELATIONSHIPS_DESIGN.md` (#1579), `MULTI_PCAP_DESIGN.md` (#1580).
Baseline tested by the PO: Phase I v1.0.1 (commit `2f32559`).

## 1. Product Owner feedback

### November 4 meeting and written feedback (Dr. Abdulhadi Sahin)

Dr. Sahin ran v1.0.1 on our synthetic demo and on CIARA's own PCAP files. He confirmed the tool
works and that the results look good. His **three main requests** are items 1–3 below; item 4
is a constraint on how they are delivered.

1. **Missing feature values.** Many columns are empty, some almost entirely. He asked whether
   the information is extracted from the wrong place or is genuinely unavailable.
2. **Flow-to-group links.** From any flow he wants to reach its source-host, destination-host and
   host-pair group statistics, including distinct observed IP addresses, flow counts and traffic
   totals.
3. **Multiple PCAP files.** Large CIARA captures are split across files. He wants to process a
   folder in one run, and left the design to the team.
4. **Ease of use.** Keep the tested single-file workflow, keep pseudonymized outputs, stay simple
   on Python 3.12, and add no GUI, web app or Docker.

### Teams follow-up (after November 4)

- He reconfirmed that multi-file organization is the team's decision, and that flows must link
  directly to all three group types including distinct observed IP counts.
- He shared `run2.zip`: processed output of a one-minute CIARA capture, with `src_host`,
  `dst_host` and `group_key` removed.
- It is treated as sponsor-sensitive. Only aggregate statistics and column structure were
  examined (by the team); the author did not access it. Findings are in #1578 §4.

### November 11 meeting

On November 11, 2026, we met with the Product Owners to review the outstanding improvements
identified during the previous testing and feedback sessions. We discussed the missing feature
values, relationships between flow-level and group-level CSV data, and support for processing
multiple PCAP files. The meeting focused on reviewing these existing requests and how we could
address them. No additional technical requirements or formal approval of the proposed solutions
were recorded.

## 2. Prioritized implementation plan

| Step | Work | Cards | Ships as | Gate (must pass before the next step) |
|---|---|---|---|---|
| 1 | Diagnostics: `tools/diagnose_outputs.py` (counts only, works on stripped PO copies); reverse-direction regression test; "empty when…" table and 76/78 column-count note in `OUTPUT_GUIDE.md` | #1578 | its own change; no output-format change | synthetic tests pass; diagnostic reports `unexplained = 0` on the demo |
| 2 | One output-format change: group IDs and flow link columns; `missing_values` summary; `packets_per_window_s`; replace `… or 0` fallbacks | #1578, #1579 | together, one version bump | link acceptance tests; every existing column byte-identical to v1.0.1 (synthetic, and on our sample run locally) |
| 3 | Folder processing (`--pcap-dir`) | #1580 | separate change | "split equals unsplit" test; single-file outputs unchanged |
| 4 | PO package v1.1.0, built next to the untouched v1.0.1 ZIP: multi-file demo, updated guide and expected hashes, fresh-extract check on plain Python 3.12 | all | release | fresh-extract checks pass; leak scans clean |

Steps 2 and 3 both touch `pipeline.py` and the manifest. They are done **one after the other**,
each with its own regression comparison, so a fault can be traced to one change.

## 3. Dependencies

- Step 2 depends on step 1's diagnostic. The new `missing_values` reasons must agree with what the
  diagnostic counts.
- Step 3 depends on step 2's frozen output format. The split-vs-unsplit test compares the final CSVs.
- Step 4 depends on steps 1–3.
- Local verification on our sponsor sample (step 2 gate) is run by the team. Only "identical:
  yes/no" and counts leave `C:\CIARA_local`.
- PO answers (§5) affect defaults but do not block implementation.

## 4. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Changing validated CSV semantics by accident | PO analyses silently change | New columns appended only; byte-identity check of every existing column against v1.0.1 |
| Run2's zero backward packets has a processing cause we have not found | Backward features stay empty on CIARA data | Aggregate check (`unique_src_ips = 2` in pair groups), run2 `summary.json`, PO answer on telemetry direction |
| Folder mode double-counts overlapping recordings, or drops real repeats | Inflated or deflated counts | Cross-file duplicates detected and reported; never dropped automatically (#1580 §5) |
| Large capture sets exceed memory | Run fails on PO machines | Measured limit, early refusal, documented; streaming deferred until sizes are known |
| Link IDs mistaken for stable identifiers across runs | Wrong joins between runs | Documented as per-run; prefix and sequence format avoids confusion with pseudonyms |
| Sponsor data exposure during validation | Policy breach | All sponsor runs local; only aggregates leave; leak scans; no sponsor data in Git or AI context |

## 5. Questions for the Product Owners

1. Does CIARA's telemetry report both directions of a conversation, or one? This explains run2's
   100% missing backward statistics.
2. Could run2's `summary.json` and `manifest.json` be shared? They contain aggregates and hashes only.
3. How are split capture files produced, and can consecutive files overlap in time? This decides
   the cross-file duplicate default.
4. Typical capture-set size (number of files, total GB or frames)? This decides the memory limit.

## 6. Supporting evidence

| Evidence | Source | Type |
|---|---|---|
| Rules that produce empty cells; 76 feature vs 78 delivered columns | `src/ciara/flow_features.py`, `group_features.py`, `anonymize.py` at commit `2f32559` | code reading |
| Reverse-direction behaviour (two-way TCP/UDP, one-way, NAT-style reply, reply after timeout) | synthetic probe through the real decoder and pipeline, run 2026-11-07 and 2026-11-15 with identical output (#1578 §3) | synthetic test (scratch, to become a committed regression test in step 1) |
| Backward packets present in real CIARA data | `validation/results/sprint-3/phase1_summary.json` (sanitized aggregates) | committed evidence |
| run2 missing-value counts and column structure | aggregates relayed by the team; row-level data not accessed | reported, not independently verified |
| PO requests | November 4 meeting and written feedback, Teams follow-up, November 11 meeting (§1) | meeting records |

## 7. Remaining work before the final showcase

- [x] Record the November 11 meeting (§1).
- [ ] Confirm the step order in §2 with the team.
- [ ] Team review and approval of the three designs and their provisional decisions; no formal
      PO approval of the proposed solutions has been recorded.
- [ ] Steps 1–4 implemented and tested (none started at the time of writing).
- [ ] Local sponsor-sample regression (team-run, aggregates only).
- [ ] PO answers to §5, or documented defaults if not received.
- [ ] v1.1.0 handoff with the updated `OUTPUT_GUIDE.md`; v1.0.1 remains available.
- [ ] Commit and push of the Sprint 5 work (three earlier commits on `main` are also still unpushed).
