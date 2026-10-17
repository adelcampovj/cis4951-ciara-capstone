# Sprint 3 AI Provenance — Phase I Data Processing

1. **Tool used / purpose:** Claude Code (Anthropic, model Claude Opus 5.5), run in the
   Claude desktop app by Antonio on 2026-10-16. It was used to:
   - read the Sprint 1/2 code and documentation;
   - propose and write the flow builder, flow/group features, anonymization, pipeline, CLI,
     tests and these documents;
   - run local deterministic tools (Python, pytest, the PO Lua via tshark for the regression
     check) and interpret their results.
   Sponsor data was processed only locally. The AI saw only aggregate counts and sanitized
   summaries printed by local scripts. It never saw packet contents, IPs, ports, switch IDs or
   pseudonyms from the sample. The anonymization key was generated locally and never displayed.

2. **What output was produced and kept:**
   - `src/ciara/flows.py`, `flow_features.py`, `group_features.py`, `anonymize.py`, `pipeline.py`
   - `src/ciara/packet_record.py` (two optional fragment fields), `src/ciara/local_paths.py`
     (`assert_local_only`)
   - `tools/run_phase1_pipeline.py`
   - `tests/test_flows.py`, `test_flow_features.py`, `test_group_features.py`, `test_anonymize.py`,
     `test_pipeline.py`, `test_phase1_sponsor_integration.py`; `tests/ciara_synthetic.py`
     (new optional builder arguments and a `normalized()` helper)
   - `validation/results/sprint-3/phase1_summary.{md,json}`, `phase1_manifest.json` (sanitized)
   - `docs/sprint-3/*`, README section, `.gitignore` additions
   Two aggregate-only scratch scripts (capture profile, repeated-report check) were
   investigation aids and are not in the repository.

3. **How it was validated (deterministic evidence, not AI judgement):**
   - **Test-first for each card:** tests were written against public functions, and the
     #746, #778 and #779 suites were run red before the implementation existed. Expected
     values are hand-computed literals or worked examples, not recomputed by the code.
   - **pytest (final run after the final review, 2026-10-16):** 165 passed with sponsor data and
     the PO Lua available (61 Sprint 1/2 + 104 Sprint 3 cases); 135 passed and 30 skipped
     (sponsor/Lua tests only) without them.
   - **Regression:** the 32 Sprint 2 decoder tests and the 27 synthetic frames against the real
     PO Lua still pass after the shared test-builder change. A new test confirms the Sprint 1
     walking skeleton still reproduces the committed `sprint1_output.json`.
   - **Independent cross-check on the sample:** flow count = distinct bidirectional 5-tuples
     computed straight from the decoder (15,453); packet and declared-byte totals reconcile
     exactly; truncated inner copies (42,580) equal the Sprint 2 figure.
   - **Reproducibility:** two sponsor runs with the same key gave byte-identical outputs.
   - **Leak scans:** all sponsor outputs and the committed evidence are free of IPv4/MAC-shaped
     strings and raw identifiers. The scanner itself is tested with planted identifiers.

4. **What the AI got wrong / what needed correction:**
   - **Test arithmetic:** a group test expected 260 declared bytes; the correct sum is 280.
     Caught while re-deriving the expected values before implementation.
   - **Window expectation:** a pipeline test expected 2 windows of 50 ms; flows starting at
     100 ms fall in a third window. The code was right; the test was corrected.
   - **Empty-output header bug (draft):** the first pipeline draft derived CSV headers for empty
     outputs by sanitizing a placeholder row, which pseudonymized an empty string. The leak scan
     would then have flagged empty tokens as raw values. Found in self-review before the code
     ran; replaced by `sanitized_columns()`, and the scanner now ignores empty tokens.
   - **#745 not run red first:** the flow-builder tests were written before the code but not
     executed in a failing state first (the later cards were).
   - **Repeated-report count differs by one group from Sprint 2** (1,581 vs 1,580). Checked under
     four signature definitions; the Sprint 2 scratch script was not kept, so the cause cannot be
     traced. Documented, not adjusted.
   - **Final technical review (requested by Antonio, same day)** found problems in the AI's
     own Sprint 3 code, all fixed with tests:
     `window_s=0` silently meant "no window"; non-positive/NaN timeouts were accepted; the capture
     span and relative times ignored frames not placed in flows; invalid CLI options ended in a
     traceback; the sponsor reconciliation test did not mirror the rule for non-TCP/UDP packets.
     None of these changed any value on the sample, and evidence was regenerated afterwards.
   - **NIST mapping overstatement:** the first version claimed sponsor *input* paths were refused
     in synced folders (only the repository is checked) and cited two safeguards that had no
     test. The claim was narrowed, tests were added, and a script checked that every test the
     documents cite exists (all 24 citations resolve).

5. **Human decisions recorded (Antonio, 2026-10-16):**
   - Keep 120 s idle / 1800 s active timeouts as configurable initial defaults, documented as
     not approved by the Product Owners.
   - Keep declared inner IPv4 length for byte counts, with the measurement and the unresolved
     INT-bytes interpretation documented (PHASE1_DATA_PROCESSING.md §2.1).
   - Keep the NIST SP 800-53 mapping after independent verification. It remains a student
     mapping of control intent, not a formal assessment.
