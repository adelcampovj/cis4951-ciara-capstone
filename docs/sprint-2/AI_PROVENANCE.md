# Sprint 2 AI Provenance — CIARA PCAP Sample Validation

1. **Tool used / purpose:** Claude Code (Anthropic, model Claude Opus 5.5), run in the
   Claude desktop app by Antonio. It was used to:
   - read the PO Lua dissector and the Sprint 1 code;
   - run local deterministic tools (tshark/capinfos, Python);
   - write the CIARA decoder, validation tools, tests and this documentation;
   - interpret the results.
   Sponsor data was processed only locally. The AI saw only the Lua source and sanitized
   aggregates, never raw packet contents.

2. **What output was kept:**
   - `src/ciara/` (PCAP reader, INT decoder, normalized record, sanitizer, local-path
     guards, Lua-parity field mapping)
   - `tools/` (reference selection, Lua export, comparison)
   - `tests/` (synthetic unit tests, synthetic-vs-PO-Lua parity, optional sponsor integration)
   - `validation/reference_frames.json`, the sanitized `validation/results/*`
   - `docs/sprint-2/CIARA_PCAP_VALIDATION.md`, `.gitignore`, `requirements-dev.txt`, `pytest.ini`

   Phase 1 scratch scripts were investigation aids only and are not part of the repository.

3. **What was checked / how (deterministic evidence, not AI judgement):**
   - **tshark 4.6.9 + the unmodified PO Lua** is the reference for every telemetry field.
   - **Field-level comparison:** 8 reference frames × 64 fields, all PASS.
   - **Full-capture aggregate parity:** 50,000 frames, 3,099,540 field comparisons,
     0 mismatches.
   - **Synthetic edge cases run through the real PO Lua:** 27 frames, all PASS.
   - **pytest:** 61 tests pass with sponsor data and the Lua available; 32 pass and 29 skip
     without them.
   - **Negative control:** injected decoder faults are reported as FAIL (8/8 frames each).
   - **Independent cross-checks:** Phase 1 raw-walker counts agree with tshark counts.
   - **Reproducibility:** the reference set is re-derived by `tools/select_reference_frames.py`.
   - **Leak scan:** sanitized outputs contain no IP/MAC-shaped strings or sponsor identifiers.

4. **What the AI got wrong / what changed:**
   - **Phase 1 VLAN-offset bug:** the first scratch aggregation script counted the inner
     VLAN tag in the outer offset and briefly suggested 21,353 truncated INT stacks. The
     result contradicted the Lua decoding a full hop in every frame. The script was replaced
     by a structural raw walker and rechecked; the real meaning of 21,353 is "INT extends
     past the declared outer end".
   - **Wrong Wireshark presence assumption:** the comparison harness assumed `tcp.ack_raw`
     appears only when the ACK flag is set. Gate 2 exposed 1,204 frames where Wireshark 4.6.9
     shows it anyway. The rule was removed; decoder values were already correct.
   - **Presence divergence on edge cases:** the decoder reported inner fields for 3 synthetic
     cases where the Lua never invokes the inner dissector. Fixed by mirroring the Lua's
     hand-off point in the flag `lua_dissects_inner` (values unchanged).
   - **Phase 1 expectations that the data contradicted:** the AI expected cross-switch
     duplicate reports (none observed), varied instruction bitmaps / Hop ML values (exactly
     one combination), and stale *inner* lengths as the main issue (the systematic issue is
     the *outer* lengths). It also suspected the Lua's fixed TCP+20 rule might be wrong;
     the data supports it for this capture.
   - **Spec discrepancy claim is unconfirmed:** the report-header D/Q/F bit-layout concern
     comes from the AI's recollection of the Telemetry Report v1.0 layout and has not been
     checked against the specification document. It is documented as a question for the
     Product Owners, not as a defect.
