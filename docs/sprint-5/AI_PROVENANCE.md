# Sprint 5 AI Provenance — Cards #1578–#1581 (investigation and design documents)

1. **Tool used / purpose:** Claude Code (Anthropic, model Claude Opus 5.5) in the Claude desktop
   app, run by Antonio between 2026-11-06 and 2026-11-15. It was used to:
   - read the Phase I source, tests and PO handoff documents;
   - run one synthetic reverse-direction probe;
   - draft the four Sprint 5 documents.

   No processing code or PO package was changed. The handoff ZIP was not touched. No sponsor PCAP,
   row-level output, `run2.zip` content or key was read.

2. **What was produced:** `MISSING_VALUES_INVESTIGATION.md`, `FLOW_GROUP_RELATIONSHIPS_DESIGN.md`,
   `MULTI_PCAP_DESIGN.md`, `PO_FEEDBACK_IMPLEMENTATION_PLAN.md` and this file. They are
   investigation results and design proposals; **none of the proposed fixes is implemented.**

3. **What was verified, and how:**
   - **Missing-value rules, column counts and current behaviour:** read from the committed code;
     column counts (76 feature, 78 delivered, 42 group) computed from the code's column lists.
   - **Reverse-direction logic:** synthetic frames (RFC 5737 addresses) were run through the real
     decoder, flow builder, feature and group code. First run 2026-11-07; reproduced with
     identical output 2026-11-15. The 46 existing flow/feature/pipeline tests passed on 2026-11-07.
   - **Sample figures:** taken from the committed, sanitized `validation/results/sprint-3/phase1_summary.json`.
   - **run2 figures:** aggregates relayed by the team, who examined the archive with ChatGPT;
     marked "REPORTED" and not independently verified by Claude.

4. **What the AI got wrong / what changed:**
   - The first plan (2026-11-07) proposed dropping exact cross-file duplicate frames
     automatically in folder mode. On review this was changed to detect, report and require an
     explicit choice, because automatic removal could delete real repeated reports.
   - The original scratch probe script was deleted with the temporary folder. It was recreated
     and re-run once for this documentation; the output matched the earlier run.
   - The November 11 meeting content was not available to the AI, so the first draft left that
     section as an explicit placeholder instead of reconstructing it. The team supplied the
     summary on 2026-11-15 and it was inserted verbatim.
   - One sentence in #1578 §3 said the backward path "works" on real data. It was narrowed to
     "produces backward measurements", because those values have no external reference.
   - The explanations for run2's zero backward packets are **hypotheses**, not findings.
