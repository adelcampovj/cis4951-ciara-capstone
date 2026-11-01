# Phase I PO handoff package — build, verification and AI provenance

Package: `ciara-phase1-tool-v1.0.1.zip` (18 files, 42,623 bytes), built 2026-10-31 from
commit `6dc5df9`. The Phase I processing code is identical to the Sprint 3 release `7d911dc`;
the CLI adds a clean missing-input refusal.
SHA-256 `2c8b6a84b829de3fd50e9508f382e7ad9178be80f693fc477bd121d49b45409d`
(sidecar file `ciara-phase1-tool-v1.0.1.zip.sha256`).
Not yet distributed; delivery awaits team approval. Version 1.0.0 was built and tested the same
day, superseded before delivery, and its files were removed.

## Contents (explicit allowlist, enforced by `build_package.py`)

- **Code**, taken from Git `HEAD`; the build refuses if the working tree differs:
  - `src/ciara/` `__init__`, `anonymize`, `flow_features`, `flows`, `group_features`,
    `int_decoder`, `local_paths`, `packet_record`, `pcap_reader`, `pipeline`
  - `tools/run_phase1_pipeline.py`
  - Excluded as not needed: `lua_parity.py`, `sanitize.py`, all other tools, tests and docs.
- **Package documents** (`package/`): `README.md`, `OUTPUT_GUIDE.md`, `DATA_PROTECTION.md`,
  `requirements.txt` (no third-party packages), `demo/make_synthetic_demo_pcap.py`,
  `demo/EXPECTED_DEMO_RESULTS.md`, plus the generated `SHA256SUMS.txt`.
- **Validated logic:** none of the Phase I processing code was modified.

## Verification (2026-10-31, Windows 11, system Python 3.12.10, no virtual environment)

| Check | Result |
|---|---|
| Rebuild gives the same ZIP bytes | Same SHA-256 |
| `SHA256SUMS.txt` vs extracted files | 17/17 match |
| README PowerShell blocks run verbatim from a fresh extraction in a clean child shell (only `$HOME` pointed at a scratch folder; `$Pcap` set to a synthetic copy whose path has a space) | All steps succeed; console counts exactly as documented |
| Demo PCAP / `summary.json` / `code_sha256` vs `EXPECTED_DEMO_RESULTS.md` | All match. The values were derived by hand first and confirmed by the run (16/15/1 frames, 7 flows, groups 2/2/3, 1,008 bytes in the largest flow) |
| Key never overwritten (rerun with `--create-key`) | Unchanged |
| Same key gives identical `flows.csv`; different key gives different codes; `summary.json` key-independent | Yes / yes / yes |
| Refusals: output in tool folder, output in a "OneDrive" path, key in tool folder, mistyped key without `--create-key`, non-PCAP input, missing PCAP path | All 6 refused with exit code 2, no traceback; the missing-PCAP run created no key and no output |
| Files written into the tool folder (besides Python's `__pycache__`) | 0 |
| Outputs (24 files): synthetic IPs, raw ports, switch IDs (decimal or hex), MACs, absolute timestamps, key material, uncoded host/port columns | None found |
| ZIP text: non-documentation IPs, PCAP bytes, personal paths, unexplained 64-hex strings (possible keys) | None. Only RFC 5737 example addresses and listed hashes |
| Network code (socket, HTTP, urllib, subprocess, mail) in packaged modules | None |
| The developer's local sponsor-data folder and home folder during testing | Untouched |

No sponsor PCAP, Lua file, key or sponsor output was opened, copied or scanned for this work.

## Known limitations and notes

1. **Missing input file** — fixed after approval (2026-10-31). The CLI now refuses with
   `Input PCAP file not found; check the --pcap path.` (exit code 2) before creating a key or
   output. Test: `test_cli_refuses_a_missing_pcap_cleanly_before_creating_anything`. Suite without
   sponsor data: 136 passed, 30 skipped (sponsor/Lua tests, not run for this task). Committed as
   `6dc5df9`; v1.0.1 was rebuilt from it, and all checks above were re-run on the v1.0.1 ZIP.
2. `--help` shows developer-oriented text (environment variables, an `--evidence-dir` example
   path). The README tells the POs which options to ignore.
3. The refusal message says "repository" where users would say "tool folder"; the README explains it.
4. The decoder's comments name the PO Lua file, a shortened hash, and the Lua bit positions it
   mirrors. These are our validated Sprint 2 comments, not Lua source.
5. Tested only with Python 3.12 (Microsoft Store build) on Windows 11.
6. `summary.json` hash stability across Python versions other than 3.12 is not tested.

## AI provenance

- **Tool:** Claude Code (Anthropic, Claude Opus 5.5), run by Antonio on 2026-10-31.
- **AI-written:** `build_package.py`, all `package/` documents, the synthetic demo generator, and
  the verification and scan scripts (kept in the session scratchpad, not in the package).
- **Reused unchanged:** the Phase I code from Git.
- **AI errors found during testing:**
  - The first verification harness substituted `$HOME` with a quoted path, which broke the
    README commands in the test and produced false passes from comparisons against missing files.
    The harness was fixed to substitute plain paths and check that files exist; the full run was
    repeated on a fresh extraction.
  - The scan's "Lua text" keyword check flagged our own decoder comments (see note 4).
- **Human decisions pending:** approval to commit these files; whether to fix limitation 1;
  delivery to the POs.
