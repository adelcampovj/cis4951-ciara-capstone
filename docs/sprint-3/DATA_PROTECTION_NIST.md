# Sprint 3 — Data Protection and NIST SP 800-53 Rev. 5 Mapping (card #779)

Scope: how the CIARA Phase I pipeline protects sponsor-controlled data on a student laptop.
This is a **student mapping of implemented safeguards to the intent of NIST SP 800-53 Rev. 5
controls. It is not a formal control assessment or authorization.** "Partial" means only part
of the control's intent is met by this project; the rest depends on the organization or OS.

## Data classes

| Class | Examples | Where it may live |
|---|---|---|
| Sponsor-controlled | `student_sample_50000.pcap`, PO Lua dissector | `C:\CIARA_local\data` only (local, not synced, not in Git) |
| Raw-identifier outputs | `*_raw.csv`, Sprint 2 Lua exports | `CIARA_LOCAL_OUT` only; raw pipeline files are opt-in |
| Anonymized row-level outputs | `flows.csv`, `groups_*.csv` | `CIARA_LOCAL_OUT` only: still sponsor-derived and linkable |
| Key material | `anonymization_key.hex` | Local-only path (`CIARA_ANON_KEY`), never in Git or synced folders |
| Sanitized aggregates | `validation/results/**` | Repository (aggregates, hashes, statuses only) |

## Control mapping

| Control | What the project implements | Code | Tests | Status |
|---|---|---|---|---|
| **AC-4** Information Flow Enforcement | Pipeline outputs, raw validation outputs (`CIARA_LOCAL_OUT`) and the anonymization key are refused inside the repository or a cloud-synced folder. The sponsor PCAP named by `CIARA_PCAP` is refused inside the repository. Fail-closed column policy (an unclassified column cannot reach a sanitized file). Leak scan before every write. `.gitignore` patterns as a second line of defence. | `local_paths.assert_local_only`, `raw_output_dir`, `sponsor_pcap`, `anonymize.FLOW/GROUP_COLUMN_POLICY`, `scan_for_leaks`, `pipeline.run_pipeline` | `test_ac4_*` (8 tests, 19 cases), `test_output_directory_must_be_local_only` (2), `test_cli_refuses_unsafe_output_without_echoing_paths`, `test_sanitized_outputs_contain_no_raw_identifiers` | Implemented for outputs and keys. Partial for inputs: reading `CIARA_PCAP` from a synced folder is not blocked, and an explicit `--pcap` path is not restricted. |
| **SI-19** De-identification; **SI-19(4)** Removal, Masking, Encryption, Hashing, or Replacement of Direct Identifiers | IPs and ports replaced by keyed pseudonyms; ports reduced to an IANA class; absolute times replaced by offsets from the first frame; switch IDs are not emitted in flow/group outputs; the committed summary contains no pseudonyms. | `anonymize.Anonymizer`, `sanitize_flow_row`, `sanitize_group_row`, `port_class` | `test_si19_*` (5 tests, 11 cases), `test_sanitized_outputs_contain_no_raw_identifiers`, `test_a_new_key_changes_pseudonyms_but_not_aggregates` | Partial: pseudonymized rows can still be re-identified (by anyone holding the key, or by traffic analysis of timing/size features). No formal re-identification risk assessment. |
| **SC-12** Cryptographic Key Establishment and Management | 256-bit key from `secrets` (CSPRNG); exclusive create, so an existing key is never overwritten; format and length validated on load; local-only location enforced; only an HMAC fingerprint appears in the manifest and evidence; a new key gives unlinkable outputs. | `anonymize.generate_key_file`, `load_key`, `key_fingerprint` | `test_sc12_*` (5 tests, 7 cases), `test_ac4_key_file_refused_inside_repository_or_synced_folder`, `test_cli_runs_end_to_end_and_prints_only_counts` (key never printed or in evidence) | Partial: no key backup/escrow, no rotation schedule, no file-permission hardening (Windows user defaults) |
| **SC-13** Cryptographic Protection | HMAC-SHA256 (algorithms of FIPS 198-1 and FIPS 180-4) for pseudonyms; SHA-256 for integrity hashes. | `anonymize`, `pipeline` | `test_sc13_pseudonyms_are_keyed_not_plain_hashes` | Partial: approved algorithms, but Python's `hashlib`/`hmac` here are not a CMVP-validated module |
| **SC-28** Protection of Information at Rest | Pipeline outputs and the key are forced onto local, unsynced paths (code). Keeping sponsor files in `C:\CIARA_local` is a manual procedure. | `local_paths.assert_local_only` | path-refusal tests above | Partial: no encryption at rest in the application; disk encryption (e.g. BitLocker) is an OS/team responsibility and has not been verified |
| **SI-7** Software, Firmware, and Information Integrity | Manifest records SHA-256 of the input PCAP, every output file and the `src/ciara` source; re-runs are byte-identical, so evidence can be re-verified. | `pipeline.code_sha256`, manifest | `test_manifest_hashes_match_the_written_files`, `test_rerun_with_the_same_key_is_byte_identical`, two identical sponsor runs (§Evidence) | Partial: hashes are not signed; the CLI script is not covered by `code_sha256` |
| **SI-10** Information Input Validation | Decoder bounds-checks every field against the captured frame (Sprint 2); PCAP format checks and a per-record size cap; key format check; groupings, windows and timeouts validated before any data is read. | `int_decoder`, `pcap_reader` (`MAX_RECORD_LEN`), `load_key`, `FlowConfig`, `group_features` | `test_short_garbage_never_raises`, `test_truncated_*`, `test_pcap_reader_rejects_unsupported` (Sprint 2), `test_si10_oversized_pcap_record_is_rejected_before_allocation`, `test_sc12_malformed_or_short_keys_are_rejected`, `test_timeouts_must_be_positive`, `test_window_must_be_positive_even_for_empty_input`, `test_columns_are_stable_and_unknown_grouping_is_rejected`, `test_cli_refuses_invalid_configuration_before_reading_data` | Implemented (project scope) |
| **SI-11** Error Handling | Refusal messages name the role (e.g. "Pipeline output directory"), not the path, and never contain raw identifiers or key material; leak-scan results report kinds and counts only; the CLI turns refusals into exit code 2 without a traceback and prints only aggregate counts (plus the evidence directory given on its command line). | `local_paths.assert_local_only`, `AnonymizationError`, `tools/run_phase1_pipeline.py` | `test_si11_*` (2), `test_cli_refuses_unsafe_output_without_echoing_paths`, `test_cli_refuses_invalid_configuration_before_reading_data`, `test_cli_runs_end_to_end_and_prints_only_counts` | Implemented (project scope) |
| **SI-12** Information Management and Retention | Raw-identifier outputs are written only on request; the sponsor integration test deletes its anonymized outputs. | `PipelineConfig.write_raw`, `test_phase1_sponsor_integration.py` | `test_raw_identifier_files_are_written_only_on_request` | Partial: no retention period for `C:\CIARA_local`; files from earlier runs (including earlier raw files) stay in the output folder, and the manifest lists only the current run |
| **SA-11** Developer Testing and Evaluation | Unit, integration, regression (Sprint 1 output, Sprint 2 Lua parity) and optional sponsor tests; negative tests plant identifiers, unreviewed columns and unsafe paths and require refusal. | `tests/` | full suite (see §Evidence) | Implemented |

## Evidence

- Sponsor run: leak scan clean for all 6 output files; the committed evidence in
  `validation/results/sprint-3/` contains no identifier-shaped strings
  (`test_ac4_repository_results_contain_no_identifier_shaped_strings`).
- Two consecutive sponsor runs with the same key produced byte-identical files.

## Residual risks and recommended actions

1. **OneDrive copies:** `student_sample_50000.pcap` and the PO Lua still exist in the OneDrive
   `Capstone project` folder (synced). Removal needs the owner's approval.
2. **Disk encryption:** confirm BitLocker (or equivalent) on the laptop holding `C:\CIARA_local` (SC-28).
3. **Key handling:** decide who holds the key and how it is backed up; losing it breaks
   consistency with earlier runs, and sharing it allows re-identification.
4. **Linkability:** do not share row-level anonymized files outside the team without sponsor approval.
