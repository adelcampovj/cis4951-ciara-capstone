# CIS 4951 CIARA Cybersecurity Capstone

Sprint 1 walking skeleton for the CIARA PCAP labeling project.

## What this Sprint 1 prototype proves

The prototype demonstrates a thin end-to-end path:

`PCAP -> packet parsing -> flow/episode features -> preliminary rule -> label + evidence`

It is **not** the final attack classifier. The current rule only detects a simple TCP scan-like pattern so the team can verify that the technical path works before the CIARA telemetry PCAP and ground-truth dataset are available.

## Run it

This version uses only the Python standard library.

```bash
python generate_test_pcap.py
python src/walking_skeleton.py data/synthetic/sprint1_scan_like.pcap --output sprint1_output.json
```

Expected preliminary label:

```text
TCP_SCAN_LIKE
```

The JSON output also includes the evidence that caused the rule to trigger.

## Current limitations

- Supports classic PCAP with Ethernet and IPv4.
- Basic VLAN tags are supported.
- PCAPNG is not implemented yet.
- The Sprint 1 walking skeleton is frozen and does not decode CIARA telemetry; on the CIARA capture it only sees the outer UDP/5900 transport. Use the Sprint 2 decoder below.
- The Sprint 1 labeling rule is intentionally simple and should not be treated as a production IDS rule or final classifier.

## Sprint 2: CIARA INT decoder

`src/ciara/int_decoder.py` decodes CIARA telemetry reports (outer Ethernet/VLAN/IPv4/UDP 5900,
16-byte report, inner Ethernet/IPv4/TCP|UDP, INT shim, metadata and hop stack). It mirrors the
Product Owner Wireshark Lua dissector and has been validated against it field by field. Scope
and evidence: [docs/sprint-2/CIARA_PCAP_VALIDATION.md](docs/sprint-2/CIARA_PCAP_VALIDATION.md).

```bash
py -3.12 -m venv .venv
.venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m pytest -q
```

Sponsor-data tests and validation tools read `CIARA_PCAP`, `CIARA_LUA` and `CIARA_LOCAL_OUT`, and
skip cleanly when those are not set.

## Sprint 3: Phase I data processing

`PCAP -> validated decoder -> bidirectional flows -> flow + group features -> anonymized CSV/JSON`

```powershell
$env:CIARA_PCAP      = 'C:\CIARA_local\data\student_sample_50000.pcap'
$env:CIARA_LOCAL_OUT = 'C:\CIARA_local\validation_outputs'
$env:CIARA_ANON_KEY  = 'C:\CIARA_local\keys\anonymization_key.hex'
.venv/Scripts/python tools/run_phase1_pipeline.py --create-key --evidence-dir validation/results/sprint-3
```

Any classic Ethernet PCAP works with `--pcap`. Row-level outputs stay in `CIARA_LOCAL_OUT\phase1`
(never in Git); only the sanitized summary goes to `validation/results/sprint-3/`. Design, feature
definitions, results and limitations: [docs/sprint-3/PHASE1_DATA_PROCESSING.md](docs/sprint-3/PHASE1_DATA_PROCESSING.md);
data protection and NIST SP 800-53 mapping: [docs/sprint-3/DATA_PROTECTION_NIST.md](docs/sprint-3/DATA_PROTECTION_NIST.md).

No labeling (Phase II), no episodes and no deduplication are implemented.

## Sprint 4: attack-pattern research

Research on the attack patterns the labeling stage should recognize, and a proposed first set of
labeling rules (design only; no labeling engine is implemented):
[docs/sprint-4/ATTACK_PATTERN_RESEARCH.md](docs/sprint-4/ATTACK_PATTERN_RESEARCH.md).

## Product Owner handoff (Phase I tool v1.0.1)

`handoff/phase1_po/` holds the sources of the Phase I package for the Product Owners: user guide,
output guide, data-protection notes and a synthetic demo. `build_package.py` builds the ZIP
reproducibly from the committed code. Build and verification record:
[handoff/phase1_po/HANDOFF_RECORD.md](handoff/phase1_po/HANDOFF_RECORD.md).

## Sprint 5: Product Owner feedback

Investigation and designs for the Product Owners' requests: missing feature values, links from
flows to their group rows, and processing a folder of PCAP files. These are designs; none is
implemented yet.

- [docs/sprint-5/MISSING_VALUES_INVESTIGATION.md](docs/sprint-5/MISSING_VALUES_INVESTIGATION.md)
- [docs/sprint-5/FLOW_GROUP_RELATIONSHIPS_DESIGN.md](docs/sprint-5/FLOW_GROUP_RELATIONSHIPS_DESIGN.md)
- [docs/sprint-5/MULTI_PCAP_DESIGN.md](docs/sprint-5/MULTI_PCAP_DESIGN.md)
- [docs/sprint-5/PO_FEEDBACK_IMPLEMENTATION_PLAN.md](docs/sprint-5/PO_FEEDBACK_IMPLEMENTATION_PLAN.md)

## Data handling

Only controlled/synthetic traffic belongs in `data/synthetic/`. Sponsor-provided CIARA captures or ground-truth files should not be committed to a public repository or shared location unless explicitly authorized.
