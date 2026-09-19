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
- CIARA-specific INT/telemetry decoding is not implemented yet because the real sample PCAP has not been received.
- The Sprint 1 labeling rule is intentionally simple and should not be treated as a production IDS rule or final classifier.

## Data handling

Only controlled/synthetic traffic belongs in `data/synthetic/`. Sponsor-provided CIARA captures or ground-truth files should not be committed to a public repository or shared location unless explicitly authorized.
