# Expected results of the synthetic demo

All demo traffic is **synthetic** (see the header of `make_synthetic_demo_pcap.py`).

| Check | Expected |
|---|---|
| SHA-256 of `synthetic_demo_ciara.pcap` (printed by the generator) | `1d5ad5838806cf0f7c3c24dae9470ff7b304297e76c6d7244518261487604155` |
| Console: frames / placed in flows / excluded | 16 / 15 / 1 |
| Console: flows by protocol | 7 flows: TCP 6, UDP 1 |
| Console: groups | src_host 2, dst_host 2, host_pair 3 |
| SHA-256 of `output\summary.json` (independent of the key; Python 3.12) | `2AAA9483421653E699DC4D77A0688D1EA029513DB71B7D2955ED5011AE48DA58` (PowerShell prints it in capitals) |
| `code_sha256` in `output\manifest.json` (fingerprint of this tool's code) | `77b1bba6d4342a0fab6b065d10574c99ec81c24fe4c4ce242410e13c0b030ffa` |
| CSV files contain `192.0.2.`, `198.51.100.` or `203.0.113.` | No matches |

Other values to expect in `summary.json`: `capture_span_s` 0.015;
`flows_by_direction_basis` `{"FIRST_SEEN": 1, "TCP_SYN": 6}`; `single_packet_flows` 5;
the largest flow has 8 reports and 1,008 declared bytes.

What the demo exercises:

- **15 telemetry reports** decode completely.
- **1 frame that is not a telemetry report** is excluded and counted
  (`packets_excluded: {"NO_INNER_IPV4": 1}`).
- **One TCP conversation** has a handshake, data in both directions and closing FINs, and one of
  its packets is reported twice (`reports_repeated_total: 1`).
- **One UDP request/response** flow.
- **Five single SYN packets** go to different ports of one host.

`flows.csv` and the `groups_*.csv` files contain key-dependent codes, so their fingerprints
differ for every key. `manifest.json` also records the Python version and key fingerprint, so it
differs too.
