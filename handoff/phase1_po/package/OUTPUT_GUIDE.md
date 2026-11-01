# Output guide

Every run writes six files to the `--out` folder. The CSV files contain **measurements and
coded identifiers. They contain no attack classifications and no labels.** No file contains
real IP addresses, port numbers, switch IDs, MAC addresses or capture dates.

## How the tool builds the results

1. **Decode.** Each frame in the PCAP is read as a CIARA telemetry report (outer UDP port 5900).
   The tool takes the **inner** packet's addresses, ports and TCP flags. Frames it cannot use
   are counted, not guessed (`summary.json` → `packets_excluded`).
2. **Flows.** Packets with the same protocol and the same two endpoints (address + port) form
   one **flow**, in both directions. "Forward" (`fwd`) is the direction of the **first packet
   seen**. That packet is not necessarily the side that started the conversation, because a
   capture can begin mid-conversation. A flow ends after 120 s without packets, after 1,800 s in
   total, or at the end of the capture. These are initial defaults, not yet approved by CIARA.
3. **Groups.** Flows are grouped by sending host, receiving host, and host pair.
4. **Coding.** Addresses and ports are replaced with keyed codes, and times become offsets from
   the first frame. See `DATA_PROTECTION.md`.

An **empty cell** means "does not apply" (e.g. TCP flags for a UDP flow) or "cannot be
computed" (e.g. a rate for a single-packet flow). Times are in seconds (`_s`) or nanoseconds
(`_ns`).

## `flows.csv` — one row per flow (78 columns)

| Columns | Meaning |
|---|---|
| `flow_id` | Flow number, in order of first appearance |
| `protocol` | IP protocol number: 6 = TCP, 17 = UDP |
| `src_host`, `dst_host` | Coded addresses (`IP-` + 12 hex characters) of the forward sender and receiver |
| `src_port`, `dst_port` | Coded ports (`PORT-…`) |
| `src_port_class`, `dst_port_class` | Port range: `well_known` (0–1023), `registered` (1024–49151), `dynamic` (49152–65535) |
| `direction_basis` | What the first packet shows: `TCP_SYN`, `TCP_SYN_ACK` or `FIRST_SEEN` (no handshake seen) |
| `end_reason` | `END_OF_CAPTURE`, `IDLE_TIMEOUT` or `ACTIVE_TIMEOUT` |
| `first_seen_rel_ns`, `last_seen_rel_ns`, `duration_s` | First and last packet time relative to the capture start, and the flow duration |
| `packets_total`, `packets_fwd`, `packets_bwd` | Packet counts, total and per direction |
| `bytes_ip_declared_total`, `_fwd`, `_bwd` | Sum of the inner IPv4 "total length" field. This probably includes 36 bytes of INT telemetry per packet; still to be confirmed with CIARA |
| `bytes_ip_captured_total` | Bytes actually present in the capture (copies are often truncated) |
| `pkt_len_*`, `fwd_pkt_len_*`, `bwd_pkt_len_*` (`min`, `max`, `mean`, `std`) | Packet size statistics (declared length) |
| `iat_*_s`, `fwd_iat_*_s`, `bwd_iat_*_s` (`min`, `max`, `mean`, `std`) | Time between consecutive packets |
| `packets_per_s`, `bytes_per_s`, `bwd_fwd_packet_ratio` | Rates (empty when the duration is 0) and backward ÷ forward packet ratio |
| `tcp_<flag>_total` (fin, syn, rst, psh, ack, urg, ece, cwr, ns_ae) | Packets carrying each TCP flag |
| `tcp_<flag>_fwd`, `tcp_<flag>_bwd` (syn, ack, fin, rst, psh) | The same per direction |
| `tcp_syn_only`, `tcp_syn_ack`, `tcp_flags_union` | SYN without ACK; SYN with ACK; every flag seen in the flow |
| `inner_packets_distinct`, `reports_repeated` | The same packet can be reported more than once. Repeats are **counted, not removed** |
| `reports_non_pass` | Reports that decoded only partially |
| `inner_truncated_copies` | Reports whose packet copy is shorter than its declared length |
| `inner_first_fragments` | IPv4 first fragments |
| `reporting_switches` | How many switches reported this flow (a count; switch IDs are never written) |
| `hop_latency_raw_min`, `_max`, `_mean` | Hop latency from the INT data of the first hop, in the switch's own **unknown units** |

## `groups_src_host.csv`, `groups_dst_host.csv`, `groups_host_pair.csv` (42 columns each)

One row per sending host, per receiving host, or per pair of hosts. `group_key` is the coded
host, or two codes joined by `|` for a pair. By default the whole capture is one time window.

| Columns | Meaning |
|---|---|
| `group_by`, `group_key`, `window_index`, `window_start_rel_ns`, `window_end_rel_ns` | Which group and time window the row describes |
| `first_seen_rel_ns`, `last_seen_rel_ns`, `group_duration_s` | When the group's flows were active |
| `flows`, `flows_tcp`, `flows_udp`, `flows_other` | Number of flows, by protocol |
| `packets_total`, `packets_fwd`, `packets_bwd`, `bytes_ip_declared_total`, `packets_per_s` | Traffic totals and rate |
| `unique_src_ips`, `unique_dst_ips`, `unique_src_ports`, `unique_dst_ports`, `unique_dst_endpoints` | How many different hosts, ports and destinations appear |
| `entropy_src_ips_bits`, `entropy_dst_ips_bits`, `entropy_src_ports_bits`, `entropy_dst_ports_bits` | How spread out those values are (Shannon entropy in bits: 0 = all the same; higher = more varied) |
| `flow_packets_*`, `flow_bytes_*`, `flow_duration_*_s` (`mean`, `std`, `max`) | Statistics over the group's flows |
| `single_packet_flows`, `flows_without_bwd_packets` | Flows with one packet; flows with no reply seen |
| `tcp_syn_only_total`, `tcp_syn_ack_total`, `tcp_rst_total`, `tcp_fin_total`, `reports_repeated_total` | TCP flag and repeat totals |

Because "forward" is the first packet seen, a server whose reply was captured first can appear
as a **sending** host.

## `summary.json` — totals only, no identifiers

Counts and distributions for a quick check: `frames_read`, `decoder_status`, `capture_span_s`,
`packets_eligible_for_flows`, `packets_excluded` (by reason), `flows` and their breakdowns,
repeated reports, truncated copies, `*_quantiles` (p0 = minimum, p50 = median, p100 =
maximum) and, under `groups`, group counts and distributions. It contains **no codes and no
identifiers**, and it is identical for any key.

## `manifest.json` — what produced the results

`pipeline_version`; `code_sha256` (fingerprint of the tool's source code); `python`
version; `input` (PCAP **file name**, its SHA-256 and frame count); `config` (settings used);
`anonymization` (method and a **key fingerprint**, which identifies the key without revealing it);
`outputs` (SHA-256 of each file written and whether it holds raw identifiers, always `false`
in normal use); `counts`. It contains no folder paths and no run date, so the same input, key
and tool version always give identical files. **If your PCAP file name itself is sensitive,
rename the file before running**, because the name is recorded here.

## Reading the results

- **Coverage first.** In `summary.json`, `frames_read` should equal the frame count of your
  PCAP, and `packets_excluded` should be small or empty.
- **Consistency.** With the same key, the same host always gets the same `IP-…` code, across
  files and runs. A host can therefore be followed between `flows.csv` and the group files.
- **What the numbers are not.** High counts, many single-packet flows or many unanswered flows
  are measurements, not evidence of an attack. Short captures make most flows look one-sided or
  mid-conversation.
