# CIARA Lua-parity comparison: all frames

Sanitized output of `tools/compare_reference.py`. Statuses and counts only; no IP/MAC addresses, switch IDs, port IDs, inner ports or raw timestamps.

- PCAP: `student_sample_50000.pcap` SHA-256 `8ccad8eb92c84ff3f0f53224757dd85373d574f9bf1b57079485ccf283cfd9a0`
- Lua: `int_extension_fullframe_v7.lua` SHA-256 `d3363e86f3d8d3c5b42187fdbd82848f11575ba52d4cd8ba5805761a26c62c2e`
- TShark (Wireshark) 4.6.9 (v4.6.9-0-g2d548b197c75).
- Frames compared: 50000


## Aggregate per field

| Field | Source | Frames with value on both sides | Match | Mismatch | Missing Lua | Missing Python | Not implemented |
|---|---|---|---|---|---|---|---|
| captured_frame_len | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| original_frame_len | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| capture_timestamp | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| outer_ipv4_header_len | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| outer_ipv4_total_length_declared | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| outer_udp_length_declared | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_version | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_length | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_next_proto | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_rep_md_bits | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_reserved_1 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_drop | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_queue | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_flow | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_hw_id | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_switch_id | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_sequence_number | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| report_ingress_timestamp | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_src_ip | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_dst_ip | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_protocol | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_ipv4_header_len | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_ipv4_total_length_declared | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_ip_id | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_ttl | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_src_port | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_dst_port | Wireshark built-in | 50000 | 50000 | 0 | 0 | 0 | 0 |
| inner_tcp_flags | Wireshark built-in | 33180 | 33180 | 0 | 0 | 0 | 0 |
| inner_tcp_header_length | Wireshark built-in | 33180 | 33180 | 0 | 0 | 0 | 0 |
| inner_tcp_seq_raw | Wireshark built-in | 33180 | 33180 | 0 | 0 | 0 | 0 |
| inner_tcp_ack_raw | Wireshark built-in | 33180 | 33180 | 0 | 0 | 0 | 0 |
| inner_udp_length_declared | Wireshark built-in | 16820 | 16820 | 0 | 0 | 0 | 0 |
| shim_type | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| shim_reserved_1 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| shim_length | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| shim_dscp | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| shim_reserved_2 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_version | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_replication | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_copy | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_exceeded | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_mtu_exceeded | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_reserved_1 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_hop_ml | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_remaining_hop_count | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_reserved_instruction_bits | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_reserved_2 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_0 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_1 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_2 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_3 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_4 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_5 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_6 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| md_instruction_bit_7 | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_count | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_switch_id | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_ingress_port | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_egress_port | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_latency_lua_derived | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_queue_id | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_queue_occupancy | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_ingress_timestamp | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |
| hop_egress_timestamp | PO Lua | 50000 | 50000 | 0 | 0 | 0 | 0 |

**Overall: PASS**

## Capture-format findings (project decoder, sanitized)

```json
{
  "decoder_status": {
    "PASS/OK": 50000
  },
  "outer_vlan_tags": {
    "1": 50000
  },
  "inner_vlan_tags": {
    "1": 50000
  },
  "outer_captured_bytes_beyond_declared_ipv4_end": {
    "4": 50000
  },
  "int_extends_beyond_outer_declared_end": {
    "False": 28647,
    "True": 21353
  },
  "int_within_declared_inner_ipv4": {
    "True": 50000
  },
  "inner_ipv4_declared_vs_captured": {
    "declared<captured": 2934,
    "declared>captured": 42580,
    "equal": 4486
  },
  "inner_protocol": {
    "TCP": 33180,
    "UDP": 16820
  },
  "inner_tcp_data_offset": {
    "=20": 12498,
    ">20": 20682
  },
  "instruction_bits_0to7 / hop_ml / shim_len_words": {
    "11111100 / 6 / 9": 50000
  },
  "hop_count": {
    "1": 50000
  },
  "hop_latency_onwire_is_0xFFFFFFFF": {
    "True": 50000
  },
  "hop_latency_lua_from_timestamps": {
    "True": 50000
  },
  "hop_timestamp_wraparound": {
    "False": 50000
  },
  "report_lua_drop/queue/flow": {
    "0/1/0": 50000
  },
  "report_candidate_spec_drop/queue/flow (UNCONFIRMED)": {
    "0/0/1": 50000
  },
  "reports_per_reporting_switch": {
    "SW-A": 17848,
    "SW-B": 2934,
    "SW-C": 29218
  },
  "hop_switch_equals_report_switch_by_reporter": {
    "SW-A same": 17848,
    "SW-B same": 2934,
    "SW-C different": 29218
  },
  "capture_time_backward_steps": 16,
  "distinct_switch_tokens": 4
}
```
