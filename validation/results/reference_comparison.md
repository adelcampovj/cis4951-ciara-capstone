# CIARA Lua-parity comparison: reference frames

Sanitized output of `tools/compare_reference.py`. Statuses and counts only; no IP/MAC addresses, switch IDs, port IDs, inner ports or raw timestamps.

- PCAP: `student_sample_50000.pcap` SHA-256 `8ccad8eb92c84ff3f0f53224757dd85373d574f9bf1b57079485ccf283cfd9a0`
- Lua: `int_extension_fullframe_v7.lua` SHA-256 `d3363e86f3d8d3c5b42187fdbd82848f11575ba52d4cd8ba5805761a26c62c2e`
- TShark (Wireshark) 4.6.9 (v4.6.9-0-g2d548b197c75).
- Frames compared: 8

## Frame context (tokens)

| Frame | Decoder status | Inner | Reporter | Hop switch |
|---|---|---|---|---|
| 1 | PASS (OK) | TCP | SW-A | SW-A |
| 2 | PASS (OK) | TCP | SW-A | SW-A |
| 3 | PASS (OK) | UDP | SW-A | SW-A |
| 10 | PASS (OK) | TCP | SW-A | SW-A |
| 13 | PASS (OK) | TCP | SW-A | SW-A |
| 16 | PASS (OK) | TCP | SW-B | SW-B |
| 1926 | PASS (OK) | TCP | SW-C | SW-D |
| 19066 | PASS (OK) | UDP | SW-A | SW-A |

## Field status per frame

| Field | Source | 1 | 2 | 3 | 10 | 13 | 16 | 1926 | 19066 |
|---|---|---|---|---|---|---|---|---|---|
| captured_frame_len | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| original_frame_len | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| capture_timestamp | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| outer_ipv4_header_len | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| outer_ipv4_total_length_declared | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| outer_udp_length_declared | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_version | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_length | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_next_proto | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_rep_md_bits | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_reserved_1 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_drop | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_queue | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_flow | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_hw_id | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_switch_id | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_sequence_number | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| report_ingress_timestamp | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_src_ip | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_dst_ip | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_protocol | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_ipv4_header_len | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_ipv4_total_length_declared | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_ip_id | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_ttl | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_src_port | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_dst_port | Wireshark built-in | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| inner_tcp_flags | Wireshark built-in | PASS | PASS | N/A | PASS | PASS | PASS | PASS | N/A |
| inner_tcp_header_length | Wireshark built-in | PASS | PASS | N/A | PASS | PASS | PASS | PASS | N/A |
| inner_tcp_seq_raw | Wireshark built-in | PASS | PASS | N/A | PASS | PASS | PASS | PASS | N/A |
| inner_tcp_ack_raw | Wireshark built-in | PASS | PASS | N/A | PASS | PASS | PASS | PASS | N/A |
| inner_udp_length_declared | Wireshark built-in | N/A | N/A | PASS | N/A | N/A | N/A | N/A | PASS |
| shim_type | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| shim_reserved_1 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| shim_length | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| shim_dscp | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| shim_reserved_2 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_version | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_replication | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_copy | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_exceeded | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_mtu_exceeded | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_reserved_1 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_hop_ml | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_remaining_hop_count | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_reserved_instruction_bits | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_reserved_2 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_0 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_1 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_2 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_3 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_4 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_5 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_6 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| md_instruction_bit_7 | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_count | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_switch_id | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_ingress_port | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_egress_port | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_latency_lua_derived | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_queue_id | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_queue_occupancy | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_ingress_timestamp | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| hop_egress_timestamp | PO Lua | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |

## Aggregate per field

| Field | Source | Frames with value on both sides | Match | Mismatch | Missing Lua | Missing Python | Not implemented |
|---|---|---|---|---|---|---|---|
| captured_frame_len | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| original_frame_len | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| capture_timestamp | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| outer_ipv4_header_len | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| outer_ipv4_total_length_declared | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| outer_udp_length_declared | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| report_version | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_length | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_next_proto | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_rep_md_bits | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_reserved_1 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_drop | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_queue | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_flow | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_hw_id | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_switch_id | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_sequence_number | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| report_ingress_timestamp | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_src_ip | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_dst_ip | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_protocol | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_ipv4_header_len | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_ipv4_total_length_declared | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_ip_id | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_ttl | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_src_port | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_dst_port | Wireshark built-in | 8 | 8 | 0 | 0 | 0 | 0 |
| inner_tcp_flags | Wireshark built-in | 6 | 6 | 0 | 0 | 0 | 0 |
| inner_tcp_header_length | Wireshark built-in | 6 | 6 | 0 | 0 | 0 | 0 |
| inner_tcp_seq_raw | Wireshark built-in | 6 | 6 | 0 | 0 | 0 | 0 |
| inner_tcp_ack_raw | Wireshark built-in | 6 | 6 | 0 | 0 | 0 | 0 |
| inner_udp_length_declared | Wireshark built-in | 2 | 2 | 0 | 0 | 0 | 0 |
| shim_type | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| shim_reserved_1 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| shim_length | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| shim_dscp | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| shim_reserved_2 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_version | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_replication | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_copy | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_exceeded | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_mtu_exceeded | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_reserved_1 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_hop_ml | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_remaining_hop_count | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_reserved_instruction_bits | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_reserved_2 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_0 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_1 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_2 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_3 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_4 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_5 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_6 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| md_instruction_bit_7 | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_count | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_switch_id | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_ingress_port | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_egress_port | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_latency_lua_derived | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_queue_id | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_queue_occupancy | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_ingress_timestamp | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |
| hop_egress_timestamp | PO Lua | 8 | 8 | 0 | 0 | 0 | 0 |

**Overall: PASS**
