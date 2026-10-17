"""CIARA-specific processing (Sprint 2 decoding, Sprint 3 Phase I data processing).

Layers, kept separate on purpose:
  pcap_reader    raw PCAP records
  int_decoder    CIARA telemetry/INT decoding (Product Owner Lua parity)
  packet_record  normalized packet representation, input to flow building
  lua_parity     validation support: Lua/Wireshark vs Python field comparison
  flows          bidirectional flows over inner headers (#745)
  flow_features  flow-level features (#746)
  group_features group-level features and entropy (#778)
  anonymize      keyed pseudonyms, column policy, leak scan (#779)
  pipeline       PCAP -> structured outputs + manifest (#780)
"""
