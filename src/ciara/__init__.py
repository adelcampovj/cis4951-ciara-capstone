"""CIARA-specific decoding layer (Sprint 2).

Layers, kept separate on purpose:
  pcap_reader   raw PCAP records
  int_decoder   CIARA telemetry/INT decoding (Product Owner Lua parity)
  packet_record normalized packet representation for future flow building
  lua_parity    validation support: Lua/Wireshark vs Python field comparison
"""
