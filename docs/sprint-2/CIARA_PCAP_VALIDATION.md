# Sprint 2 — CIARA PCAP Sample Validation

Status: **Lua parity validated for the supplied sample** (see §11 for the exact scope).
This report is sanitized: it contains no IP/MAC addresses, switch IDs, infrastructure
port IDs, inner port numbers, raw telemetry timestamps or payload bytes. Frame numbers
and file hashes are kept for reproducibility.

## 1. Objective

Before any CIARA telemetry value is used in features or labels, confirm that our Python
decoder (`src/ciara/int_decoder.py`) reads the sponsor capture **exactly** as the Product
Owner (PO) Wireshark Lua dissector does. Matching the Lua proves consistency with the PO
reference; it does not by itself prove the Lua conforms to the INT specification (§9, §12).

This task validates telemetry decoding only. It makes no episode, attack or benign
judgement.

## 2. Sponsor files used

| File | Role | SHA-256 |
|---|---|---|
| `student_sample_50000.pcap` | PO-supplied capture (sponsor-controlled) | `8ccad8eb92c84ff3f0f53224757dd85373d574f9bf1b57079485ccf283cfd9a0` |
| `int_extension_fullframe_v7.lua` | PO Wireshark postdissector, "v7"; the Sprint 2 acceptance reference | `d3363e86f3d8d3c5b42187fdbd82848f11575ba52d4cd8ba5805761a26c62c2e` |

Neither file is committed. Both live in a local, non-synced folder and are referenced via
`CIARA_PCAP` / `CIARA_LUA`.

How the Lua was used: loaded unmodified by tshark (`-X lua_script:`), with field values
exported via `-T fields` and compared field by field with the Python decoder. The Lua was
never edited and its behaviour was never "corrected" in Python.

## 3. Local tools / versions

| Tool | Version |
|---|---|
| OS | Windows 11 (25H2), 64-bit |
| Wireshark / tshark | 4.6.9 (v4.6.9-0-g2d548b197c75), Lua 5.4.6 |
| Python | 3.12.10 |
| pytest | 9.1.1 (only dependency; the decoder uses the standard library) |
| NFStream | not installed; **NOT YET VALIDATED** (§12) |

## 4. Validation methodology

1. **Investigation (Phase 1):** read the Lua, characterize the capture with tshark + Lua
   and scratch scripts (aggregates only), and choose reference frames by fixed criteria.
2. **Decoder:** a dedicated module that mirrors every Lua bit position and early exit. It
   uses the full captured frame as the only data boundary, and keeps raw report-header bytes.
3. **Reference export:** `tools/export_lua_reference.py` runs tshark with the PO Lua and
   writes the raw field values to `CIARA_LOCAL_OUT`, which is outside the repo and not synced.
4. **Comparison:** `tools/compare_reference.py` compares 64 fields. Only representation is
   normalized (hex↔decimal, True/False↔1/0, decimal seconds↔integer nanoseconds).
   Statuses: `PASS`, `FAIL`, `NOT_IMPLEMENTED`, `N/A` (absent on both sides).
   Presence on only one side counts as `FAIL`.
5. **Gate 1:** the 8 reference frames must pass before broad validation.
6. **Gate 2:** all 50,000 frames, every field implemented on both sides.
7. **Edge-case parity:** 27 synthetic frames (no sponsor data) are run through the **real
   PO Lua** to cover paths the sample never exercises (§8b).
8. **Harness sensitivity check:** deliberately corrupted decoder values must be reported
   as `FAIL` (negative control).

Field sources: report, shim, metadata and per-hop fields come from the PO Lua. Inner
IP/TCP/UDP, outer IPv4/UDP and capture-record fields come from Wireshark's built-in
dissectors (the Lua hands the inner frame to `eth_withoutfcs`).

## 5. Important capture-format findings

Recomputed over all 50,000 frames with the project decoder (`validation/results/full_capture_comparison.md`):

- **All 50,000 frames** are outer UDP/5900 telemetry reports and decode with status `PASS`.
- **Encapsulation:** exactly one outer and one inner 802.1Q tag in every frame (no QinQ).
- **Stale outer lengths:** the declared outer IPv4 Total Length and outer UDP Length are
  **4 bytes short in 100% of frames**. In **21,353 frames** the INT stack ends inside those
  4 bytes. A parser bounded by the declared lengths would truncate the last INT field
  there. This confirms the PO's full-frame postdissector design.
- **Inner lengths:** the declared inner IPv4 length exceeds the captured bytes in 42,580
  frames (truncated inner copies), equals them in 4,486, and is below them in 2,934 (zero
  padding). The INT block always lies within the declared inner length and is always fully
  captured.
- **Inner protocols:** TCP 33,180, UDP 16,820.
- **Fixed TCP+20:** 20,682 inner TCP headers declare a data offset > 20 bytes, yet the INT
  shim is valid at TCP+20 in every frame. The data offset is recorded but not used to
  locate INT, matching the Lua.
- **One INT layout only:** instruction bits 0–7 = `11111100`, Hop ML = 6, shim length = 9
  words, exactly 1 hop per report.
- **Hop latency:** the on-wire hop-latency word is `0xFFFFFFFF` in every hop. The value the
  Lua displays is derived as (egress − ingress) mod 2³² from the hop timestamps (no
  wraparound occurs in the sample). Both values are kept separately.
- **Reporters:** 3 reporting switches (SW-A 17,848, SW-B 2,934, SW-C 29,218 reports) and
  4 distinct switch identities overall. SW-C's reports always carry a different INT-hop
  switch than the reporter.
- **Capture order:** 16 backward timestamp steps (not strictly time-ordered).
- **Duplicate reports** (Phase 1 scratch analysis; not re-implemented): no inner packet was
  reported by more than one switch. Same-switch repeats of identical inner headers exist
  (1,580 groups / 6,107 frames) and their meaning is unknown.
  **DEDUPLICATION POLICY = NOT YET JUSTIFIED**; identifiers and timing are preserved in
  `NormalizedPacket`.

### Potential specification discrepancy — needs Product Owner / spec confirmation

Report header byte 3 is `0x40` in every frame. The PO Lua reads drop/queue/flow from
byte 3 bits 0/1/2 and reports **Queue = 1**. Under the 16-byte INT Telemetry Report v1.0
layout as we understand it (`… rsvd(6) D Q F hw_id(6)`), D/Q/F sit one bit earlier, which
would make these **Flow = 1** reports. The Lua's flow bit also overlaps its own `hw_id`
field. **We do not claim the Lua is wrong.** The parity decoder follows the Lua, preserves
all 16 raw header bytes, and offers the alternative reading separately in
`candidate_spec_report_flags()`, which is labelled unconfirmed and never used for parity.

## 6. Reference-frame selection criteria

The first frame in file order matching each criterion (`validation/reference_frames.json`;
re-derived by `tools/select_reference_frames.py`, all criteria reproduce):

| Frame | Criteria |
|---|---|
| 1 | first fully decoded telemetry frame; first inner TCP with data offset 20; first report from reporter #1 |
| 2 | first inner TCP with data offset > 20 (tests fixed TCP+20) |
| 3 | first inner UDP; first frame Wireshark marks malformed (inner payload dissectors) |
| 10 | first frame with declared inner IPv4 length = captured |
| 13 | first frame whose INT extends past the declared outer IPv4/UDP end; first with bytes beyond declared inner end |
| 16 | first report from reporter #2 |
| 1926 | first hop switch ≠ report switch; first backward timestamp; first report from reporter #3 |
| 19066 | first inner IPv4 fragment |

Distinct bitmap and Hop ML criteria collapse into frame 1 because only one value of each
exists. No malformed INT exists, so length and ordering anomalies serve as edge cases.

## 7. Reference-frame comparison summary (Gate 1)

**PASS.** 8 frames × 64 fields: every applicable field is `PASS`. There are 0 `FAIL` and
0 `NOT_IMPLEMENTED`. TCP-only fields are `N/A` on the 2 UDP frames and vice versa. All 8
frames decode with status `PASS`. Full matrix: `validation/results/reference_comparison.md`.

Negative control: corrupting one decoded value (report queue, report flow, Hop ML, derived
latency, egress timestamp, inner source port, hop count) produced `FAIL` in 8/8 frames for
each mutation. In 254 of 498 `PASS` cells the Lua and Python textual representations
differed (hex vs decimal, etc.), which shows the two sides are produced independently.

## 8. Full-capture comparison summary (Gate 2)

**PASS.** 50,000 frames × 64 fields = **3,099,540 field comparisons, 0 mismatches,
0 missing on either side, 0 NOT_IMPLEMENTED.**

| Group | Fields | Frames compared per field | Result |
|---|---|---|---|
| Capture record (cap length, original length, timestamp) | 3 | 50,000 | all match |
| Outer declared lengths (IPv4 IHL, IPv4 total, UDP length) | 3 | 50,000 | all match |
| Telemetry report (version, length, next_proto, rep_md_bits, reserved, drop, queue, flow, hw_id, switch ID, sequence, ingress ts) | 12 | 50,000 | all match |
| Inner IPv4 + ports (src/dst address, protocol, IHL, declared length, IP ID, TTL, src/dst port) | 9 | 50,000 | all match |
| Inner TCP (flags, header length, raw seq, raw ack) | 4 | 33,180 (inner TCP) | all match |
| Inner UDP declared length | 1 | 16,820 (inner UDP) | all match |
| INT shim (type, reserved ×2, length, DSCP) | 5 | 50,000 | all match |
| INT metadata (version, replication, copy, exceeded, M, reserved ×3, Hop ML, remaining hop count, instruction bits 0–7) | 18 | 50,000 | all match |
| Per hop (count, switch ID, ingress/egress port, Lua-derived latency, queue ID, queue occupancy, ingress/egress ts) | 9 | 50,000 | all match |

Per-field table: `validation/results/full_capture_comparison.md`.

### 8b. Edge-case parity against the real PO Lua (synthetic frames)

`tests/test_lua_parity_synthetic.py` writes 27 synthetic frames to a temporary PCAP, runs
tshark + PO Lua, and requires every field to be `PASS` or `N/A`. The cases are:
- valid TCP/UDP, TCP data offset 32, QinQ outer+inner, no VLANs
- stale (−40) and overstated (+100) outer lengths
- two hops, and two hops truncated mid-hop
- INT stack truncated, report truncated, report without inner Ethernet, INT headers truncated
- bitmap exceeding Hop ML, Hop ML exceeding the bitmap, Hop ML 0
- timestamp wraparound, on-wire latency without timestamps, bits 6/7, reserved instruction bits
- empty stack, shim length 2, report flags all set
- inner IPv6 ethertype, inner ICMP, non-5900 port, declared inner length 1500

**All 27 pass.**

## 9. Mismatches discovered

| # | Where | Mismatch | Root cause |
|---|---|---|---|
| 1 | Gate 2, `inner_tcp_ack_raw` | 1,204 frames: Wireshark shows the field, the comparison expected none | **Our harness assumption was wrong.** I had assumed Wireshark only shows `tcp.ack_raw` when the ACK flag is set. Wireshark 4.6.9 shows it for every TCP header (33,180/33,180). Decoder values matched Wireshark in 1,204/1,204 of those frames. |
| 2 | Synthetic edge cases | 3 cases (INT headers truncated, shim length 2, inner ICMP): Python reported inner IP/port fields, Wireshark showed none | The Lua passes the inner frame to Wireshark's Ethernet dissector only after the INT shim checks (Lua lines 561–579). The decoder had parsed inner fields before that point. Presence only; no value disagreed. |
| 3 | Phase 1 scratch script | Briefly suggested 21,353 truncated INT stacks | The scratch script counted the inner VLAN tag in the outer offset (AI error). It contradicted the Lua decoding a full hop in every frame, and was replaced by a structural walker and then by this decoder. The 21,353 figure is real but means "INT extends past the declared outer end", not truncation. |

No mismatch was found in any Lua-decoded telemetry value.

## 10. Corrections made

1. `lua_parity.py`: removed the invented ACK-flag presence rule; `tcp.ack_raw` is now
   compared for every inner TCP frame. Values were unchanged.
2. `int_decoder.py`: added the flag `lua_dissects_inner`, set exactly where the Lua calls
   the inner Ethernet dissector. The parity harness compares Wireshark inner fields only
   when it is set. **Decoded values were not changed**, and the decoder still keeps the
   inner information it parsed for frames the Lua does not display.
3. The decoder passed Gate 1 on its first run. No decoder value logic was changed to make
   any comparison pass.

## 11. Final validated scope

Validated, for the PCAP and Lua identified by the SHA-256 values above, with tshark 4.6.9:

- The Python decoder reproduces **all 59 PO-Lua and Wireshark fields that apply to every
  frame**, plus the 5 protocol-conditional inner fields, on **all 50,000 frames** (0
  mismatches). This covers report, shim, metadata, per-hop and inner-packet fields,
  including the Lua-derived hop latency.
- The decoder's handling of truncation, bitmap/Hop ML conflicts, multi-hop stacks, QinQ,
  wraparound, bits 6/7, invalid shim/Hop ML values and non-telemetry frames matches the
  PO Lua on 27 synthetic frames.
- The stale-length behaviour (full captured frame as the only boundary) is confirmed by
  21,353 real frames whose last INT bytes lie beyond the declared outer lengths.

## 12. What remains NOT validated

- **Spec conformance of the Lua itself** (report D/Q/F bit positions; bit-6 meaning;
  fixed TCP+20). Parity proves consistency with the PO reference only.
- Python-only diagnostics with no reference to compare against: derived length relations
  (captured inner bytes, bytes after INT, beyond-declared-end flags), the on-wire hop
  latency, raw bit-6/7 words, `candidate_spec_report_flags`, the parse-status taxonomy and
  `NormalizedPacket`. These are covered by unit tests only.
- Units/clock of INT timestamps and therefore of the derived latency.
- Meaning of TCP data offset > 20, whether the inner IPv4 length includes INT, and why
  SW-C's hop switch differs from the reporter.
- Other captures, capture formats (pcapng), link types, inner IPv6, other Lua/Wireshark versions.
- **NFStream: NOT YET VALIDATED.** Phase 1 evidence (two generic parsers see only outer
  UDP/5900) suggests it would not see inner traffic. Untested.
- **Deduplication: NOT YET JUSTIFIED.**
- **EPISODE BOUNDARY = UNKNOWN / NOT PROVIDED. GROUND TRUTH = NOT PROVIDED.** No attack
  or benign conclusions are drawn.

## 13. Security / data-handling notes

- The PCAP and Lua were copied to a local, non-synced folder and verified byte-identical
  (SHA-256 and `fc /b`). The OneDrive originals have **not** been removed yet: they were the
  only other copies on the machine, so removal awaits the team's decision.
- Raw sponsor-derived exports go only to `CIARA_LOCAL_OUT`. The tools refuse an output
  directory inside the repository or a cloud-synced folder (tested).
- `.gitignore` covers `*.pcap` (except the Sprint 1 synthetic fixture), `*.pcapng`,
  `*.tsv`, raw CSV/JSON, the local output directories, key/token files, `.venv/` and the
  PO Lua.
- Sanitized results use consistent tokens (`SW-A`, `PORT-A`, `ENDPOINT-A`). The
  value→token mapping exists only in memory. A local scan found no IP- or MAC-shaped strings
  and no sponsor identifier in the committed results.
- The GitHub remote is private. No sponsor data was sent to any external service.
- Tests never require sponsor data: sponsor and Lua tests skip when `CIARA_PCAP` /
  `CIARA_LUA` are unset.

## 14. Reproduction commands (PowerShell, from the repository root)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
$env:CIARA_PCAP      = 'C:\CIARA_local\data\student_sample_50000.pcap'
$env:CIARA_LUA       = 'C:\CIARA_local\data\int_extension_fullframe_v7.lua'
$env:CIARA_LOCAL_OUT = 'C:\CIARA_local\validation_outputs'
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe tools\select_reference_frames.py
.\.venv\Scripts\python.exe tools\export_lua_reference.py --frames reference
.\.venv\Scripts\python.exe tools\compare_reference.py   --frames reference
.\.venv\Scripts\python.exe tools\export_lua_reference.py --frames all
.\.venv\Scripts\python.exe tools\compare_reference.py   --frames all
```

The tshark command run by the export tool, with paths as placeholders:

```text
tshark -r %CIARA_PCAP% -X lua_script:%CIARA_LUA% -T fields -E header=y -E separator=/t
       -E occurrence=a -E aggregator=| -E quote=n [-Y "frame.number in {1, 2, 3, 10, 13, 16, 1926, 19066}"]
       -e frame.number -e <64 comparison fields, listed in lua_reference_<mode>_meta.json>
```

## 15. Open Product Owner questions

1. Which Telemetry Report version applies? Is byte 3 = `0x40` a flow report (spec reading)
   or a queue report (Lua reading)?
2. Is the on-wire hop latency always `0xFFFFFFFF` by design? What units/clock do the INT
   timestamps use?
3. Why does one reporter (SW-C) always carry a different INT-hop switch ID?
4. What does an inner TCP data offset > 20 mean in this collector layout, and where are any
   original TCP options?
5. Does the inner IPv4 Total Length include the 36 INT bytes (relevant to byte counts)?
6. Is the sample a subsample of a larger capture, and is it merged from several capture points?
7. Could we receive the "companion Python parser" the Lua comments refer to?
8. How will ground truth be keyed (frame, time, 5-tuple, episode)? Are episode boundaries
   or alert windows available?
