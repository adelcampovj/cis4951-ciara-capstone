# Sprint 5 — Card #1580: Design Multiple-PCAP Processing

Status: **design proposal, NOT implemented.** Dr. Sahin left the design to the team (November 4).
Baseline: commit `2f32559`.

## 1. Current behaviour — CONFIRMED (code)

- The CLI (`tools/run_phase1_pipeline.py`) takes one `--pcap` file.
- The reader (`src/ciara/pcap_reader.py`) streams one classic PCAP. It supports Ethernet only,
  little/big-endian and µs/ns timestamps, and refuses pcapng with a message.
- The pipeline keeps **every decoded packet in memory**. It sorts eligible packets by (capture
  time, frame number), builds flows, then groups.
- The manifest records one input file name and its SHA-256.

## 2. Decision: one logical capture, not separate batches

Processing files one at a time and adding up the results would split every flow that crosses a
file boundary. Group statistics (distinct addresses, entropy, durations) also cannot be added
across batches. Merging all files into one capture is designed to give exactly the result of a
single combined file, reusing the validated code. That property is not yet tested; it is the
main acceptance test in §8.

## 3. Proposed workflow

```text
python tools/run_phase1_pipeline.py --pcap-dir D:\captures\run3 --out <local folder> --key <key file>
```

- `--pcap-dir` and `--pcap` cannot be combined. **Single-file mode is unchanged.**
- **File selection:**
  - `*.pcap` (case-insensitive) directly in the folder; subfolders are not searched.
  - Other files are ignored and their count is reported.
- **Refusals** (exit code 2, no output written, messages contain no paths):
  - empty folder;
  - any pcapng file (convert with `editcap -F pcap`);
  - any unreadable or truncated file;
  - two byte-identical files (same SHA-256), which almost certainly means a copy.
- **Order:**
  - files are processed in name order, case-insensitive with a deterministic tie-break;
  - after decoding, all packets are sorted globally by (capture time, file index, frame number).
  - Name order therefore matters only for packets with exactly the same timestamp.

## 4. Flow continuity

- A flow crossing a file boundary stays **one flow**, because flows are built after the global sort.
- A gap between files counts as idle time, exactly as it would in one file.
- The capture start used for relative times and window alignment is the earliest frame across
  all files.
- Mixed µs/ns files are already converted to nanoseconds by the reader.

## 5. Overlapping captures and duplicates

| Situation | Proposed handling | Why |
|---|---|---|
| Repeated reports **within one file** | Kept and measured (`reports_repeated`), as today | Validated Sprint 3 behaviour; dedup policy "not yet justified" |
| Frame with **identical bytes and identical timestamp in two different files** | **Detected and counted; not removed by default.** The run stops and explains, unless the user chooses `--cross-file-duplicates drop` or `keep` | Most likely an overlapping recording. But automatic removal could delete real repeated reports if two capture points can produce identical frames. Silent keeping would double-count. |
| Time ranges of files overlap, with different frames | Allowed; the global sort interleaves them | Normal for parallel capture points |

Cross-file duplicate counts are always reported in `summary.json`. Exact matching uses a hash of
(capture time, frame bytes), kept in memory only. **Dropping is never automatic until CIARA
confirms how their split files are produced.**

## 6. Memory

The design keeps today's in-memory model, so peak memory grows roughly linearly with the total
frame count of all files. The implementation will:
- measure peak memory and run time on a large synthetic capture and document the result;
- refuse, before decoding, a folder whose total size exceeds a documented limit, unless overridden.

A streaming design (bounded open-flow table, flushing on timeouts) is possible, but it is a
larger change to validated code. It is deferred until CIARA states typical capture-set sizes.

## 7. Provenance without sensitive paths

- `manifest.json` in folder mode lists files by **index**, with SHA-256, frame count, link type and
  timestamp resolution. It records a combined input digest over the ordered file hashes, and
  **no file names or folder paths** (split files are often named with dates and hosts).
- Optional, provisional: flow columns `first_file_index` / `last_file_index` to show flows that
  span files.
- Outputs, keys and the unsafe-output-path refusal are unchanged.

## 8. Synthetic acceptance tests (to be written with the implementation)

1. **Split equals unsplit (main test).**
   - Build one synthetic capture that contains:
     - a TCP flow whose packets fall in all three parts;
     - a UDP request/response pair split across a boundary;
     - out-of-order timestamps;
     - one repeated report within a file.
   - Write it once as a single file and once split into three files.
   - Run both with the same key and settings: `flows.csv` and every `groups_*.csv` must be
     **byte-identical**, and `summary.json` identical apart from the folder-only fields.
2. Files named in an order different from their time order give the same result (global sort).
3. A flow spanning two files is one flow; a gap longer than the idle timeout between files splits it.
4. Mixed µs/ns files are merged in correct time order.
5. Cross-file exact duplicate: default run stops with a clear message; `drop` removes and counts;
   `keep` keeps and counts. Duplicates within a file are never removed.
6. Each refusal in §3 writes nothing and prints no path.
7. No output or console line contains a file name or path in folder mode.
8. Single-file mode outputs are byte-identical to v1.0.1.

## 9. Provisional decisions / open points

- Default for cross-file duplicates (stop and ask, as proposed) vs drop. This depends on CIARA
  confirming whether their split files can overlap.
- The size limit value. This depends on CIARA's typical capture-set size (files, GB, frames).
- Whether `first_file_index` / `last_file_index` columns are wanted.
