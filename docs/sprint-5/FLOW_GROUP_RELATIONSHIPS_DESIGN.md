# Sprint 5 — Card #1579: Design Flow-to-Group CSV Relationships

Status: **design proposal, NOT implemented.** Baseline: commit `2f32559` (Phase I v1.0.1).

## 1. Problem

Dr. Sahin needs to go from one row in `flows.csv` to its source-host, destination-host and
host-pair group rows. From there he wants to see how many flows the group has, how many distinct
observed IP addresses, how much traffic, and similar measures.

**Current behaviour, CONFIRMED (code):**
- There are no explicit link columns.
- A flow can only be matched through its host pseudonyms:
  - `src_host` / `dst_host` equal `group_key` for the source and destination groups;
  - for the pair group, both pseudonyms are sorted and joined with `|`.
- `flows.csv` has no `window_index`, so with `--window-seconds` the window must be computed from
  `first_seen_rel_ns`.

**REPORTED (run2):** the PO removed `src_host`, `dst_host` and `group_key` before sharing. The
shared files therefore cannot be linked at all. **Any link must not depend on the host columns.**

## 2. Proposed design

| File | New columns (appended at the end; existing positions unchanged) |
|---|---|
| `groups_src_host.csv` | `group_id` = `SRC-000001`, `SRC-000002`, … |
| `groups_dst_host.csv` | `group_id` = `DST-000001`, … |
| `groups_host_pair.csv` | `group_id` = `PAIR-000001`, … |
| `flows.csv` | `window_index`, `src_host_group_id`, `dst_host_group_id`, `host_pair_group_id` |

Rules:
- **Opaque and per-run.** IDs are numbers in the group file's existing row order, which is already
  deterministic (window, then pseudonym). They contain no address, port, pseudonym or hash, so
  they reveal nothing beyond the grouping the files already show.
  - Same input, key and settings → identical IDs (reproducible).
  - IDs from different runs must not be compared.
- **Exactly one group of each type per flow.** A flow belongs to the window of its **first
  packet** (the existing grouping rule), so each flow has exactly one source, one destination and
  one pair group. A→B and B→A flows share one pair group.
- **Many flows → one group.** Expected, and the join handles it.
- **Grouping types not run** (`--group-by` subset): that ID column is empty, and the docs say so.
- **Raw output** (`--write-raw`, local only): the same IDs, so raw and anonymized rows line up.
- **Column policy:** the new columns are classified `keep` in `anonymize.py` and pass the
  existing fail-closed column check and leak scan.

### Time windows

With windows, a host gets one group row per window. `window_index` in `flows.csv` uses the group
formula (offset of the flow's first packet from the first frame, divided by the window). A flow
that continues past its window is counted only in its first window. That is the existing
semantics, kept and documented, not changed.

### "Distinct observed IP addresses"

These are counts of distinct **coded addresses observed in that group**, not devices (NAT, DHCP
and multi-homed hosts break a one-to-one match).

| From a flow, follow | Column for distinct addresses | Meaning |
|---|---|---|
| `src_host_group_id` | `unique_dst_ips` | how many addresses this sender's flows reached |
| `dst_host_group_id` | `unique_src_ips` | how many addresses sent flows to this receiver |
| `host_pair_group_id` | `unique_src_ips` (1 or 2) | 2 = flows started from both hosts |

Each group also carries `flows`, `packets_total`, `bytes_ip_declared_total`, ports and entropy.

## 3. Joining examples

Python (pandas):

```python
import pandas as pd
flows = pd.read_csv("flows.csv")
src = pd.read_csv("groups_src_host.csv").add_prefix("src_grp_")
dst = pd.read_csv("groups_dst_host.csv").add_prefix("dst_grp_")
pair = pd.read_csv("groups_host_pair.csv").add_prefix("pair_grp_")
linked = (flows
          .merge(src, left_on="src_host_group_id", right_on="src_grp_group_id", how="left", validate="many_to_one")
          .merge(dst, left_on="dst_host_group_id", right_on="dst_grp_group_id", how="left", validate="many_to_one")
          .merge(pair, left_on="host_pair_group_id", right_on="pair_grp_group_id", how="left", validate="many_to_one"))
```

`validate="many_to_one"` makes pandas stop if a group ID is ever duplicated.

Excel (365): in `flows.csv`, add a column with
`=XLOOKUP([@src_host_group_id], groups_src_host[group_id], groups_src_host[unique_dst_ips])`,
or use Power Query → Merge Queries on the ID columns (Left Outer).

## 4. Privacy

- IDs are sequence numbers; they do not encode or reveal addresses, and they don't link runs.
- Host columns can be removed for sharing (as the PO did) and the links still work.
  - Optional, provisional: a `--shareable` flag that omits host and port pseudonym columns
    automatically, so nobody has to remove them by hand.
- Keyed pseudonymization, unsafe-path refusal, the column policy and the leak scan are unchanged.

## 5. Synthetic acceptance tests (to be written with the implementation)

1. Every non-empty ID in `flows.csv` appears **exactly once** in the matching group file.
2. For every group, the number of flows referencing it equals `flows`. The sums of their
   `packets_total` and `bytes_ip_declared_total` equal the group's values.
3. A→B and B→A flows get the same `host_pair_group_id` and different source/destination groups.
4. With windows: a flow is linked to the group of its first-packet window, including a flow that
   crosses a window boundary.
5. With a `--group-by` subset, the IDs of skipped types are empty.
6. Links still resolve after `src_host`, `dst_host` and `group_key` are deleted.
7. Two runs with the same input and key produce byte-identical files.
8. Every previously existing column is byte-identical to v1.0.1 output; only the appended
   columns are new.
9. No new column contains an address, port number or pseudonym (leak scan + column policy).

## 6. Provisional decisions (to confirm in review)

- ID format (`SRC-000001`, six digits) and the exact column names.
- Appending columns at the end vs placing them next to the host columns. Appending protects
  existing column positions in PO spreadsheets.
- Whether to add `--shareable`.
- Whether `packets_per_window_s` (card #1578) ships in the same release. Recommended: yes, as a
  single output-format change.
