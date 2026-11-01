# Data protection

## In short

- The tool runs **only on your computer**. It contains no network code and never uploads,
  emails or transmits anything.
- Real IP addresses and ports are replaced by **coded identifiers** made with **your own secret
  key**. Switch IDs, MAC addresses, outer (collector) addresses, payloads and capture dates are
  not written at all.
- Coding is **pseudonymization, not anonymization**. Treat every output file as sensitive
  CIARA data.
- Outputs are **not approved for sharing** until CIARA has reviewed them.

## How the coding works (HMAC-SHA256)

For each address or port, the tool computes a keyed fingerprint (HMAC-SHA256) from the value
and your 256-bit secret key, and keeps the first 12 hexadecimal characters:
`198.51.100.20` → `IP-3f2a9c41d0be` (illustrative).

- **Same key → same codes.** One address gets the same code in every file and every run that
  uses the same key, so results stay comparable.
- **Different key → different codes.** Results made with another key cannot be linked to yours.
- **Without the key** the codes cannot be reversed, and they cannot be rebuilt by trying every
  possible address or port. A plain hash would allow that; the secret key prevents it.
- If two different values ever produced the same code, the run stops instead of mixing them.

## Why this is not full anonymization

- **Anyone with the key** can test whether a known address appears in the results by computing
  its code.
- **Patterns remain.** Packet counts, sizes, timings (to the nanosecond, relative to the capture
  start), TCP flags and port classes can still single out a host or a conversation when combined
  with other knowledge.
- The input **file name** and its SHA-256 are recorded in `manifest.json`.

Before anything leaves your computer, it needs CIARA's review and approval.

## Your key

- **Create it yourself** (README §5) and keep it local. The capstone team does not have it and
  should not receive it.
- The tool **never overwrites** an existing key. It refuses to store keys inside the tool folder
  or in a cloud-synced folder.
- **Keep it private:** only your user account should be able to read the folder. Use disk
  encryption (e.g. BitLocker) as CIARA policy requires.
- **Back it up securely.** If it is lost, new runs produce new codes that do not match earlier
  results. If it leaks, the codes can be linked back to real addresses: create a new key and
  treat earlier outputs as exposed.
- Use the **demo key only for the synthetic demo**.

## What stays where

| Item | Keep it | Never |
|---|---|---|
| Raw CIARA PCAPs | Local, non-synced folder (e.g. `%USERPROFILE%\CIARA_local`) | In the tool folder, cloud folders, email or chat |
| Key file | Local, private folder | Shared, uploaded, or stored next to outputs you send |
| `flows.csv`, `groups_*.csv` | Local output folder | Shared before CIARA review |
| `summary.json`, `manifest.json` | Local output folder | Shared before CIARA review (low risk: totals and fingerprints only) |

The tool refuses to write outputs or keys inside its own folder or in OneDrive, Dropbox, Google
Drive or iCloud folders. The `--write-raw` option exists only for local debugging and writes
**real identifiers**. Do not use it for this review.
