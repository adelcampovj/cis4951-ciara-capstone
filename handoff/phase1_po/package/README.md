# CIARA Phase I Processing Tool (v1.0.1)

Prepared by the FIU CIS 4951 capstone team for the CIARA Product Owners.

The tool reads a **CIARA telemetry PCAP** on your own computer. It decodes the reported
packets, groups them into conversations (flows), measures each flow and each host, and writes
**CSV and JSON files** in which IP addresses and ports are replaced by coded identifiers. It does
**not** classify attacks, and it does not connect to the internet or send data anywhere.

| File in this folder | What it is |
|---|---|
| `README.md` | This guide: install, demo, run on your own PCAP, troubleshooting |
| `OUTPUT_GUIDE.md` | What each output file and column means |
| `DATA_PROTECTION.md` | How identifiers are coded, the key, and what stays local |
| `demo\` | A script that makes a small **synthetic** PCAP, plus the expected demo results |
| `src\ciara\`, `tools\` | The tool's Python source code (standard library only) |
| `requirements.txt` | Confirms that no extra Python packages are needed |
| `SHA256SUMS.txt` | Fingerprints of every file, to check nothing was altered |

---

## 1. What you need

- **Windows 10 or 11** and **PowerShell** (built in).
- **Python 3.12.** The tool was tested with Python 3.12.10 and uses only Python's standard
  library, so **there is nothing else to install** (no pip packages, no Wireshark).
- Your **CIARA PCAP** in classic `.pcap` format with Ethernet frames (see §7 if yours is `.pcapng`).

Check Python. Open PowerShell and run:

```powershell
py -3.12 --version
```

You should see `Python 3.12.x`. If you get an error, install Python 3.12 from
<https://www.python.org/downloads/windows/> (keep "py launcher" ticked), open a **new**
PowerShell window, and check again.

## 2. Open PowerShell in the tool folder

1. Extract the ZIP, for example into `Downloads`. You get a folder named `ciara-phase1-tool`.
2. Open that folder in File Explorer, click the address bar, type `powershell` and press Enter.
   A PowerShell window opens **inside the tool folder**. All commands below assume this.
3. Confirm the tool starts:

```powershell
py -3.12 tools\run_phase1_pipeline.py --help
```

## 3. Choose a local work folder (outside the tool folder)

Inputs, keys and results must live **outside** the tool folder and **outside** cloud-synced
folders (OneDrive, Dropbox, Google Drive, iCloud). The tool refuses to write results or keys in
those places. This guide uses `CIARA_local` in your user folder:

```powershell
$Work = "$HOME\CIARA_local"
New-Item -ItemType Directory -Force "$Work\demo", "$Work\keys", "$Work\output" | Out-Null
```

If you open a new PowerShell window later, run the `$Work = ...` line again first.

## 4. Check the installation with the synthetic demo (about 1 minute)

The demo uses a tiny **synthetic** capture. All of its traffic is invented, and every address
comes from ranges reserved for documentation. It uses a separate **demo key**, so your real
key is never involved.

```powershell
py -3.12 demo\make_synthetic_demo_pcap.py "$Work\demo\synthetic_demo_ciara.pcap"
py -3.12 tools\run_phase1_pipeline.py --pcap "$Work\demo\synthetic_demo_ciara.pcap" --out "$Work\demo\output" --key "$Work\demo\demo_key.hex" --create-key
```

The second command should print exactly these counts:

```text
Created a new anonymization key (pseudonyms will not match earlier runs).
frames read: 16  placed in flows: 15  excluded: 1
flows: 7  by protocol: {'TCP': 6, 'UDP': 1}  end reasons: {'END_OF_CAPTURE': 7}
groups: src_host 2, dst_host 2, host_pair 3
outputs (6 files, anonymized) written to the local output directory
```

Then confirm the result fingerprint and that no synthetic address appears in the CSV files:

```powershell
(Get-FileHash "$Work\demo\output\summary.json" -Algorithm SHA256).Hash
Select-String -Path "$Work\demo\output\*.csv" -SimpleMatch -Pattern "192.0.2.", "198.51.100.", "203.0.113."
```

- The hash must equal the `summary.json` value in `demo\EXPECTED_DEMO_RESULTS.md`.
- The `Select-String` command must print **nothing**.

If both checks pass, the installation works. `flows.csv` and the group files differ from
computer to computer because each demo key is random; that is expected.

## 5. Create your own key (once)

The key decides the coded identifiers. Your **first real run** creates it with `--create-key`.
The tool never overwrites an existing key: if the file is already there, it is reused. Keep this
key file private, back it up securely, and use the same file for every run whose results you
want to compare. Details: `DATA_PROTECTION.md`.

## 6. Run the tool on your own CIARA PCAP

Put your PCAP somewhere local (not in a synced folder), then edit the first line to point to it:

```powershell
$Pcap = "C:\path\to\your\capture.pcap"
py -3.12 tools\run_phase1_pipeline.py --pcap $Pcap --out "$Work\output\run1" --key "$Work\keys\anonymization_key.hex" --create-key
```

- The **first** run prints `Created a new anonymization key ...`. For later runs, **remove
  `--create-key`**. Then a mistyped key path fails with an error instead of silently creating a
  second key.
- Use a **new output folder** for each run (`run2`, `run3`, ...). Files from an earlier run in
  the same folder are not deleted.
- The console shows only counts. Processing is in memory; a 50,000-frame capture took about
  13 seconds on a laptop.

## 7. Where the results are and how to read them

Results are written to the `--out` folder, e.g. `$Work\output\run1`:

| File | Contents |
|---|---|
| `flows.csv` | One row per conversation (flow) with its measurements |
| `groups_src_host.csv` | One row per sending host |
| `groups_dst_host.csv` | One row per receiving host |
| `groups_host_pair.csv` | One row per pair of hosts |
| `summary.json` | Totals and distributions only (no identifiers, no codes) |
| `manifest.json` | Fingerprints of the input and outputs, the settings and the tool version |

Open the CSV files in Excel or any text editor. The rows contain **measurements and coded
identifiers** (`IP-…`, `PORT-…`), **not attack classifications**. Start with `summary.json`:
check that `frames_read` matches the number of packets in your capture, and look at
`packets_excluded` for anything the tool could not use. Column-by-column meanings are in
`OUTPUT_GUIDE.md`.

## 8. Troubleshooting

| Message or symptom | What to do |
|---|---|
| `py` is not recognized | Install Python 3.12 (§1) and open a new PowerShell window. If you installed Python without the launcher, try `python` instead of `py -3.12`. |
| `REFUSED: Pipeline output directory must be outside the repository.` (or `Anonymization key must be ...`) | "Repository" means the tool folder. Choose `--out` and `--key` paths outside it, e.g. under `$Work`. |
| `REFUSED: ... appears to be inside a cloud-synced folder.` | The output or key path is in OneDrive/Dropbox/Google Drive/iCloud. Use a local folder such as `$HOME\CIARA_local`. |
| `REFUSED: No key: pass --key or set CIARA_ANON_KEY.` | Add `--key "$Work\keys\anonymization_key.hex"` (with `--create-key` on the first run only). |
| `REFUSED: Anonymization key file is missing or unreadable.` | The key path is wrong or the file was removed. Check the path; do **not** create a new key if you need results comparable with earlier runs. |
| `REFUSED: Anonymization key file must hold exactly 64 hex characters (256 bits).` | The file is not a key made by this tool, or it was edited. Restore it from your backup. |
| `REFUSED: PCAPNG is not supported; convert with editcap -F pcap.` | Convert with Wireshark's `editcap`: `editcap -F pcap input.pcapng output.pcap`, then use `output.pcap`. |
| `REFUSED: Unsupported link type ...` | The capture is not Ethernet; the tool supports Ethernet PCAPs only. |
| `REFUSED: Unrecognised PCAP magic number.` / `Truncated ...` | The file is not a complete classic PCAP. Check the file and its size. |
| `REFUSED: Input PCAP file not found; check the --pcap path.` | Check the `$Pcap` path, including the file extension, and keep the quotes if it contains spaces. |
| `flows: 0` and everything excluded as `NO_INNER_IPV4` | The file is not CIARA telemetry (UDP port 5900 reports), e.g. an ordinary traffic capture. |
| Errors mentioning `$Work` or empty paths | Run the `$Work = "$HOME\CIARA_local"` line again in this window. |

Other options shown by `--help` (environment variables, `--evidence-dir`, `--write-raw`,
`--window-seconds`, timeouts) are not needed for this review. Please do **not** use
`--write-raw`: it writes files with real, uncoded identifiers.

---

Built from the team's repository at commit `6dc5df9`. The Phase I processing code is identical
to the Sprint 3 release `7d911dc`; the command-line tool additionally refuses a missing input
file. Questions: contact the FIU CIS 4951 CIARA capstone team.
