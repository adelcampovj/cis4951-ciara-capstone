# Sprint 4 — Attack Pattern Research & Labeling Rules (card #1164)

Status: **research and design only.** No labeling engine is implemented, the validated Phase I
pipeline is unchanged, and no label in this document is ground truth. Thresholds are
**provisional v0 values** to be calibrated on independently labeled data (§6). This document is
sanitized: it uses only aggregates already published in `validation/results/sprint-3/`.

Scope (priority from Dr. Sahin): **TCP SYN flood, UDP flood, TCP ACK/PSH flood.** The specific
examples Dr. Sahin shared were not available to the AI; the patterns below follow those three
named attack types and the cited references.

## 1. What our Phase I features can and cannot measure

Labeling units should be **victim-centric groups**: `dst_host` per time window, with
`src_host` groups used for false-positive checks. The rules read group features (#778) and
a few **rule features** derived in memory from the group's flow rows (#746). Deriving them is
part of the labeling layer, not a pipeline change.

| Indicator | Source today | Notes |
|---|---|---|
| SYN-only, SYN-ACK, RST, FIN counts | group `tcp_syn_only_total`, `tcp_syn_ack_total`, `tcp_rst_total`, `tcp_fin_total` | Group totals are not split by direction |
| Per-direction SYN/ACK/FIN/RST/PSH | flow `tcp_{syn,ack,fin,rst,psh}_{fwd,bwd}` | Lets the labeling layer compute handshake state and victim RSTs |
| Handshake completed / half-open | **derived** from flow rows: SYN fwd, SYN-ACK bwd, then ACK fwd | Not a Phase I column |
| Flows with no SYN; ACK/PSH-only flows | **derived** from flow `tcp_syn_total`, `tcp_ack_total`, `tcp_psh_total` | Not a group column |
| Volume and rate | group `flows`, `packets_total`, `bytes_ip_declared_total`; window length | Use count ÷ window length; group `packets_per_s` is empty for 1-flow groups |
| Source diversity | `unique_src_ips`, `unique_src_ports`, `entropy_src_ips_bits`, `entropy_src_ports_bits` | Spoofed floods show high source diversity (Lakhina et al. 2005) |
| Target concentration | `unique_dst_ports`, `unique_dst_endpoints`, `entropy_dst_ports_bits` | Separates floods (few ports) from scans (many ports) |
| Unanswered traffic | `flows_without_bwd_packets`, `single_packet_flows` | **Weak here:** 13,166 of 15,453 sample flows have no backward packet |
| Packet size | flow `pkt_len_*` (declared IPv4 length) | Probably includes 36 INT bytes (Sprint 3 §2.1) |
| Reflection source ports (DNS, NTP, …) | raw `src_port` (local only) or `*_port_class` | Rules must run where raw ports exist (in memory, locally) |
| Repeated reports | `reports_repeated` | Inflates counts until a dedup policy exists |

**Not measurable today:** ICMP inside the inner packet (the decoder exposes protocol only),
so ICMP Port Unreachable replies to a UDP flood (RFC 1122 §4.1.3.1) cannot be counted;
payload size (TCP data offset > 20 is unexplained); application content; link capacity;
the telemetry sampling rate.

**Data properties that constrain every rule** (sanitized Sprint 3 aggregates):

- The sample spans **≈1.0 s**, so every flow is truncated and windows longer than 1 s are meaningless.
- **14,006 / 15,453** flows start mid-conversation (`FIRST_SEEN`). "No SYN seen" is the normal case.
- **13,166 / 15,453** flows have no backward packet. Unidirectional traffic is normal here,
  maybe because of routing asymmetry or reporting placement (open PO question).
- Reports may not equal packets (sampling/report semantics unknown), so packet-rate thresholds
  from the literature or vendors may not transfer to report rates.

## 2. Attack patterns

### 2.1 TCP SYN flood

**Mechanism.** The attacker sends SYNs, often with spoofed sources, that never complete the
handshake. This fills the victim's backlog of half-open connections (RFC 4987 §2.2).
Observers see SYNs without a handshake-completing ACK, SYN-ACKs that get no reply (some stacks
retransmit them, RFC 4987 §4), and sometimes RSTs from real hosts whose addresses were spoofed
(§2.2). A single source address is easier to identify and filter (§2.2).

**Detection literature.** SYN–FIN/RST pairing with CUSUM change detection (Wang, Zhang & Shin,
INFOCOM 2002). Entropy shifts: a DoS concentrates destination addresses on one victim
(Lakhina, Crovella & Diot, SIGCOMM 2005).

| # | Indicator (unit: `dst_host`, window W) | v0 threshold | Role |
|---|---|---|---|
| S1 | SYN-only reports per second | ≥ `T_SYN` = 1,000 /s | Volume |
| S2 | Half-open ratio: SYN flows with no completed handshake ÷ SYN flows | ≥ 0.9 | Handshake failure |
| S3 | Destination port concentration: `unique_dst_ports` | ≤ 5 | Flood, not scan |
| S4 | Source diversity: `unique_src_ips` ≥ 20, or high `entropy_src_ports_bits` | sub-type | Distributed/spoofed vs single source |
| S5 | Small packets: median declared length | ≤ 120 B (SYN 40–60 B + 36 INT + options) | Corroboration |

Classification: S1 + S2 + S3 → `ATTACK: TCP_SYN_FLOOD`, sub-type from S4.

**Likely false positives.**
- **Flash crowd:** many real clients complete their handshakes, which fails S2.
- **Port scan:** one source probing many ports, which fails S3. This is the Sprint 1
  `TCP_SCAN_LIKE` pattern, to be reported as an alternative explanation.
- **Backscatter:** the observed host is a victim answering spoofed SYNs elsewhere. The sample
  has 329 flows that start with a SYN-ACK. See §2.4.
- **Capture cut:** SYNs at the end of a 1 s window whose handshakes complete after the capture.
- **Partial visibility:** SYN-ACKs taking a path the reporting switch does not see make
  handshakes look half-open. In that case require S1 plus source diversity, or abstain.

### 2.2 UDP flood (direct and reflection/amplification)

**Mechanism.** High-rate UDP to a victim, to random or fixed ports. A closed port should
trigger ICMP Port Unreachable (RFC 1122 §4.1.3.1), which adds victim load, but we cannot see it.
In **reflection/amplification** floods, attackers spoof the victim's address toward open UDP
services, whose larger responses converge on the victim. CISA lists bandwidth amplification
factors such as NTP 556.9, DNS 28–54, CLDAP 56–70 and Memcached 10,000–51,000 (CISA TA14-017A,
rev. 2019-12-18). CISA's indicators include abnormally large responses to one address and
unusual bytes-per-packet or packets-per-second.

| # | Indicator (unit: `dst_host`, window W) | v0 threshold | Role |
|---|---|---|---|
| U1 | UDP reports per second | ≥ `T_UDP` = 1,000 /s | Volume (Juniper default UDP flood screen: 1,000 packets/s to one destination) |
| U2 | UDP share of the group's flows | ≥ 0.9 | Protocol focus |
| U3a | Random-port flood: high `entropy_dst_ports_bits` with many destination ports | sub-type | Direct flood |
| U3b | Reflection: most flows from well-known amplifier source ports (raw ports, local), large declared sizes | sub-type | Amplification (CISA TA14-017A) |
| U4 | Source diversity: `unique_src_ips` ≥ 20 | corroboration | Distributed |

Classification: U1 + U2 + (U3a or U3b) → `ATTACK: UDP_FLOOD` with a sub-type. Without U3 →
`INSUFFICIENT_EVIDENCE`.

**Likely false positives.** Busy DNS resolvers and NTP servers, which are legitimately high-rate
on well-known ports. QUIC/HTTP-3 (UDP 443), video, VoIP and gaming, which are bidirectional
when both directions are visible. Multicast or monitoring traffic. In this data,
unidirectionality alone cannot discriminate (§1).

### 2.3 TCP ACK / PSH-ACK flood

**Mechanism.** A high rate of ACK or PSH+ACK segments that belong to no connection. They load
stateful devices (firewalls, load balancers) and the victim's TCP stack. A host with no matching
connection answers any segment except a RST with a reset (RFC 9293 §3.5.2), so victim RSTs are
the expected corroboration. Vendor knowledge bases describe the same out-of-state pattern
(Mazebolt; Azion; secondary sources). PSH+ACK itself is the normal flag pattern for data
segments, so the flags alone prove nothing.

| # | Indicator (unit: `dst_host`, window W) | v0 threshold | Role |
|---|---|---|---|
| A1 | ACK or PSH+ACK reports per second in flows with no SYN | ≥ `T_ACK` = 1,000 /s | Volume |
| A2 | Out-of-state shape: share of those flows that are single-packet with distinct source endpoints | ≥ 0.9 | Not established traffic |
| A3 | Victim RSTs: `tcp_rst_bwd` on those flows ÷ flows | ≥ 0.5 when the backward path is visible | Corroboration (RFC 9293 §3.5.2) |
| A4 | Source diversity: `unique_src_ports` ≥ 100 or `unique_src_ips` ≥ 20 | corroboration | Distributed/randomized |

Classification: A1 + A2 + (A3 or A4) → `ATTACK: TCP_ACK_PSH_FLOOD`. A1 + A2 alone →
`INSUFFICIENT_EVIDENCE`.

**Likely false positives.** This is the **highest-risk rule in this data**. In a 1 s capture
nearly every established connection appears with no SYN, many as single packets. Bulk
transfers and long-lived sessions mid-flow can look the same. Asymmetric visibility hides the
victim's RSTs. Repeated reports inflate rates.

### 2.4 False-positive check: backscatter

Spoofed attacks make victims answer addresses that never sent anything. For example, SYN-ACK
or RST replies go to random hosts. Backscatter analysis infers remote DoS attacks from these
replies (Moore, Voelker & Savage, USENIX Security 2001; extended in ACM TOCS 2006). For a
`src_host` group with many flows that **start** with a SYN-ACK or RST, toward many distinct
destinations, the labeler should record "possible backscatter: the source may be a DoS victim
elsewhere" and must not label the receivers as attackers.

## 3. Thresholds: provenance and calibration

| Threshold | v0 | Basis | Confidence |
|---|---|---|---|
| `T_UDP` | 1,000 /s per destination | Juniper SRX `udp flood threshold` default: 1,000 packets/s to one destination IP (Junos command reference) | Vendor default for a protected zone, in **packets**, not telemetry reports |
| `T_SYN`, `T_ACK` | 1,000 /s per destination | Same order of magnitude as the DISA STIG Juniper SRX settings (`syn-flood attack-threshold 1100`, `alarm-threshold 1000`, `udp flood threshold 5000`; units not stated on the STIG page) | Heuristic. A commonly quoted Juniper SYN default could **not** be verified and is not used |
| Ratios (0.9 / 0.5) | — | Engineering choice from the mechanisms above | Heuristic; calibrate |
| Diversity (20 sources, 100 ports) | — | Engineering choice | Heuristic; calibrate |
| Port concentration (≤ 5) | — | Separates floods from scans (Lakhina et al. 2005; Sprint 1 rule) | Heuristic; calibrate |

**Calibration rules.**
1. Thresholds live in a versioned rule file, and every output records the rule-set version and hash.
2. Calibrate only on independently labeled public data (§5), and evaluate on a different
   dataset or day than the one used for calibration.
3. **Never tune on the sponsor sample**: it has no ground truth.
4. Rate thresholds take a `report_sampling_factor` (default 1) until the POs explain report
   semantics.
5. On the sponsor sample, no `dst_host` group exceeds 343 flows in its ≈1 s window
   (Sprint 3 summary), so the v0 volume thresholds are not expected to fire there. That is a
   property of the thresholds, not evidence that there is no attack.

## 4. Proposed output format

One record per labeling unit (`dst_host` × window). Units with no rule preconditions met are
`NOT_FLAGGED`, which is deliberately **not** "benign". Sanitized form (pseudonymized key,
relative times). **All values below are illustrative, not taken from any data:**

```json
{
  "unit": {"group_by": "dst_host", "group_key": "IP-3f2a9c41d0be", "window_index": 0,
           "window_start_rel_ns": 0, "window_s": 1.0, "window_coverage": 1.0},
  "classification": "ATTACK",
  "attack_types": ["TCP_SYN_FLOOD"],
  "sub_types": ["DISTRIBUTED_SOURCES"],
  "strength": "STRONG",
  "evidence": [
    {"indicator": "S1_syn_only_rate", "value": 4210.0, "threshold": ">= 1000", "met": true},
    {"indicator": "S2_half_open_ratio", "value": 0.97, "threshold": ">= 0.9", "met": true},
    {"indicator": "S3_unique_dst_ports", "value": 1, "threshold": "<= 5", "met": true},
    {"indicator": "S4_unique_src_ips", "value": 812, "threshold": ">= 20", "met": true}
  ],
  "false_positive_checks": [
    {"check": "flash_crowd_completed_handshakes", "result": "not_supported"},
    {"check": "port_scan_pattern", "result": "not_supported"},
    {"check": "backscatter", "result": "not_applicable"}
  ],
  "data_quality": {"reports_repeated": 12, "partial_window": false, "sampling_factor": 1},
  "alternative_explanations": [],
  "rule_set": {"version": "0.1.0", "sha256": "…"},
  "label_source": "HEURISTIC_RULES_NOT_GROUND_TRUTH"
}
```

| `classification` | Meaning |
|---|---|
| `ATTACK` | All required indicators of at least one rule met, with sufficient evidence, and no false-positive check explains them |
| `LIKELY_FALSE_POSITIVE` | Attack-like indicators met, but a false-positive check supports a benign or alternative explanation (completed handshakes, scan, backscatter, known service pattern) |
| `INSUFFICIENT_EVIDENCE` | Some indicators met, but data cannot decide (partial window, missing direction, below evidence floor, unknown sampling) |
| `NOT_FLAGGED` | No rule's preconditions met. Not a claim of benign traffic |

`strength` (`STRONG` / `WEAK`) is rule-based, not a probability. Several attack types may
apply to one unit. Raw-identifier versions stay local, as in Sprint 3.

## 5. Labeled data for Sprint 4 testing

**Principle:** evaluation labels must come from outside our rules. Labels produced by our own
rules are outputs, never ground truth.

| Tier | Source | Contents relevant to us | Labels | Use | Caveats |
|---|---|---|---|---|---|
| 0 | **Synthetic CIARA fixtures** (ours, `tests/`) | SYN flood (spoofed / single source), UDP random-port and reflection, ACK/PSH flood with and without RSTs; false-positive scenarios: flash crowd, scan, backscatter, mid-flow established traffic, DNS server; near-threshold cases | Scenario definitions, written **before** the rules run | Unit tests of rule logic (#1166) | Proves the logic only; never reported as detection accuracy |
| 1 | **CICIoT2023** (UNB CIC; Neto et al., *Sensors* 2023) | DDoS: SYN flood, UDP flood, **PSHACK flood**, ACK fragmentation, RSTFIN flood, TCP/ICMP/HTTP floods; 105-device IoT testbed | Per attack type; PCAP + CSV | Main evaluation, the only source found with PSH-ACK floods (#1167) | IoT lab testbed; no license on the dataset page (check before use); PCAP split per attack not verified |
| 1 | **CIC-DDoS2019** (Sharafaldin et al., ICCST 2019) | SYN, UDP, UDP-Lag, and reflection via DNS, LDAP, MSSQL, NetBIOS, NTP, SNMP, SSDP, TFTP; attack time windows published | Flows by timestamp, IPs, ports, protocol; PCAP + CICFlowMeter CSV | Second evaluation set, held out from calibration | Redistribution allowed with citation. The dataset page's text and table disagree on day and attack lists. Label errors are documented in sibling CIC datasets (Engelen et al. 2021; Lanvin et al. 2022), so re-derive labels from time windows + IPs on **our** flows and spot-check |
| 2 | **CAIDA DDoS Attack 2007** | ≈1 h of anonymized attack traffic to one victim plus its responses (CryptoPAn); payloads removed | Attack-only | Optional positive-only sanity check (detection, not false-positive rate) | Request form + acceptable-use agreement; non-attack traffic removed; attack-vector descriptions in the literature differ, so verify after receipt |
| 3 | **Sponsor ground truth** (POs) | — | Pending (Sprint 2 Q8) | The only valid accuracy evidence on CIARA data | Until provided, sponsor results are label distributions only |

**Format gap.** Public datasets are plain Ethernet PCAPs, while our validated pipeline expects
CIARA telemetry reports. Options:

- **(A, recommended)** A test/tool-only **telemetry wrapper** that wraps each public packet in a
  synthetic CIARA report (as `tests/ciara_synthetic.py` already does), so the unchanged pipeline
  processes it.
- **(B)** A plain-Ethernet input mode for flow building. That would change the validated
  pipeline and needs approval.

Either way, public data shows rule behavior on **packet** streams; transfer to telemetry
**report** streams depends on report semantics (§1).

Public PCAPs are large and stay outside Git and synced folders; `.gitignore` already covers
`*.pcap`.

## 6. Implementation plan for cards #1165–#1168 (proposed; align titles with the board)

| Card | Deliverable | Key points | Done when |
|---|---|---|---|
| **#1165** Labeling engine & output schema | New `src/ciara/labeling.py` + versioned `config/labeling_rules_v0.json` + `tools/run_labeling.py` | Reuses Phase I functions in memory (no edits to validated modules); derives rule features from flow rows; implements S/U/A rules, the backscatter and scan false-positive checks, the four classes and evidence records; sanitized output through the existing anonymization and leak scan; raw output local and opt-in | Schema, config hash in the manifest, and fail-closed sanitization are tested |
| **#1166** Synthetic attack and false-positive fixtures + rule tests | Fixture builders in `tests/`, about 15 scenarios | Scenario labels written before the rules; threshold-edge cases; each false-positive scenario must not be `ATTACK` | All scenarios pass; coverage of every rule branch |
| **#1167** Public-data evaluation | Wrapper tool (option A), CICIoT2023 + CIC-DDoS2019 subsets, label mapping, metrics | Calibrate on one source, evaluate on the other; per-window confusion matrix, precision/recall/FPR, abstention rate; threshold sensitivity sweep; label-noise notes | Sanitized evaluation report with dataset hashes and citations |
| **#1168** Sponsor-sample run + PO review | Local run on the CIARA sample; sanitized label distribution + per-rule trigger counts | No accuracy claims; PO question list (§7); provenance | Evidence reviewed with the team before the portal |

## 7. Unresolved questions (for the Product Owners)

1. **Ground truth:** will it be provided, and keyed how (time, 5-tuple, host, episode)? (Sprint 2 Q8)
2. **Report semantics:** does each telemetry report correspond to one packet, or are reports
   sampled or event-triggered (report flag question, Sprint 2 Q1)? This decides whether
   packet-rate thresholds apply.
3. **Visibility:** do reporting switches see both directions? 85% of sample flows have no
   backward packet.
4. **INT bytes** in the declared inner length (Sprint 2 Q5), which affects the size indicators.
5. **Expected attack types**, protected services and normal per-host rates in the CIARA
   environment, for calibration.
6. **Longer captures:** the 1 s sample cannot support time windows or onset detection.
7. **Repeated reports:** dedup policy.
8. **Dr. Sahin's DDoS examples:** their exact parameters (rates, durations, tools) would let
   #1166 fixtures mirror them.

## 8. Recommendations

1. Build #1165 to read **victim-centric 1 s windows** and to abstain (`INSUFFICIENT_EVIDENCE`)
   rather than guess. This matters most for ACK/PSH floods in short captures.
2. Treat all thresholds as configuration. Calibrate on CICIoT2023 and hold out CIC-DDoS2019.
   Report abstention separately from errors.
3. Use the wrapper approach (A) so the validated pipeline stays untouched.
4. Send the §7 questions to the POs now; answers 2 and 3 decide whether volume thresholds
   are meaningful on CIARA data.
5. Keep `label_source = HEURISTIC_RULES_NOT_GROUND_TRUTH` on every output until sponsor
   ground truth exists.

## References (each checked on 2026-10-25 unless marked)

- RFC 4987, *TCP SYN Flooding Attacks and Common Mitigations* (2007), §2.2, §4. <https://www.rfc-editor.org/rfc/rfc4987>
- RFC 9293, *Transmission Control Protocol (TCP)* (2022), §3.5.2 Reset Generation. <https://www.rfc-editor.org/rfc/rfc9293>
- RFC 1122, *Requirements for Internet Hosts — Communication Layers* (1989), §4.1.3.1. <https://www.rfc-editor.org/rfc/rfc1122>
- CISA Alert TA14-017A, *UDP-Based Amplification Attacks* (rev. 2019-12-18). <https://www.cisa.gov/news-events/alerts/2014/01/17/udp-based-amplification-attacks>
- H. Wang, D. Zhang, K. G. Shin, "Detecting SYN Flooding Attacks," IEEE INFOCOM 2002. <https://rtcl.eecs.umich.edu/rtclweb/assets/publications/2002/wang2002detecting.pdf>
- A. Lakhina, M. Crovella, C. Diot, "Mining Anomalies Using Traffic Feature Distributions," ACM SIGCOMM 2005. <https://cs-web.bu.edu/fac/crovella/paper-archive/sigc05-mining-anomalies.pdf>
- D. Moore, G. M. Voelker, S. Savage, "Inferring Internet Denial-of-Service Activity," USENIX Security 2001; extended in ACM TOCS 2006. <https://usenix.org/conference/10th-usenix-security-symposium/inferring-internet-denial-service-activity> (bibliographic details checked; the full text could not be read in this session)
- Juniper Networks, Junos command reference, `flood` (UDP flood threshold, default 1,000/s per destination). <https://juniper.net/documentation/software/junos-es/junos-es93/junos-es-swcmdref/flood.html>; *Screen Options for Attack Detection and Prevention*. <https://www.juniper.net/documentation/us/en/software/junos/denial-of-service/topics/topic-map/security-introduction-to-adp.html>
- DISA STIG, Juniper SRX Services Gateway ALG, finding V-214529 (screen values). <https://www.stigviewer.com/stigs/juniper_srx_services_gateway_alg/2024-12-19/finding/V-214529>
- CIC-DDoS2019, UNB CIC; I. Sharafaldin, A. H. Lashkari, S. Hakak, A. A. Ghorbani, ICCST 2019. <https://www.unb.ca/cic/datasets/ddos-2019.html>
- CICIoT2023, UNB CIC; E. C. P. Neto et al., *Sensors* 23(13), 2023. <https://www.unb.ca/cic/datasets/iotdataset-2023.html>, <https://www.ncbi.nlm.nih.gov/pmc/articles/PMC10346235/>
- CAIDA, *DDoS Attack 2007* dataset. <https://www.caida.org/catalog/datasets/ddos-20070804_dataset/>
- G. Engelen, V. Rimmer, W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study," IEEE SPW 2021. <https://lirias.kuleuven.be/retrieve/713070>
- M. Lanvin et al., "Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes," CRiSIS 2022. <https://hal.archives-ouvertes.fr/hal-03775466>
- Secondary (vendor): Mazebolt KB, *ACK-PSH Flood* <https://kb.mazebolt.com/knowledgebase/ack-psh-flood/>; Azion, *What is a TCP ACK/PSH flood* <https://www.azion.com/en/learning/ddos/what-is-tcp-ack-psh-flood-attack/>. Used only to describe the pattern; their claim that ACK+PSH is "illegal" under the TCP RFC is not accepted.
