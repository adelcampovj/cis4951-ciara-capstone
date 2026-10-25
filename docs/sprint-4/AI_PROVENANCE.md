# Sprint 4 AI Provenance — Card #1164 Attack Pattern Research & Labeling Rules

1. **Tool used / purpose:** Claude Code (Anthropic, model Claude Opus 5.5) in the Claude desktop
   app, run by Antonio on 2026-10-25. It was used to:
   - inspect the Phase I feature schema (column lists from code);
   - search and read public technical sources;
   - draft the attack-pattern research, provisional rules, output format, dataset strategy and
     card plan in `docs/sprint-4/ATTACK_PATTERN_RESEARCH.md`.
   No code was written or changed, no tests were run, and no sponsor data was read. The only data
   figures used are sanitized aggregates already committed in `validation/results/sprint-3/`.

2. **What was produced:** `docs/sprint-4/ATTACK_PATTERN_RESEARCH.md` and this file. Everything in
   it is a design proposal. Thresholds are provisional v0 values. The JSON output example uses
   illustrative values only.

3. **What was verified, and how:**
   - **Feature availability:** column names and counts (76 flow, 42 group) were read from
     `FLOW_FEATURE_COLUMNS` / `GROUP_FEATURE_COLUMNS` in the committed code. Indicators the
     schema lacks (handshake state, no-SYN flows, per-direction group flags) are marked as
     "derived", not claimed to exist.
   - **Sources:** each reference was fetched or searched during this session (list in the
     research document).
     - Read directly in the source: RFC 4987 §2.2/§4; RFC 9293 §3.5.2; RFC 1122 §4.1.3.1; CISA
       TA14-017A amplification factors; the DISA STIG V-214529 values; the CIC-DDoS2019,
       CICIoT2023 and CAIDA dataset pages.
     - Checked through search-result abstracts only: Wang et al. 2002, Lakhina et al. 2005,
       Engelen et al. 2021, Lanvin et al. 2022.
     - The Juniper UDP flood default (1,000/s per destination) was confirmed through a search
       summary of the Junos command reference. The page itself was not opened.

4. **What the AI got wrong or could not verify (corrected in the document):**
   - **Unverified vendor default dropped:** the AI initially recalled a Juniper SYN-flood
     attack-threshold default of 200/s. No primary source confirmed it, and the Juniper
     statement page lists no defaults, so the figure is not used. Only the confirmed UDP default
     and the STIG-recommended values are cited, with their units caveat.
   - **Vendor claim rejected:** a vendor knowledge base states that ACK+PSH is "illegal" under
     the TCP RFC. That is incorrect, since PSH+ACK is normal for data segments. The ACK/PSH rule
     is grounded in RFC 9293 §3.5.2 instead, and vendor pages are listed as secondary.
   - **Backscatter paper not read in full:** the full text was unreadable in this environment
     (compressed PDF, no PDF renderer, and installing one was not approved). It is cited only for
     the backscatter concept. Its exact response-type table and criteria were **not** verified.
   - **Dataset facts left open:** the CIC-DDoS2019 page's text and table disagree on day and
     attack lists, which the document records instead of picking one. No published audit of
     CIC-DDoS2019 labels was found; label-noise warnings come from sibling CIC datasets.
     CICIoT2023's license and PCAP layout were not confirmed. CAIDA 2007 attack-vector
     descriptions differ across sources.
   - **Dr. Sahin's DDoS examples** were not available to the AI. The patterns follow the three
     attack types named in the request.

5. **Human decisions needed (not made by the AI):** threshold values; whether to use the
   telemetry-wrapper approach (A) or extend the pipeline (B); dataset use under each license;
   the final titles and scope of cards #1165–#1168; the questions to send to the Product Owners.
