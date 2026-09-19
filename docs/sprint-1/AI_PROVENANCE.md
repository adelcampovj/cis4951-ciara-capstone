# Sprint 1 AI Provenance

1. **Tool used / purpose:** ChatGPT was used to help structure Sprint 1 documentation and to draft the first walking-skeleton parser and controlled test-PCAP generator.
2. **What output was kept:** The overall PCAP-to-features-to-label structure, the synthetic test fixture, the initial parser implementation, and the simple scan-like rule after review and testing.
3. **What was checked / how:** The generator and parser were executed locally; the output was checked for packet count, flow count, TCP flag counts, unique destination-port behavior, label, and supporting evidence. The controlled fixture has known contents, so the expected values can be compared directly with parser output.
4. **What AI got wrong / what was changed:** Early planning assumed the primary benchmark would need to be public. Product Owner clarification showed that CIARA will provide anonymized ground truth after the parser stage, so the plan was changed. Any implementation issues found during local testing should be added here rather than claiming the AI output was correct without verification.
