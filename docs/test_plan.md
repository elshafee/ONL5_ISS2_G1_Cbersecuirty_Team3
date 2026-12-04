# Test Plan & KPI Verification

## 1. Test Strategy
Automated verification via `pytest` covering unit, integration, reliability, and KPI threshold tests:

| Test Area | Scope | Verification Target |
|---|---|---|
| **PCAP Reliability (`FR1`, NFR)** | Empty files, truncated headers, corrupted packets | Graceful handling without crashes; structured error logging |
| **Feature Extraction (`FR2`)** | Interval CV, jitter, outbound ratio, Shannon entropy | Exact mathematical output on deterministic synthetic flows |
| **Threat Detection (`FR3`–`FR6`)** | Nmap scan, C2 beaconing, DGA/DNS tunneling, exfiltration, web shell | All 5 malicious scenarios detected with explainable top features (`FR7`) |
| **KPI Thresholds (Section 1.5)** | Labeled benchmark dataset | Beaconing recall ≥ 85%, DGA F1 ≥ 90%, FPR < 10%, runtime < 5 min |
| **MITRE ATT&CK (`FR8`)** | All confirmed findings | 100% mapped to valid Tactics & Technique IDs |
| **Rule vs. ML (`FR12`)** | Suricata/Sigma vs. ML outputs | Precision, recall, F1, overlap & unique detections computed |
| **Ollama & Validation (`FR10`, `FR11`)** | Offline fallback, stored prompts, human sign-off | 100% of AI outputs tagged `PENDING_HUMAN_VALIDATION`; accuracy calculated |
| **Exports (`FR9`, `FR13`)** | CSV/JSON IOCs, Markdown/JSON report | Valid schemas, expected columns, non-empty evidence |
