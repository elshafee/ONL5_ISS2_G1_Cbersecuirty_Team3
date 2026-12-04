# Network Traffic Analysis & C2/Exfiltration Detection for SOC, with an ML Threat Consultant

**DEPI Graduation Project — Cybersecurity Track**  
**Team:** `ONL5_ISS2_G1_Cbersecuirty_Team3`  
**Members:** Ahmad K. Elshafee (Team Lead & Project Manager), Mohamed Abu daif (Network Capture & Protocol Analyst), Esraa & Ziad Elmalhy (Threat Detection Analysts), Ahmad Elshafee (ML & AI Engineer)

---

## Overview
Security Operations Centers (SOCs) face thousands of alerts daily. This project implements a **Clean Architecture** offline network traffic analysis pipeline combining **Wireshark/Zeek/Suricata** telemetry and signature/Sigma rules with an explainable **ML Threat Consultant** (`scikit-learn` + `SHAP`) and a strictly offline **Local LLM Triage Assistant** (`Ollama`) governed by mandatory **human-in-the-loop validation**.

---

## Architecture & Design Diagrams

The codebase follows **Clean Architecture (Ports & Adapters)** under `src/soc_threat_consultant/`:

```text
src/soc_threat_consultant/
├── domain/          # Pure entities, enums, network utils & port interfaces
├── application/     # Pipeline orchestration, MITRE mapper, ML/Rule evaluator, validation
├── infrastructure/  # PCAP/Zeek/Suricata adapters, feature extractor, ML+SHAP, Ollama, exporters
└── presentation/    # CLI (soc-consultant) & optional Streamlit dashboard
```

### System Analysis & Design Deliverables (`docs/diagrams/`)
- [System Architecture](docs/diagrams/system_architecture.png) ([Mermaid source](docs/diagrams/system_architecture.mmd))
- [DFD Level 0 & Level 1](docs/diagrams/dfd_level0_level1.png) ([Mermaid source](docs/diagrams/dfd_level0_level1.mmd))
- [Sequence Diagram](docs/diagrams/sequence_diagram.png) ([Mermaid source](docs/diagrams/sequence_diagram.mmd))
- [Activity Diagram](docs/diagrams/activity_diagram.png) ([Mermaid source](docs/diagrams/activity_diagram.mmd))
- [Class Diagram](docs/diagrams/class_diagram.png) ([Mermaid source](docs/diagrams/class_diagram.mmd))
- [Project Gantt Chart](docs/diagrams/gantt_chart.png) ([Mermaid source](docs/diagrams/gantt_chart.mmd))
- [DEPI Project Infographic (2560×1440)](docs/infographic/DEPI_Cybersecurity_Infographic.png)

---

## Core Capabilities (`FR1`–`FR14`)
1. **Protocol Baseline & Ingestion (`FR1`):** Pure-Python PCAP parser + automatic Zeek CLI log ingestion covering `HTTP`, `DNS`, `SMB`, `TLS`, `SSH`, and `RDP`, with resilient handling for empty or malformed PCAPs.
2. **Feature Engineering (`FR2`):** Connection interval regularity (`cv_interval`, `mad_interval`), payload/outbound asymmetry ratios, port counts, and DNS lexical/Shannon entropy features.
3. **Explainable ML Threat Consultant (`FR3`–`FR5`, `FR7`):**
   - **C2 Beaconing Detector** (interval statistics + RandomForest + SHAP)
   - **DGA & DNS Tunneling Detector** (RandomForest lexical classifier + SHAP)
   - **Exfiltration Anomaly Detector** (IsolationForest + outbound Z-score attribution)
4. **Rule-Based Detection (`FR6`):** Suricata (`rules/suricata/soc_detections.rules`) and Sigma (`rules/sigma/sigma_rules.yml`) detections covering Nmap scans, C2 URIs, DGA/DNS tunneling, exfiltration, web shells, and SMB `IPC$` discovery.
5. **100% MITRE ATT&CK Mapping (`FR8`):** Maps every finding across Reconnaissance, Discovery, Persistence, Command & Control, and Exfiltration.
6. **Rule vs. ML Comparison & IOC Export (`FR9`, `FR12`, `FR13`):** Exports `iocs.csv`, `iocs.json`, `threat_report.json`, and `threat_report.md`.
7. **Local Ollama AI Triage + Human Validation (`FR10`, `FR11`):** Enforces localhost-only Ollama inference with offline template fallback; every summary is marked `PENDING_HUMAN_VALIDATION` until signed off by an analyst.

---

## Quickstart & Reproducibility

### 1. Setup Environment
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### 2. Generate Sample PCAPs & Run Benchmark
```bash
soc-consultant generate-samples --out-dir pcaps/samples
soc-consultant benchmark --samples-dir pcaps/samples --out-dir reports/sample_run
```

### 3. Analyze Any PCAP or Zeek Log Directory
```bash
soc-consultant analyze --pcap pcaps/samples/mixed_soc_scenarios.pcap --out-dir reports/latest
```

### 4. Record Human Validation of AI Summaries
```bash
soc-consultant validate --report reports/latest/threat_report.json --status approved --analyst "Ahmad Elshafee"
```

### 5. Launch Optional Streamlit Dashboard (`FR14`)
```bash
streamlit run src/soc_threat_consultant/presentation/dashboard.py
```

### 6. Run Automated Test Suite
```bash
pytest -v
```

---

## Repository Structure
- `docs/` — Planning & requirements PDF, architecture guide, protocol map & Wireshark cheat sheet, MITRE ATT&CK reference, AI prompt library, test plan, user manual, diagrams, and DEPI infographic.
- `pcaps/` — Dataset guide and synthetic sample PCAPs (`pcaps/samples/`).
- `rules/` — Suricata (`.rules`) and Sigma (`.yml`) detection rules.
- `src/soc_threat_consultant/` — Clean Architecture Python package.
- `tests/` — Automated unit, KPI, reliability, and end-to-end integration tests.
- `reports/` — Generated SOC threat detection reports and IOC exports.

> **Safety & Ethics Notice:** Analyze PCAP files strictly offline inside an isolated lab VM. Never run live malware outside an isolated sandbox or scan unauthorized external hosts.
