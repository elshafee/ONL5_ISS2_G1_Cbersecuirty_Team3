# User Manual & Execution Guide

## 1. Installation (Linux / macOS / VM)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Optional external tools (for live Zeek/Suricata/Ollama integration inside your isolated lab VM):
- **Zeek** & **Suricata** (if present in `PATH`, the pipeline invokes them automatically; otherwise it uses the built-in Python PCAP & rule engine).
- **Ollama** running locally on `http://localhost:11434` (e.g., `ollama pull llama3.2:3b`).

## 2. Quickstart Commands
Generate synthetic baseline + 5 attack scenario PCAPs (`pcaps/samples/`):
```bash
soc-consultant generate-samples --out-dir pcaps/samples
```

Run the full SOC + ML Threat Consultant pipeline on a PCAP file:
```bash
soc-consultant analyze --pcap pcaps/samples/mixed_soc_scenarios.pcap --out-dir reports/sample_run
```

Run benchmark evaluation against labeled ground-truth scenarios (checks KPIs & Rule-vs-ML comparison):
```bash
soc-consultant benchmark --samples-dir pcaps/samples --out-dir reports/benchmark
```

Validate AI-generated summaries interactively or via CLI flags:
```bash
soc-consultant validate --report reports/sample_run/threat_report.json --status approved --analyst "Ahmad Elshafee"
```

Launch the optional Streamlit SOC Dashboard:
```bash
streamlit run src/soc_threat_consultant/presentation/dashboard.py
```
