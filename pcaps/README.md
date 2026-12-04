# PCAP Datasets & Lab Capture Guide

> **Security & Ethics Policy (Risk R8):** All PCAP files must be analyzed **offline inside an isolated lab VM**. Never execute live malware outside an isolated sandbox, and never scan external systems—run Nmap only against authorized lab hosts.

## Public Reference Datasets
1. **Malware-Traffic-Analysis.net** — Real-world malware infection PCAPs (C2 traffic, exploit kits, HTTP callbacks).
2. **CTU-13** — Labeled botnet traffic dataset (C2 beaconing, port scanning, exfiltration).
3. **CICIDS2017** — Labeled benign and attack traffic (scanning, infiltration, web attacks).
4. **Tranco Top List & Public DGA Lists** — Benign vs. algorithmically generated domains for training `DGADetector`.

## Synthetic Lab Samples (`pcaps/samples/`)
Generated deterministically via `soc-consultant generate-samples` for offline CI verification and reproducible demonstrations covering:
- **Benign baseline** across HTTP, DNS, SMB, TLS, SSH, and RDP
- **Nmap port & service scan** (TCP SYN sweep across multiple ports)
- **C2 beaconing** (periodic HTTP callbacks with controlled jitter)
- **DGA & DNS tunneling** (high-entropy domain names & encoded long DNS labels)
- **Data exfiltration** (anomalous outbound byte volume & session asymmetry)
- **Web shell traffic** (suspicious HTTP POST/GET command execution URIs)
