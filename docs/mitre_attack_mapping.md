# MITRE ATT&CK Mapping Reference

Every confirmed finding produced by the SOC Threat Consultant pipeline is deterministically mapped to MITRE ATT&CK Tactics and Techniques (KPI target: **100% coverage**).

| Project Threat Category | MITRE Tactic | Technique ID | Technique Name | Primary Evidence Signals |
|---|---|---|---|---|
| **Nmap Port / Service Scan** | Reconnaissance / Discovery | `T1595` / `T1046` | Active Scanning / Network Service Discovery | High distinct destination port count, elevated `S0`/`REJ` TCP SYN ratio |
| **C2 Beaconing (HTTP/TLS)** | Command and Control | `T1071.001` | Application Layer Protocol: Web Protocols | Low inter-arrival CV (< 0.25), regular callback intervals with small jitter |
| **DGA Domains** | Command and Control | `T1568.002` | Dynamic Resolution: Domain Generation Algorithms | High Shannon entropy, anomalous consonant/digit ratios, high NXDOMAIN rate |
| **DNS Tunneling** | Command and Control | `T1071.004` | Application Layer Protocol: DNS | Long encoded subdomain labels (> 24 chars), elevated TXT/CNAME volume |
| **Data Exfiltration** | Exfiltration | `T1041` / `T1048` | Exfiltration Over C2 Channel / Alternative Protocol | High outbound byte volume, asymmetric `outbound_ratio > 0.85`, anomalous Z-score |
| **Web Shell Activity** | Persistence | `T1505.003` | Server Software Component: Web Shell | HTTP URIs containing `cmd=`, `exec=`, `shell.php`, or OS command strings |
| **SMB Lateral Discovery** | Discovery | `T1135` | Network Share Discovery | Repeated internal SMB (`445/tcp`) `IPC$` / share enumeration |
