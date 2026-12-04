# SOC Threat Detection Report (`7d8cf289`)
- **Generated (UTC):** 2026-12-04T21:34:16.055518+00:00
- **Input Source:** `pcaps/samples/mixed_soc_scenarios.pcap`
- **Pipeline Runtime:** 0.262s
- **Total Findings:** 14 | **Extracted IOCs:** 12

## 1. Executive Summary & Protocol Baseline
| Protocol | Packet / Flow Count |
|---|---|
| DNS | 7 |
| HTTP | 19 |
| RDP | 1 |
| SMB | 2 |
| SSH | 2 |
| TCP | 33 |
| TLS | 1 |

## 2. ML Threat Consultant vs. Rule-Based Detection Comparison
- **ML Findings:** 7
- **Rule Findings (Suricata/Sigma):** 7
- **Overlapping Categories:** c2_beaconing, data_exfiltration, dga_domain, dns_tunneling
- **ML-Only Categories:** None
- **Rule-Only Categories:** nmap_scan, smb_discovery, web_shell

## 3. Detailed Findings & MITRE ATT&CK Mapping
### [CRITICAL] ML Threat Consultant: C2 Beaconing Detected (10.0.10.20 -> 10.0.10.2) — Risk Score: `100.0/100`
- **Source:** `ml_beaconing` | **MITRE ATT&CK:** T1071.001 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.20` -> `10.0.10.2` | **Protocol:** `DNS`
- **Explainability (Top Features):** `mad_interval=0.3956` (SHAP/contrib `+0.203`); `cv_interval=0.1573` (SHAP/contrib `+0.182`); `size_cv=0.061` (SHAP/contrib `+0.179`); `callback_count=5.0` (SHAP/contrib `-0.013`)

### [CRITICAL] ML Threat Consultant: C2 Beaconing Detected (10.0.10.42 -> 198.51.100.77) — Risk Score: `100.0/100`
- **Source:** `ml_beaconing` | **MITRE ATT&CK:** T1071.001 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `198.51.100.77` | **Protocol:** `HTTP`
- **Explainability (Top Features):** `mad_interval=0.1951` (SHAP/contrib `+0.203`); `cv_interval=0.0268` (SHAP/contrib `+0.182`); `size_cv=0.0` (SHAP/contrib `+0.179`); `callback_count=12.0` (SHAP/contrib `-0.013`)

### [CRITICAL] ML Threat Consultant: C2 Beaconing Detected (10.0.10.42 -> 203.0.113.88) — Risk Score: `100.0/100`
- **Source:** `ml_beaconing` | **MITRE ATT&CK:** T1071.001 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `203.0.113.88` | **Protocol:** `TCP`
- **Explainability (Top Features):** `mad_interval=0.0` (SHAP/contrib `+0.203`); `cv_interval=0.0` (SHAP/contrib `+0.182`); `size_cv=0.0` (SHAP/contrib `+0.179`); `callback_count=12.0` (SHAP/contrib `-0.013`)

### [CRITICAL] ML Threat Consultant: DGA Domain Detected (xk9q7m2p8v4z1n6r.xyz) — Risk Score: `100.0/100`
- **Source:** `ml_dga` | **MITRE ATT&CK:** T1568.002 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `10.0.10.2` | **Protocol:** `DNS`
- **Explainability (Top Features):** `digit_ratio=0.4375` (SHAP/contrib `+0.178`); `label_length=16.0` (SHAP/contrib `+0.172`); `shannon_entropy=4.0` (SHAP/contrib `+0.088`); `vowel_ratio=0.0` (SHAP/contrib `+0.059`)

### [CRITICAL] ML Threat Consultant: DNS Tunneling Detected (a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4.tunnel.badcorp.cc) — Risk Score: `98.0/100`
- **Source:** `ml_dga` | **MITRE ATT&CK:** T1071.004 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `10.0.10.2` | **Protocol:** `DNS`
- **Explainability (Top Features):** `label_length=32.0` (SHAP/contrib `+0.181`); `digit_ratio=0.3556` (SHAP/contrib `+0.159`); `shannon_entropy=3.9056` (SHAP/contrib `+0.086`); `vowel_ratio=0.2222` (SHAP/contrib `+0.038`)

### [CRITICAL] SOC-WEBSHELL Possible Web Shell Command Execution Parameter — Risk Score: `94.0/100`
- **Source:** `rule_suricata` | **MITRE ATT&CK:** T1505.003 (Persistence) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `198.51.100.77` -> `10.0.10.50` | **Protocol:** `HTTP`

### [CRITICAL] SOC-EXFIL High-Volume Outbound TCP Transfer — Risk Score: `91.0/100`
- **Source:** `rule_suricata` | **MITRE ATT&CK:** T1041 (Exfiltration), T1048 (Exfiltration) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `203.0.113.88` | **Protocol:** `TCP`

### [HIGH] SOC-DNS Possible DNS Tunneling Excessive Subdomain Length — Risk Score: `88.0/100`
- **Source:** `rule_suricata` | **MITRE ATT&CK:** T1071.004 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `10.0.10.2` | **Protocol:** `DNS`

### [HIGH] SOC-SCAN Possible Nmap SYN Port Scan Detected — Risk Score: `86.0/100`
- **Source:** `rule_suricata` | **MITRE ATT&CK:** T1595 (Reconnaissance), T1046 (Discovery) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.99` -> `10.0.10.50` | **Protocol:** `TCP`

### [HIGH] SOC-C2 Suspicious HTTP C2 Beaconing Callback URI — Risk Score: `84.0/100`
- **Source:** `rule_suricata` | **MITRE ATT&CK:** T1071.001 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `198.51.100.77` | **Protocol:** `HTTP`

### [HIGH] SOC-DGA High-Entropy or DGA Domain Pattern Detected — Risk Score: `83.0/100`
- **Source:** `rule_sigma` | **MITRE ATT&CK:** T1568.002 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `10.0.10.2` | **Protocol:** `DNS`

### [HIGH] ML Threat Consultant: Anomalous Outbound Exfiltration (10.0.10.42 -> 203.0.113.88) — Risk Score: `77.2/100`
- **Source:** `ml_exfiltration` | **MITRE ATT&CK:** T1041 (Exfiltration), T1048 (Exfiltration) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `203.0.113.88` | **Protocol:** `TCP`
- **Explainability (Top Features):** `orig_bytes=612000.0` (SHAP/contrib `+45.735`); `bytes_per_flow=51000.0` (SHAP/contrib `+7.507`); `outbound_ratio=1.0` (SHAP/contrib `+3.665`); `is_external_dst=1.0` (SHAP/contrib `+0.834`)

### [MEDIUM] SOC-SMB Internal SMB Share Enumeration (IPC$) — Risk Score: `72.0/100`
- **Source:** `rule_suricata` | **MITRE ATT&CK:** T1135 (Discovery) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.42` -> `10.0.10.50` | **Protocol:** `SMB`

### [HIGH] ML Threat Consultant: C2 Beaconing Detected (10.0.10.20 -> 151.101.1.69) — Risk Score: `67.5/100`
- **Source:** `ml_beaconing` | **MITRE ATT&CK:** T1071.001 (Command and Control) | **Validation:** `PENDING_HUMAN_VALIDATION`
- **Hosts:** `10.0.10.20` -> `151.101.1.69` | **Protocol:** `HTTP`
- **Explainability (Top Features):** `mad_interval=2.6285` (SHAP/contrib `+0.203`); `size_cv=0.0` (SHAP/contrib `+0.179`); `cv_interval=0.5628` (SHAP/contrib `-0.139`); `callback_count=6.0` (SHAP/contrib `-0.017`)

## 4. AI-Assisted Analyst Summaries (Human Validation Tracked)
### Summary `AI-5b569a` (`incident_triage_v1`) — Status: `PENDING_HUMAN_VALIDATION`
- **Model:** `llama3.2:3b (offline-template)` | **Fallback Used:** `True`

### [PENDING HUMAN VALIDATION] Analyst Triage Summary
**Executive Overview:** Detected 14 security findings across MITRE ATT&CK tactics: Command and Control, Discovery, Exfiltration, Persistence, Reconnaissance. Highest observed risk score is 100.0/100.

**Top Verified Findings:**
- **ML Threat Consultant: C2 Beaconing Detected (10.0.10.20 -> 10.0.10.2)** (Score: 100.0, Severity: CRITICAL) | Key drivers: mad_interval=0.3956, cv_interval=0.1573
- **ML Threat Consultant: C2 Beaconing Detected (10.0.10.42 -> 198.51.100.77)** (Score: 100.0, Severity: CRITICAL) | Key drivers: mad_interval=0.1951, cv_interval=0.0268
- **ML Threat Consultant: C2 Beaconing Detected (10.0.10.42 -> 203.0.113.88)** (Score: 100.0, Severity: CRITICAL) | Key drivers: mad_interval=0.0, cv_interval=0.0
- **ML Threat Consultant: DGA Domain Detected (xk9q7m2p8v4z1n6r.xyz)** (Score: 100.0, Severity: CRITICAL) | Key drivers: digit_ratio=0.4375, label_length=16.0
- **ML Threat Consultant: DNS Tunneling Detected (a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4.tunnel.badcorp.cc)** (Score: 98.0, Severity: CRITICAL) | Key drivers: label_length=32.0, digit_ratio=0.3556
- **SOC-WEBSHELL Possible Web Shell Command Execution Parameter** (Score: 94.0, Severity: CRITICAL)

**Recommended Actions:** Isolate affected internal hosts, block confirmed C2/exfiltration indicators at perimeter firewall, and verify Suricata rules in blocking mode.

### Summary `AI-a819e0` (`ioc_actionability_v1`) — Status: `PENDING_HUMAN_VALIDATION`
- **Model:** `llama3.2:3b (offline-template)` | **Fallback Used:** `True`

### [PENDING HUMAN VALIDATION] IOC Actionability Brief
**Block Immediately (Risk >= 85):**
- `10.0.10.20` (IocType.IP) — ThreatCategory.C2_BEACONING
- `198.51.100.77` (IocType.IP) — ThreatCategory.C2_BEACONING
- `10.0.10.42` (IocType.IP) — ThreatCategory.C2_BEACONING
- `203.0.113.88` (IocType.IP) — ThreatCategory.C2_BEACONING
- `4444` (IocType.PORT) — ThreatCategory.C2_BEACONING
- `xk9q7m2p8v4z1n6r.xyz` (IocType.DOMAIN) — ThreatCategory.DGA_DOMAIN
- `a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4.tunnel.badcorp.cc` (IocType.DOMAIN) — ThreatCategory.DNS_TUNNELING
- `10.0.10.50` (IocType.DOMAIN) — ThreatCategory.WEB_SHELL
- `/uploads/shell.php?cmd=whoami` (IocType.URL) — ThreatCategory.WEB_SHELL
- `10.0.10.99` (IocType.IP) — ThreatCategory.NMAP_SCAN

**Hunt & Monitor (Risk < 85):**
- `445` (IocType.PORT) — ThreatCategory.SMB_DISCOVERY
- `151.101.1.69` (IocType.IP) — ThreatCategory.C2_BEACONING

## 5. Remediation & Detection Recommendations
1. Block high-risk external C2/exfiltration IPs and DGA domains at firewall and DNS sinkhole.
2. Deploy `rules/suricata/soc_detections.rules` and `rules/sigma/sigma_rules.yml` into alert/IPS pipeline.
3. Investigate compromised internal endpoints for persistence mechanisms (web shells / scheduled tasks).