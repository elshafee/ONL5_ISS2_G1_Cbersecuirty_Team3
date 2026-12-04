# Protocol Baseline Map & Wireshark Filter Cheat Sheet

## 1. Baseline Protocol Map (6 Required Protocols)

| Protocol | Standard Ports | Normal Baseline Behavior | Anomaly / Threat Indicators |
|---|---|---|---|
| **HTTP** | 80, 8080, 8000 | Standard browser User-Agents, GET/POST to known apps, normal 200/304 status distribution | Periodic fixed-interval POST/GET (`/beacon`, `/checkin`), odd User-Agents, `cmd=` web shell parameters |
| **DNS** | 53 (UDP/TCP) | Short dictionary-like domain labels, low NXDOMAIN rate, A/AAAA queries | High Shannon entropy labels (DGA), long encoded subdomains (>24 chars), spikes in TXT/NULL queries (tunneling) |
| **SMB** | 445, 139 | File server access from authorized workstations to known file servers | Rapid lateral scans across internal hosts on port 445, `IPC$` / `ADMIN$` enumeration spikes |
| **TLS** | 443, 8443 | Valid CA certificates, expected SNI matching corporate services, normal JA3/JA4 fingerprints | Self-signed certs, missing/mismatched SNI, periodic TLS keep-alives to rare external IPs |
| **SSH** | 22 | Admin sessions from bastion/jump hosts to Linux servers | Brute-force connection bursts (`S0`/`REJ`), outbound SSH tunnels from user endpoints |
| **RDP** | 3389 | Authorized internal remote administration sessions | External-to-internal RDP exposure, high-frequency connection attempts, lateral RDP pivoting |

---

## 2. Wireshark Display Filter Cheat Sheet

```text
# Reconnaissance / Nmap Scanning
tcp.flags.syn == 1 && tcp.flags.ack == 0
tcp.flags == 0x000 || tcp.flags == 0x029        # Null / Xmas scans
icmp.type == 3 && icmp.code == 3                 # Port unreachable (UDP scan)

# C2 Beaconing & Web Shells
http.request.method == "POST"
http.request.uri contains "cmd=" || http.request.uri contains "shell"
tls.handshake.type == 1                          # TLS ClientHello (SNI inspection)

# DGA & DNS Tunneling
dns.flags.response == 0 && frame.len > 120       # Unusually large DNS queries
dns.qry.type == 16                               # DNS TXT queries
dns.flags.rcode == 3                             # NXDOMAIN spikes (DGA indicator)

# Data Exfiltration & Lateral Movement
tcp.len > 1000 && !(ip.dst == 10.0.0.0/8 || ip.dst == 192.168.0.0/16)
smb2 || smb
ssh || rdp
```
