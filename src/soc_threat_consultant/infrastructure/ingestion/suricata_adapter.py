"""Suricata and Sigma rule-based threat detection adapter (FR6, KPI >= 5 rules)."""

from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

from ...domain.entities import AlertFinding, RawTrafficBundle
from ...domain.enums import DetectionSource, Protocol, Severity, ThreatCategory
from ...domain.net_utils import is_external_ip
from ...domain.ports import RuleEnginePort

_WEBSHELL_RE = re.compile(r"(cmd=|exec=|shell\.php|whoami|uname|powershell|bash)", re.IGNORECASE)
_DGA_PATTERN_RE = re.compile(r"^[a-z0-9]{14,}\.(xyz|top|biz|info|cc)$", re.IGNORECASE)
_DNS_TUNNEL_RE = re.compile(r"^[a-zA-Z0-9+/=_-]{24,}\.")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = defaultdict(int)
    for ch in text:
        freq[ch] += 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


class SuricataAndSigmaRuleEngine(RuleEnginePort):
    """Runs Suricata CLI if installed and evaluates deterministic Suricata/Sigma rules."""

    def __init__(self, rules_path: Path | None = None) -> None:
        self._rules_path = rules_path

    def detect(self, traffic: RawTrafficBundle, source_path: Path) -> list[AlertFinding]:
        """Return rule-based findings from Suricata EVE JSON and offline rule matchers."""
        findings: list[AlertFinding] = []
        if (
            self._rules_path
            and self._rules_path.exists()
            and source_path.is_file()
            and shutil.which("suricata")
        ):
            findings.extend(self._run_suricata_cli(source_path, self._rules_path))

        findings.extend(self._evaluate_offline_rules(traffic))
        return findings

    @staticmethod
    def _run_suricata_cli(pcap_path: Path, rules_path: Path) -> list[AlertFinding]:
        """Run Suricata offline on PCAP and convert alerts from eve.json."""
        alerts: list[AlertFinding] = []
        try:
            with tempfile.TemporaryDirectory(prefix="soc_suricata_") as tmp_dir:
                subprocess.run(
                    [
                        "suricata",
                        "-r",
                        str(pcap_path.resolve()),
                        "-S",
                        str(rules_path.resolve()),
                        "-l",
                        tmp_dir,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                eve_path = Path(tmp_dir) / "eve.json"
                if not eve_path.exists():
                    return alerts
                for idx, line in enumerate(eve_path.read_text(encoding="utf-8").splitlines()):
                    event = json.loads(line)
                    if event.get("event_type") != "alert":
                        continue
                    alert_info = event.get("alert", {})
                    sid = str(alert_info.get("signature_id", ""))
                    sig = str(alert_info.get("signature", "Suricata Alert"))
                    alerts.append(
                        AlertFinding(
                            finding_id=f"SUR-{sid}-{idx}",
                            title=sig,
                            category=_category_from_signature(sig),
                            severity=Severity.HIGH,
                            source=DetectionSource.RULE_SURICATA,
                            risk_score=80.0,
                            src_ip=str(event.get("src_ip", "")),
                            dst_ip=str(event.get("dest_ip", "")),
                            dst_port=int(event.get("dest_port", 0) or 0),
                            rule_id=f"SID:{sid}",
                            evidence={"signature": sig},
                        )
                    )
        except Exception:  # noqa: BLE001
            return alerts
        return alerts

    def _evaluate_offline_rules(self, traffic: RawTrafficBundle) -> list[AlertFinding]:
        """Deterministic evaluator mirroring rules/suricata/soc_detections.rules & Sigma."""
        findings: list[AlertFinding] = []

        # Rule 1 (SID 9000001 / Sigma): Nmap SYN port scan detection
        syn_ports_by_src: dict[str, set[int]] = defaultdict(set)
        syn_targets_by_src: dict[str, set[str]] = defaultdict(set)
        for flow in traffic.flows:
            if flow.conn_state in ("S0", "REJ") or (flow.tcp_flags & 0x02 and not (flow.tcp_flags & 0x10)):
                syn_ports_by_src[flow.src_ip].add(flow.dst_port)
                syn_targets_by_src[flow.src_ip].add(flow.dst_ip)
        for src_ip, ports in syn_ports_by_src.items():
            if len(ports) >= 15:
                findings.append(
                    AlertFinding(
                        finding_id=f"RULE-SCAN-{src_ip}",
                        title="SOC-SCAN Possible Nmap SYN Port Scan Detected",
                        category=ThreatCategory.NMAP_SCAN,
                        severity=Severity.HIGH,
                        source=DetectionSource.RULE_SURICATA,
                        risk_score=86.0,
                        src_ip=src_ip,
                        dst_ip=", ".join(sorted(syn_targets_by_src[src_ip])[:3]),
                        protocol=Protocol.TCP,
                        rule_id="SID:9000001",
                        evidence={"distinct_ports_probed": len(ports), "sample_ports": sorted(ports)[:10]},
                    )
                )

        # Rule 2 & 6 (SID 9000002 & 9000006): HTTP C2 beacon URI & Web shell command params
        c2_beacon_hosts: dict[tuple[str, str], int] = defaultdict(int)
        webshell_hits: set[tuple[str, str, str]] = set()
        for http in traffic.http_events:
            if "/beacon" in http.uri.lower():
                c2_beacon_hosts[(http.src_ip, http.dst_ip)] += 1
            if _WEBSHELL_RE.search(http.uri):
                key = (http.src_ip, http.dst_ip, http.uri)
                if key not in webshell_hits:
                    webshell_hits.add(key)
                    findings.append(
                        AlertFinding(
                            finding_id=f"RULE-WEBSHELL-{len(webshell_hits)}",
                            title="SOC-WEBSHELL Possible Web Shell Command Execution Parameter",
                            category=ThreatCategory.WEB_SHELL,
                            severity=Severity.CRITICAL,
                            source=DetectionSource.RULE_SURICATA,
                            risk_score=94.0,
                            src_ip=http.src_ip,
                            dst_ip=http.dst_ip,
                            domain=http.host,
                            dst_port=http.dst_port,
                            protocol=Protocol.HTTP,
                            rule_id="SID:9000006",
                            evidence={"method": http.method, "uri": http.uri, "user_agent": http.user_agent},
                        )
                    )

        for (src_ip, dst_ip), count in c2_beacon_hosts.items():
            if count >= 3:
                findings.append(
                    AlertFinding(
                        finding_id=f"RULE-C2URI-{src_ip}-{dst_ip}",
                        title="SOC-C2 Suspicious HTTP C2 Beaconing Callback URI",
                        category=ThreatCategory.C2_BEACONING,
                        severity=Severity.HIGH,
                        source=DetectionSource.RULE_SURICATA,
                        risk_score=84.0,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=80,
                        protocol=Protocol.HTTP,
                        rule_id="SID:9000002",
                        evidence={"beacon_uri_hits": count},
                    )
                )

        # Rule 3 & 4 (SID 9000003 & 9000004): DNS tunneling & DGA pattern
        flagged_domains: set[str] = set()
        for dns in traffic.dns_queries:
            domain = dns.query.lower()
            if domain in flagged_domains:
                continue
            first_label = domain.split(".")[0]
            if _DNS_TUNNEL_RE.match(domain) or (dns.qtype == "TXT" and len(first_label) >= 20):
                flagged_domains.add(domain)
                findings.append(
                    AlertFinding(
                        finding_id=f"RULE-DNSTUN-{len(flagged_domains)}",
                        title="SOC-DNS Possible DNS Tunneling Excessive Subdomain Length",
                        category=ThreatCategory.DNS_TUNNELING,
                        severity=Severity.HIGH,
                        source=DetectionSource.RULE_SURICATA,
                        risk_score=88.0,
                        src_ip=dns.src_ip,
                        dst_ip=dns.dst_ip,
                        domain=domain,
                        dst_port=53,
                        protocol=Protocol.DNS,
                        rule_id="SID:9000003",
                        evidence={"qtype": dns.qtype, "label_length": len(first_label)},
                    )
                )
            elif _DGA_PATTERN_RE.match(domain) or _shannon_entropy(first_label) > 3.7:
                flagged_domains.add(domain)
                findings.append(
                    AlertFinding(
                        finding_id=f"RULE-DGA-{len(flagged_domains)}",
                        title="SOC-DGA High-Entropy or DGA Domain Pattern Detected",
                        category=ThreatCategory.DGA_DOMAIN,
                        severity=Severity.HIGH,
                        source=DetectionSource.RULE_SIGMA,
                        risk_score=83.0,
                        src_ip=dns.src_ip,
                        dst_ip=dns.dst_ip,
                        domain=domain,
                        dst_port=53,
                        protocol=Protocol.DNS,
                        rule_id="SIGMA-DGA-003",
                        evidence={"entropy": round(_shannon_entropy(first_label), 3)},
                    )
                )

        # Rule 5 (SID 9000005): High-volume outbound TCP exfiltration
        outbound_by_pair: dict[tuple[str, str], int] = defaultdict(int)
        for flow in traffic.flows:
            if is_external_ip(flow.dst_ip):
                outbound_by_pair[(flow.src_ip, flow.dst_ip)] += flow.orig_bytes
        for (src_ip, dst_ip), total_bytes in outbound_by_pair.items():
            if total_bytes >= 500_000:
                findings.append(
                    AlertFinding(
                        finding_id=f"RULE-EXFIL-{src_ip}-{dst_ip}",
                        title="SOC-EXFIL High-Volume Outbound TCP Transfer",
                        category=ThreatCategory.DATA_EXFILTRATION,
                        severity=Severity.CRITICAL,
                        source=DetectionSource.RULE_SURICATA,
                        risk_score=91.0,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        protocol=Protocol.TCP,
                        rule_id="SID:9000005",
                        evidence={"outbound_bytes": total_bytes},
                    )
                )

        # Rule 7 (SID 9000007): SMB IPC$ lateral discovery
        smb_seen: set[tuple[str, str]] = set()
        for flow in traffic.flows:
            if flow.protocol == Protocol.SMB and "IPC$" in flow.payload_preview:
                pair = (flow.src_ip, flow.dst_ip)
                if pair not in smb_seen:
                    smb_seen.add(pair)
                    findings.append(
                        AlertFinding(
                            finding_id=f"RULE-SMB-{len(smb_seen)}",
                            title="SOC-SMB Internal SMB Share Enumeration (IPC$)",
                            category=ThreatCategory.SMB_DISCOVERY,
                            severity=Severity.MEDIUM,
                            source=DetectionSource.RULE_SURICATA,
                            risk_score=72.0,
                            src_ip=flow.src_ip,
                            dst_ip=flow.dst_ip,
                            dst_port=445,
                            protocol=Protocol.SMB,
                            rule_id="SID:9000007",
                            evidence={"share_marker": "IPC$"},
                        )
                    )

        return findings


def _category_from_signature(signature: str) -> ThreatCategory:
    sig = signature.lower()
    if "scan" in sig or "nmap" in sig:
        return ThreatCategory.NMAP_SCAN
    if "beacon" in sig or "c2" in sig:
        return ThreatCategory.C2_BEACONING
    if "tunnel" in sig:
        return ThreatCategory.DNS_TUNNELING
    if "dga" in sig:
        return ThreatCategory.DGA_DOMAIN
    if "exfil" in sig:
        return ThreatCategory.DATA_EXFILTRATION
    if "webshell" in sig:
        return ThreatCategory.WEB_SHELL
    return ThreatCategory.SMB_DISCOVERY
