"""Deterministic MITRE ATT&CK mapping service for SOC findings (FR8)."""

from __future__ import annotations

from ..domain.entities import AlertFinding, MitreTechnique
from ..domain.enums import ThreatCategory

_MITRE_CATALOG: dict[ThreatCategory, list[MitreTechnique]] = {
    ThreatCategory.NMAP_SCAN: [
        MitreTechnique(
            tactic="Reconnaissance",
            technique_id="T1595",
            technique_name="Active Scanning",
            reference_url="https://attack.mitre.org/techniques/T1595/",
        ),
        MitreTechnique(
            tactic="Discovery",
            technique_id="T1046",
            technique_name="Network Service Discovery",
            reference_url="https://attack.mitre.org/techniques/T1046/",
        ),
    ],
    ThreatCategory.C2_BEACONING: [
        MitreTechnique(
            tactic="Command and Control",
            technique_id="T1071.001",
            technique_name="Application Layer Protocol: Web Protocols",
            reference_url="https://attack.mitre.org/techniques/T1071/001/",
        ),
    ],
    ThreatCategory.DGA_DOMAIN: [
        MitreTechnique(
            tactic="Command and Control",
            technique_id="T1568.002",
            technique_name="Dynamic Resolution: Domain Generation Algorithms",
            reference_url="https://attack.mitre.org/techniques/T1568/002/",
        ),
    ],
    ThreatCategory.DNS_TUNNELING: [
        MitreTechnique(
            tactic="Command and Control",
            technique_id="T1071.004",
            technique_name="Application Layer Protocol: DNS",
            reference_url="https://attack.mitre.org/techniques/T1071/004/",
        ),
    ],
    ThreatCategory.DATA_EXFILTRATION: [
        MitreTechnique(
            tactic="Exfiltration",
            technique_id="T1041",
            technique_name="Exfiltration Over C2 Channel",
            reference_url="https://attack.mitre.org/techniques/T1041/",
        ),
        MitreTechnique(
            tactic="Exfiltration",
            technique_id="T1048",
            technique_name="Exfiltration Over Alternative Protocol",
            reference_url="https://attack.mitre.org/techniques/T1048/",
        ),
    ],
    ThreatCategory.WEB_SHELL: [
        MitreTechnique(
            tactic="Persistence",
            technique_id="T1505.003",
            technique_name="Server Software Component: Web Shell",
            reference_url="https://attack.mitre.org/techniques/T1505/003/",
        ),
    ],
    ThreatCategory.SMB_DISCOVERY: [
        MitreTechnique(
            tactic="Discovery",
            technique_id="T1135",
            technique_name="Network Share Discovery",
            reference_url="https://attack.mitre.org/techniques/T1135/",
        ),
    ],
}


class MitreMapper:
    """Maps every confirmed finding to MITRE ATT&CK Tactics and Techniques."""

    def map_category(self, category: ThreatCategory) -> list[MitreTechnique]:
        """Return MITRE ATT&CK techniques associated with a threat category."""
        return list(_MITRE_CATALOG.get(category, []))

    def enrich_findings(self, findings: list[AlertFinding]) -> list[AlertFinding]:
        """Attach MITRE ATT&CK mappings to all findings lacking them."""
        for finding in findings:
            if not finding.mitre:
                finding.mitre = self.map_category(finding.category)
        return findings
