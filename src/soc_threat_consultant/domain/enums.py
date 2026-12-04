"""Core enumerations for the SOC Threat Consultant domain."""

from enum import Enum


class Protocol(str, Enum):
    """Supported network protocols tracked in baseline and threat analysis."""

    HTTP = "HTTP"
    DNS = "DNS"
    SMB = "SMB"
    TLS = "TLS"
    SSH = "SSH"
    RDP = "RDP"
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    OTHER = "OTHER"


class ThreatCategory(str, Enum):
    """Threat classifications aligned with project objectives and MITRE ATT&CK."""

    NMAP_SCAN = "nmap_scan"
    C2_BEACONING = "c2_beaconing"
    DGA_DOMAIN = "dga_domain"
    DNS_TUNNELING = "dns_tunneling"
    DATA_EXFILTRATION = "data_exfiltration"
    WEB_SHELL = "web_shell"
    SMB_DISCOVERY = "smb_discovery"


class Severity(str, Enum):
    """Normalized SOC alert severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionSource(str, Enum):
    """Origin of a security finding."""

    ML_BEACONING = "ml_beaconing"
    ML_DGA = "ml_dga"
    ML_EXFILTRATION = "ml_exfiltration"
    RULE_SURICATA = "rule_suricata"
    RULE_SIGMA = "rule_sigma"
    HYBRID = "hybrid"


class ValidationStatus(str, Enum):
    """Human-in-the-loop validation state for findings and AI summaries."""

    PENDING_HUMAN_VALIDATION = "PENDING_HUMAN_VALIDATION"
    APPROVED = "APPROVED"
    EDITED = "EDITED"
    REJECTED = "REJECTED"


class IocType(str, Enum):
    """Supported Indicator of Compromise (IOC) types."""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    PORT = "port"
    USER_AGENT = "user_agent"
