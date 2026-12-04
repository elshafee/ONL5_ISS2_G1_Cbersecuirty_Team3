"""Pure domain entities for network telemetry, ML explanations, and SOC reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .enums import (
    DetectionSource,
    IocType,
    Protocol,
    Severity,
    ThreatCategory,
    ValidationStatus,
)


@dataclass(frozen=True)
class ConnectionFlow:
    """Normalized network connection record derived from PCAP or Zeek conn.log."""

    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Protocol
    orig_bytes: int = 0
    resp_bytes: int = 0
    tcp_flags: int = 0
    conn_state: str = "SF"
    duration: float = 0.0
    payload_preview: str = ""


@dataclass(frozen=True)
class DnsQueryEvent:
    """Normalized DNS query telemetry from PCAP or Zeek dns.log."""

    timestamp: float
    src_ip: str
    dst_ip: str
    query: str
    qtype: str = "A"
    rcode: str = "NOERROR"


@dataclass(frozen=True)
class HttpEvent:
    """Normalized HTTP request telemetry from PCAP or Zeek http.log."""

    timestamp: float
    src_ip: str
    dst_ip: str
    dst_port: int
    method: str
    host: str
    uri: str
    user_agent: str = ""
    orig_bytes: int = 0
    resp_bytes: int = 0
    status_code: int = 200


@dataclass
class RawTrafficBundle:
    """Container holding parsed traffic events and ingestion diagnostics."""

    source_path: str
    flows: list[ConnectionFlow] = field(default_factory=list)
    dns_queries: list[DnsQueryEvent] = field(default_factory=list)
    http_events: list[HttpEvent] = field(default_factory=list)
    protocol_counts: dict[str, int] = field(default_factory=dict)
    parse_errors: list[str] = field(default_factory=list)
    used_external_zeek: bool = False


@dataclass(frozen=True)
class FeatureContribution:
    """Explainable ML feature attribution (SHAP or permutation importance)."""

    feature_name: str
    value: float
    contribution: float


@dataclass(frozen=True)
class MitreTechnique:
    """MITRE ATT&CK tactic and technique mapping."""

    tactic: str
    technique_id: str
    technique_name: str
    reference_url: str


@dataclass
class AlertFinding:
    """Unified threat finding produced by ML models or rule engines."""

    finding_id: str
    title: str
    category: ThreatCategory
    severity: Severity
    source: DetectionSource
    risk_score: float
    src_ip: str
    dst_ip: str = ""
    domain: str = ""
    dst_port: int | None = None
    protocol: Protocol = Protocol.TCP
    evidence: dict[str, Any] = field(default_factory=dict)
    top_features: list[FeatureContribution] = field(default_factory=list)
    mitre: list[MitreTechnique] = field(default_factory=list)
    rule_id: str = ""
    validation_status: ValidationStatus = ValidationStatus.PENDING_HUMAN_VALIDATION

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into JSON-safe dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class IocItem:
    """Actionable Indicator of Compromise extracted from verified findings."""

    indicator: str
    ioc_type: IocType
    threat_category: ThreatCategory
    risk_score: float
    source: DetectionSource
    context: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize IOC into JSON-safe dictionary."""
        return asdict(self)


@dataclass
class AiSummary:
    """AI-generated analyst summary with mandatory human validation metadata."""

    summary_id: str
    prompt_name: str
    model_name: str
    content: str
    used_fallback: bool
    validation_status: ValidationStatus = ValidationStatus.PENDING_HUMAN_VALIDATION
    analyst_name: str = ""
    analyst_notes: str = ""
    validated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize AI summary into JSON-safe dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class ClassificationMetrics:
    """Standard detection quality metrics."""

    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int


@dataclass
class DetectionComparison:
    """Comparison summary between ML Consultant and Rule-Based detections."""

    ml_finding_count: int
    rule_finding_count: int
    overlap_categories: list[str] = field(default_factory=list)
    ml_only_categories: list[str] = field(default_factory=list)
    rule_only_categories: list[str] = field(default_factory=list)
    ml_metrics: ClassificationMetrics | None = None
    rule_metrics: ClassificationMetrics | None = None


@dataclass
class ThreatReport:
    """Complete SOC threat detection report produced by the analysis pipeline."""

    report_id: str
    generated_at: str
    input_file: str
    processing_seconds: float
    protocol_summary: dict[str, int]
    findings: list[AlertFinding] = field(default_factory=list)
    iocs: list[IocItem] = field(default_factory=list)
    ai_summaries: list[AiSummary] = field(default_factory=list)
    comparison: DetectionComparison | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the entire report to a dictionary."""
        return asdict(self)
