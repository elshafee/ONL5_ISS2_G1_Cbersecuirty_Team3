"""Port interfaces decoupling application use cases from infrastructure adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .entities import (
    AiSummary,
    AlertFinding,
    RawTrafficBundle,
    ThreatReport,
)


class TrafficIngestorPort(ABC):
    """Ingests PCAP files or Zeek log directories into normalized traffic bundles."""

    @abstractmethod
    def ingest(self, source_path: Path) -> RawTrafficBundle:
        """Parse a PCAP file or Zeek log folder without crashing on malformed inputs."""


class RuleEnginePort(ABC):
    """Runs Suricata / Sigma rule-based detections against traffic."""

    @abstractmethod
    def detect(self, traffic: RawTrafficBundle, source_path: Path) -> list[AlertFinding]:
        """Return rule-based findings."""


class FeatureExtractorPort(ABC):
    """Extracts engineered feature tables from normalized traffic telemetry."""

    @abstractmethod
    def extract(self, traffic: RawTrafficBundle) -> dict[str, Any]:
        """Return feature sets keyed by detection domain (beaconing, dns, exfil)."""


class ThreatModelPort(ABC):
    """Scores extracted features and produces explainable ML findings."""

    @abstractmethod
    def predict_and_explain(self, features: dict[str, Any]) -> list[AlertFinding]:
        """Return findings enriched with risk scores and top feature attributions."""


class LlmConsultantPort(ABC):
    """Generates local LLM summaries for findings and IOCs."""

    @abstractmethod
    def summarize_findings(self, findings: list[AlertFinding], iocs: list[dict[str, Any]]) -> list[AiSummary]:
        """Produce analyst-style summaries marked for human validation."""


class ReportExporterPort(ABC):
    """Persists IOC lists and structured threat detection reports."""

    @abstractmethod
    def export(self, report: ThreatReport, out_dir: Path) -> dict[str, Path]:
        """Write output artifacts (CSV, JSON, Markdown) and return created paths."""
