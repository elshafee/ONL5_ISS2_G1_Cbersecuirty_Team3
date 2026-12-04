"""Unified ML Threat Consultant combining Beaconing, DGA/DNS, and Exfiltration models."""

from __future__ import annotations

from typing import Any

from ...domain.entities import AlertFinding
from ...domain.ports import ThreatModelPort
from .beaconing_detector import BeaconingDetector
from .dga_detector import DGADetector
from .exfiltration_detector import ExfiltrationDetector


class MlThreatConsultant(ThreatModelPort):
    """Runs all ML models and aggregates explainable findings (FR3, FR4, FR5, FR7)."""

    def __init__(
        self,
        beaconing_detector: BeaconingDetector | None = None,
        dga_detector: DGADetector | None = None,
        exfiltration_detector: ExfiltrationDetector | None = None,
    ) -> None:
        self.beaconing = beaconing_detector or BeaconingDetector()
        self.dga = dga_detector or DGADetector()
        self.exfiltration = exfiltration_detector or ExfiltrationDetector()

    def predict_and_explain(self, features: dict[str, Any]) -> list[AlertFinding]:
        """Score extracted features across all 3 ML models."""
        findings: list[AlertFinding] = []
        findings.extend(self.beaconing.predict_and_explain(features.get("beaconing", [])))
        findings.extend(self.dga.predict_and_explain(features.get("dns", [])))
        findings.extend(self.exfiltration.predict_and_explain(features.get("exfiltration", [])))
        return findings
