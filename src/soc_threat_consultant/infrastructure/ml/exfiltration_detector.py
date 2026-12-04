"""Data Exfiltration Anomaly Detector using IsolationForest & outbound z-score (FR5, FR7)."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from ...domain.entities import AlertFinding, FeatureContribution
from ...domain.enums import DetectionSource, Protocol, Severity, ThreatCategory

_EXFIL_FEATURES = [
    "orig_bytes",
    "outbound_ratio",
    "bytes_per_flow",
    "flow_count",
    "is_external_dst",
]


def _generate_baseline_flows(seed: int = 42) -> np.ndarray:
    """Generate normal baseline traffic aggregates for IsolationForest fitting."""
    rng = np.random.default_rng(seed)
    n = 300
    orig_bytes = rng.uniform(500, 45_000, n)
    outbound_ratio = rng.uniform(0.15, 0.70, n)
    flow_count = rng.integers(1, 20, n).astype(float)
    bytes_per_flow = orig_bytes / flow_count
    is_external = rng.choice([0.0, 1.0], size=n, p=[0.4, 0.6])
    return np.column_stack(
        [orig_bytes, outbound_ratio, bytes_per_flow, flow_count, is_external]
    )


class ExfiltrationDetector:
    """Flags anomalous outbound data transfers using IsolationForest + asymmetry scoring."""

    def __init__(self, byte_threshold: float = 250_000.0) -> None:
        self._byte_threshold = byte_threshold
        self._baseline = _generate_baseline_flows()
        self._baseline_mean = np.mean(self._baseline, axis=0)
        self._baseline_std = np.maximum(np.std(self._baseline, axis=0), 1e-6)
        self._model = IsolationForest(contamination=0.03, random_state=42)
        self._model.fit(self._baseline)

    def predict_and_explain(self, rows: list[dict[str, Any]]) -> list[AlertFinding]:
        """Flag high-volume / asymmetric external transfers and explain key drivers."""
        if not rows:
            return []
        x = np.array([[float(r[f]) for f in _EXFIL_FEATURES] for r in rows], dtype=float)
        iso_preds = self._model.predict(x)  # -1 = anomaly
        iso_scores = -self._model.decision_function(x)  # higher = more anomalous

        findings: list[AlertFinding] = []
        for idx, (row_dict, row_vec, pred, raw_score) in enumerate(
            zip(rows, x, iso_preds, iso_scores)
        ):
            is_ext = row_dict["is_external_dst"] == 1.0
            high_vol = row_dict["orig_bytes"] >= self._byte_threshold
            asymmetric = row_dict["outbound_ratio"] >= 0.85
            if not (is_ext and pred == -1 and high_vol and asymmetric):
                continue

            z_scores = (row_vec - self._baseline_mean) / self._baseline_std
            risk_score = min(99.0, round(70.0 + float(max(raw_score, 0.0)) * 80.0, 2))
            contribs = [
                FeatureContribution(
                    feature_name=name,
                    value=round(float(val), 4),
                    contribution=round(float(z), 4),
                )
                for name, val, z in zip(_EXFIL_FEATURES, row_vec, z_scores)
            ]
            contribs.sort(key=lambda c: abs(c.contribution), reverse=True)

            findings.append(
                AlertFinding(
                    finding_id=f"ML-EXFIL-{idx}",
                    title=f"ML Threat Consultant: Anomalous Outbound Exfiltration ({row_dict['src_ip']} -> {row_dict['dst_ip']})",
                    category=ThreatCategory.DATA_EXFILTRATION,
                    severity=Severity.CRITICAL if risk_score >= 85 else Severity.HIGH,
                    source=DetectionSource.ML_EXFILTRATION,
                    risk_score=risk_score,
                    src_ip=str(row_dict["src_ip"]),
                    dst_ip=str(row_dict["dst_ip"]),
                    protocol=Protocol.TCP,
                    evidence={
                        "orig_bytes": int(row_dict["orig_bytes"]),
                        "outbound_ratio": row_dict["outbound_ratio"],
                        "flow_count": int(row_dict["flow_count"]),
                    },
                    top_features=contribs[:4],
                )
            )
        return findings
