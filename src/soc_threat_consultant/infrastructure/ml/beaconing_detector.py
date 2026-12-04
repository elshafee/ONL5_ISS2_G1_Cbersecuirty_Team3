"""C2 Beaconing ML Detector combining interval statistics, RandomForest & SHAP (FR3, FR7)."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from ...domain.entities import AlertFinding, FeatureContribution
from ...domain.enums import DetectionSource, Protocol, Severity, ThreatCategory

_BEACON_FEATURES = [
    "cv_interval",
    "mad_interval",
    "size_cv",
    "callback_count",
    "is_external_dst",
]


def _generate_training_data(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate labeled periodic C2 beaconing vs. normal human/service traffic samples."""
    rng = np.random.default_rng(seed)
    n_pos = 180
    n_neg = 220

    # Positive (C2 beaconing): low CV (<0.25), low MAD, consistent payload size, >=5 callbacks, external dst
    pos = np.column_stack(
        [
            rng.uniform(0.01, 0.24, n_pos),
            rng.uniform(0.01, 2.5, n_pos),
            rng.uniform(0.0, 0.22, n_pos),
            rng.integers(5, 60, n_pos).astype(float),
            rng.choice([0.0, 1.0], size=n_pos, p=[0.1, 0.9]),
        ]
    )

    # Negative (Normal browsing/API traffic): irregular intervals, higher CV, varied payload sizes
    neg = np.column_stack(
        [
            rng.uniform(0.35, 2.5, n_neg),
            rng.uniform(3.0, 45.0, n_neg),
            rng.uniform(0.3, 1.8, n_neg),
            rng.integers(4, 25, n_neg).astype(float),
            rng.choice([0.0, 1.0], size=n_neg, p=[0.4, 0.6]),
        ]
    )

    x = np.vstack([pos, neg])
    y = np.concatenate([np.ones(n_pos, dtype=int), np.zeros(n_neg, dtype=int)])
    return x, y


def _explain_tree_row(model: RandomForestClassifier, row: np.ndarray, feature_names: list[str]) -> list[FeatureContribution]:
    """Compute SHAP values for class 1 using TreeExplainer with safe fallback."""
    try:
        import shap  # noqa: PLC0415

        explainer = shap.TreeExplainer(model)
        shap_vals = explainer.shap_values(row.reshape(1, -1))
        if isinstance(shap_vals, list):
            contrib = np.asarray(shap_vals[1])[0]
        elif shap_vals.ndim == 3:
            contrib = shap_vals[0, :, 1]
        else:
            contrib = shap_vals[0]
    except Exception:  # noqa: BLE001
        importances = model.feature_importances_
        contrib = importances * (row / (np.abs(row) + 1.0))

    items = [
        FeatureContribution(
            feature_name=name,
            value=round(float(val), 4),
            contribution=round(float(c), 4),
        )
        for name, val, c in zip(feature_names, row, contrib)
    ]
    items.sort(key=lambda item: abs(item.contribution), reverse=True)
    return items[:4]


class BeaconingDetector:
    """Detects periodic C2 callbacks using interval regularity and RandomForest + SHAP."""

    def __init__(self, threshold: float = 0.65) -> None:
        self._threshold = threshold
        self._model = RandomForestClassifier(n_estimators=80, max_depth=6, random_state=42)
        x_train, y_train = _generate_training_data()
        self._model.fit(x_train, y_train)

    def score_batch(self, rows: list[dict[str, Any]]) -> list[float]:
        """Return probability scores for a list of extracted beaconing feature dicts."""
        if not rows:
            return []
        x = np.array([[float(r[f]) for f in _BEACON_FEATURES] for r in rows], dtype=float)
        probs = self._model.predict_proba(x)[:, 1]
        return [float(p) for p in probs]

    def predict_and_explain(self, rows: list[dict[str, Any]]) -> list[AlertFinding]:
        """Detect C2 beaconing candidates and attach SHAP feature explanations."""
        if not rows:
            return []
        x = np.array([[float(r[f]) for f in _BEACON_FEATURES] for r in rows], dtype=float)
        probs = self._model.predict_proba(x)[:, 1]
        findings: list[AlertFinding] = []

        for idx, (row_dict, row_vec, prob) in enumerate(zip(rows, x, probs)):
            if prob < self._threshold:
                continue
            risk_score = round(float(prob) * 100.0, 2)
            severity = Severity.CRITICAL if risk_score >= 85 else Severity.HIGH
            proto_str = str(row_dict.get("protocol", "TCP"))
            protocol = Protocol(proto_str) if proto_str in Protocol._value2member_map_ else Protocol.TCP
            findings.append(
                AlertFinding(
                    finding_id=f"ML-BEACON-{idx}",
                    title=f"ML Threat Consultant: C2 Beaconing Detected ({row_dict['src_ip']} -> {row_dict['dst_ip']})",
                    category=ThreatCategory.C2_BEACONING,
                    severity=severity,
                    source=DetectionSource.ML_BEACONING,
                    risk_score=risk_score,
                    src_ip=str(row_dict["src_ip"]),
                    dst_ip=str(row_dict["dst_ip"]),
                    dst_port=int(row_dict["dst_port"]),
                    protocol=protocol,
                    evidence={
                        "callback_count": int(row_dict["callback_count"]),
                        "mean_interval_sec": row_dict["mean_interval"],
                        "cv_interval": row_dict["cv_interval"],
                    },
                    top_features=_explain_tree_row(self._model, row_vec, _BEACON_FEATURES),
                )
            )
        return findings
