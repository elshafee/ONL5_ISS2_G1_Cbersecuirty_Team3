"""Detection evaluation and ML vs. Rule-Based comparison metrics (FR12)."""

from __future__ import annotations

from ..domain.entities import (
    AlertFinding,
    ClassificationMetrics,
    DetectionComparison,
)
from ..domain.enums import DetectionSource

_ML_SOURCES = {
    DetectionSource.ML_BEACONING,
    DetectionSource.ML_DGA,
    DetectionSource.ML_EXFILTRATION,
}

_RULE_SOURCES = {
    DetectionSource.RULE_SURICATA,
    DetectionSource.RULE_SIGMA,
}


def compute_classification_metrics(
    y_true: list[int],
    y_pred: list[int],
) -> ClassificationMetrics:
    """Compute precision, recall, F1-score, and FPR from binary ground-truth labels."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have equal length.")

    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return ClassificationMetrics(
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1_score=round(f1, 4),
        false_positive_rate=round(fpr, 4),
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        true_negatives=tn,
    )


def compare_detections(
    findings: list[AlertFinding],
    ml_metrics: ClassificationMetrics | None = None,
    rule_metrics: ClassificationMetrics | None = None,
) -> DetectionComparison:
    """Compare coverage and overlap between ML Consultant and Rule-Based detections."""
    ml_findings = [f for f in findings if f.source in _ML_SOURCES]
    rule_findings = [f for f in findings if f.source in _RULE_SOURCES]

    ml_categories = {f.category.value for f in ml_findings}
    rule_categories = {f.category.value for f in rule_findings}

    return DetectionComparison(
        ml_finding_count=len(ml_findings),
        rule_finding_count=len(rule_findings),
        overlap_categories=sorted(ml_categories & rule_categories),
        ml_only_categories=sorted(ml_categories - rule_categories),
        rule_only_categories=sorted(rule_categories - ml_categories),
        ml_metrics=ml_metrics,
        rule_metrics=rule_metrics,
    )
