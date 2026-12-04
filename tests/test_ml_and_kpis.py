"""Tests for feature extraction, ML Threat Consultant models, SHAP, and KPI targets."""

from soc_threat_consultant.application.evaluator import compute_classification_metrics
from soc_threat_consultant.infrastructure.features.extractor import (
    compute_shannon_entropy,
    extract_domain_lexical_features,
)
from soc_threat_consultant.infrastructure.ml.beaconing_detector import BeaconingDetector
from soc_threat_consultant.infrastructure.ml.dga_detector import DGADetector


def test_shannon_entropy_and_lexical_features() -> None:
    benign_entropy = compute_shannon_entropy("google")
    dga_entropy = compute_shannon_entropy("x9k2m8q4v1z7p3r6")
    assert dga_entropy > benign_entropy

    feats = extract_domain_lexical_features("a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4.c2.cc", qtype="TXT")
    assert feats["is_txt_query"] == 1.0
    assert feats["label_length"] == 32.0
    assert feats["digit_ratio"] > 0.3


def test_beaconing_detector_meets_kpi_recall_and_low_fpr() -> None:
    detector = BeaconingDetector()
    rows = [
        {"src_ip": "10.0.0.1", "dst_ip": "198.51.100.1", "dst_port": 80, "protocol": "HTTP", "cv_interval": 0.04, "mad_interval": 0.2, "size_cv": 0.05, "callback_count": 15, "is_external_dst": 1.0, "mean_interval": 10.0},
        {"src_ip": "10.0.0.2", "dst_ip": "198.51.100.2", "dst_port": 443, "protocol": "TLS", "cv_interval": 0.11, "mad_interval": 0.8, "size_cv": 0.09, "callback_count": 12, "is_external_dst": 1.0, "mean_interval": 30.0},
        {"src_ip": "10.0.0.3", "dst_ip": "198.51.100.3", "dst_port": 80, "protocol": "HTTP", "cv_interval": 0.19, "mad_interval": 1.5, "size_cv": 0.14, "callback_count": 8, "is_external_dst": 1.0, "mean_interval": 60.0},
        {"src_ip": "10.0.0.4", "dst_ip": "151.101.1.69", "dst_port": 80, "protocol": "HTTP", "cv_interval": 0.95, "mad_interval": 18.0, "size_cv": 0.85, "callback_count": 6, "is_external_dst": 1.0, "mean_interval": 22.0},
        {"src_ip": "10.0.0.5", "dst_ip": "140.82.121.4", "dst_port": 443, "protocol": "TLS", "cv_interval": 1.30, "mad_interval": 24.0, "size_cv": 1.10, "callback_count": 5, "is_external_dst": 1.0, "mean_interval": 40.0},
    ]
    y_true = [1, 1, 1, 0, 0]
    probs = detector.score_batch(rows)
    y_pred = [1 if p >= 0.65 else 0 for p in probs]
    metrics = compute_classification_metrics(y_true, y_pred)

    assert metrics.recall >= 0.85
    assert metrics.false_positive_rate < 0.10

    findings = detector.predict_and_explain(rows)
    assert len(findings) == 3
    assert all(len(f.top_features) >= 3 for f in findings)


def test_dga_detector_meets_kpi_f1_score() -> None:
    detector = DGADetector()
    pairs = [
        ("github.com", "A"), ("python.org", "A"), ("microsoft.com", "A"),
        ("archive.ubuntu.com", "A"), ("cloudflare.com", "A"), ("wikipedia.org", "A"),
        ("xk9q7m2p8v4z1n6r.xyz", "A"), ("f8d2k9m3p7q1x4v2.top", "A"),
        ("9a8b7c6d5e4f3a2b.cc", "A"), ("a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4.tunnel.bad.cc", "TXT"),
    ]
    y_true = [0, 0, 0, 0, 0, 0, 1, 1, 1, 1]
    probs = detector.score_domains(pairs)
    y_pred = [1 if p >= 0.65 else 0 for p in probs]
    metrics = compute_classification_metrics(y_true, y_pred)

    assert metrics.f1_score >= 0.90
    assert metrics.false_positive_rate < 0.10
