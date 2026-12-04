"""DGA Domain & DNS Tunneling ML Detector with SHAP explainability (FR4, FR7)."""

from __future__ import annotations

import random
import string
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from ...domain.entities import AlertFinding, FeatureContribution
from ...domain.enums import DetectionSource, Protocol, Severity, ThreatCategory
from ..features.extractor import extract_domain_lexical_features
from .beaconing_detector import _explain_tree_row

_DNS_FEATURES = [
    "shannon_entropy",
    "label_length",
    "total_length",
    "digit_ratio",
    "vowel_ratio",
    "hex_ratio",
    "non_alnum_ratio",
    "max_consonant_run",
    "subdomain_depth",
    "is_txt_query",
]

_BENIGN_SEEDS = [
    "google.com", "microsoft.com", "github.com", "cloudflare.com", "wikipedia.org",
    "python.org", "ubuntu.com", "amazonaws.com", "office365.com", "slack.com",
    "zoom.us", "stackoverflow.com", "debian.org", "mozilla.org", "apple.com",
    "linkedin.com", "cdn.jsdelivr.net", "api.github.com", "login.microsoftonline.com",
    "mail.google.com", "docs.python.org", "security.ubuntu.com", "ntp.ubuntu.com",
    "update.microsoft.com", "pypi.org", "registry.npmjs.org", "arxiv.org",
    "mitre.org", "attack.mitre.org", "wireshark.org", "zeek.org", "suricata.io",
]


def _build_dga_training_corpus(seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Build balanced benign (Tranco-style) vs. DGA & DNS-tunneling lexical corpus."""
    rng = random.Random(seed)
    tlds = ["com", "net", "org", "xyz", "top", "info", "biz", "cc"]
    words = [
        "portal", "cloud", "auth", "mail", "cdn", "static", "media", "news",
        "shop", "bank", "secure", "account", "service", "app", "data", "edge",
        "support", "status", "login", "drive", "video", "images", "assets",
    ]

    samples: list[tuple[str, str, int]] = []
    # Benign domains
    for d in _BENIGN_SEEDS:
        samples.append((d, "A", 0))
    for _ in range(220):
        w1 = rng.choice(words)
        w2 = rng.choice(words)
        sub = f"{rng.choice(words)}." if rng.random() < 0.3 else ""
        domain = f"{sub}{w1}-{w2}.{rng.choice(tlds[:3])}" if rng.random() < 0.4 else f"{sub}{w1}{w2}.{rng.choice(tlds[:3])}"
        samples.append((domain, "A", 0))

    # DGA domains (random alnum/hex strings, low vowel ratio, high entropy)
    for _ in range(140):
        length = rng.randint(14, 24)
        chars = "".join(rng.choices(string.ascii_lowercase + string.digits, k=length))
        samples.append((f"{chars}.{rng.choice(tlds[3:])}", "A", 1))

    # DNS tunneling domains (long encoded subdomains, TXT/CNAME or high length)
    for _ in range(110):
        length = rng.randint(26, 48)
        chars = "".join(rng.choices(string.ascii_lowercase + string.digits + "-_", k=length))
        qtype = rng.choice(["TXT", "CNAME", "A"])
        samples.append((f"{chars}.c2exfil.example.com", qtype, 1))

    x_rows = []
    y_rows = []
    for domain, qtype, label in samples:
        feats = extract_domain_lexical_features(domain, qtype=qtype)
        x_rows.append([feats[f] for f in _DNS_FEATURES])
        y_rows.append(label)

    return np.array(x_rows, dtype=float), np.array(y_rows, dtype=int)


class DGADetector:
    """Classifies DGA domains and DNS tunneling queries using RandomForest + SHAP."""

    def __init__(self, threshold: float = 0.65) -> None:
        self._threshold = threshold
        self._model = RandomForestClassifier(n_estimators=100, max_depth=8, random_state=42)
        x_train, y_train = _build_dga_training_corpus()
        self._model.fit(x_train, y_train)

    def score_domains(self, domains_with_qtypes: list[tuple[str, str]]) -> list[float]:
        """Return malicious probabilities for (domain, qtype) pairs."""
        if not domains_with_qtypes:
            return []
        rows = [extract_domain_lexical_features(d, qt) for d, qt in domains_with_qtypes]
        x = np.array([[float(r[f]) for f in _DNS_FEATURES] for r in rows], dtype=float)
        return [float(p) for p in self._model.predict_proba(x)[:, 1]]

    def predict_and_explain(self, rows: list[dict[str, Any]]) -> list[AlertFinding]:
        """Score extracted DNS query rows and explain top lexical contributors."""
        if not rows:
            return []
        x = np.array([[float(r[f]) for f in _DNS_FEATURES] for r in rows], dtype=float)
        probs = self._model.predict_proba(x)[:, 1]
        findings: list[AlertFinding] = []

        for idx, (row_dict, row_vec, prob) in enumerate(zip(rows, x, probs)):
            if prob < self._threshold:
                continue
            is_tunnel = row_dict["label_length"] >= 24 or row_dict["is_txt_query"] == 1.0
            category = ThreatCategory.DNS_TUNNELING if is_tunnel else ThreatCategory.DGA_DOMAIN
            label_title = "DNS Tunneling" if is_tunnel else "DGA Domain"
            risk_score = round(float(prob) * 100.0, 2)
            severity = Severity.CRITICAL if risk_score >= 88 else Severity.HIGH
            findings.append(
                AlertFinding(
                    finding_id=f"ML-DNS-{idx}",
                    title=f"ML Threat Consultant: {label_title} Detected ({row_dict['domain']})",
                    category=category,
                    severity=severity,
                    source=DetectionSource.ML_DGA,
                    risk_score=risk_score,
                    src_ip=str(row_dict["src_ip"]),
                    dst_ip=str(row_dict["dst_ip"]),
                    domain=str(row_dict["domain"]),
                    dst_port=53,
                    protocol=Protocol.DNS,
                    evidence={
                        "qtype": row_dict["qtype"],
                        "shannon_entropy": row_dict["shannon_entropy"],
                        "label_length": int(row_dict["label_length"]),
                    },
                    top_features=_explain_tree_row(self._model, row_vec, _DNS_FEATURES),
                )
            )
        return findings
