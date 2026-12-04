"""Network & DNS feature extraction from normalized traffic telemetry (FR2)."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from typing import Any

import numpy as np

from ...domain.entities import RawTrafficBundle
from ...domain.net_utils import is_external_ip
from ...domain.ports import FeatureExtractorPort

_VOWELS = set("aeiou")


def compute_shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy of a domain label string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_domain_lexical_features(domain: str, qtype: str = "A") -> dict[str, float]:
    """Compute lexical and structural features for DGA / DNS tunneling detection."""
    clean = domain.strip().lower().rstrip(".")
    parts = [p for p in clean.split(".") if p]
    primary_label = parts[0] if parts else clean
    body = "".join(parts[:-1]) if len(parts) > 1 else primary_label
    length = max(len(body), 1)

    digits = sum(ch.isdigit() for ch in body)
    vowels = sum(ch in _VOWELS for ch in body)
    hex_chars = sum(ch in "0123456789abcdef" for ch in body)
    non_alnum = sum(not ch.isalnum() for ch in body)

    max_consonant_run = 0
    current_run = 0
    for ch in body:
        if ch.isalpha() and ch not in _VOWELS:
            current_run += 1
            max_consonant_run = max(max_consonant_run, current_run)
        else:
            current_run = 0

    return {
        "shannon_entropy": round(compute_shannon_entropy(primary_label), 4),
        "label_length": float(len(primary_label)),
        "total_length": float(len(clean)),
        "digit_ratio": round(digits / length, 4),
        "vowel_ratio": round(vowels / length, 4),
        "hex_ratio": round(hex_chars / length, 4),
        "non_alnum_ratio": round(non_alnum / length, 4),
        "max_consonant_run": float(max_consonant_run),
        "subdomain_depth": float(max(len(parts) - 2, 0)),
        "is_txt_query": 1.0 if qtype.upper() in ("TXT", "CNAME", "NULL") else 0.0,
    }


class NetworkFeatureExtractor(FeatureExtractorPort):
    """Extracts beaconing, DNS lexical, exfiltration, and scan feature tables."""

    def extract(self, traffic: RawTrafficBundle) -> dict[str, Any]:
        """Extract domain feature sets from RawTrafficBundle."""
        return {
            "beaconing": self._extract_beaconing_features(traffic),
            "dns": self._extract_dns_features(traffic),
            "exfiltration": self._extract_exfiltration_features(traffic),
        }

    @staticmethod
    def _extract_beaconing_features(traffic: RawTrafficBundle) -> list[dict[str, Any]]:
        """Group flows by (src_ip, dst_ip, dst_port) and compute interval regularity."""
        grouped: dict[tuple[str, str, int, str], list[tuple[float, int]]] = defaultdict(list)
        for flow in traffic.flows:
            grouped[(flow.src_ip, flow.dst_ip, flow.dst_port, flow.protocol.value)].append(
                (flow.timestamp, flow.orig_bytes)
            )

        rows: list[dict[str, Any]] = []
        for (src_ip, dst_ip, dst_port, proto), samples in grouped.items():
            if len(samples) < 4:
                continue
            samples.sort(key=lambda item: item[0])
            timestamps = np.array([s[0] for s in samples], dtype=float)
            sizes = np.array([s[1] for s in samples], dtype=float)
            intervals = np.diff(timestamps)
            intervals = intervals[intervals > 0.001]
            if len(intervals) < 3:
                continue

            mean_iv = float(np.mean(intervals))
            std_iv = float(np.std(intervals))
            cv_iv = std_iv / mean_iv if mean_iv > 0 else 999.0
            median_iv = float(np.median(intervals))
            mad_iv = float(np.median(np.abs(intervals - median_iv)))
            size_std = float(np.std(sizes))
            size_mean = float(np.mean(sizes))
            size_cv = size_std / size_mean if size_mean > 0 else 0.0

            rows.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": proto,
                    "callback_count": float(len(samples)),
                    "mean_interval": round(mean_iv, 4),
                    "std_interval": round(std_iv, 4),
                    "cv_interval": round(cv_iv, 4),
                    "mad_interval": round(mad_iv, 4),
                    "size_cv": round(size_cv, 4),
                    "is_external_dst": 1.0 if is_external_ip(dst_ip) else 0.0,
                }
            )
        return rows

    @staticmethod
    def _extract_dns_features(traffic: RawTrafficBundle) -> list[dict[str, Any]]:
        """Deduplicate queried domains per host and compute lexical features."""
        seen: set[tuple[str, str, str]] = set()
        rows: list[dict[str, Any]] = []
        for q in traffic.dns_queries:
            domain = q.query.strip().lower().rstrip(".")
            if not domain:
                continue
            key = (q.src_ip, domain, q.qtype)
            if key in seen:
                continue
            seen.add(key)
            feats = extract_domain_lexical_features(domain, qtype=q.qtype)
            rows.append(
                {
                    "src_ip": q.src_ip,
                    "dst_ip": q.dst_ip,
                    "domain": domain,
                    "qtype": q.qtype,
                    **feats,
                }
            )
        return rows

    @staticmethod
    def _extract_exfiltration_features(traffic: RawTrafficBundle) -> list[dict[str, Any]]:
        """Aggregate outbound/inbound byte volumes per (src_ip, dst_ip) pair."""
        agg: dict[tuple[str, str], dict[str, float]] = defaultdict(
            lambda: {"orig_bytes": 0.0, "resp_bytes": 0.0, "flow_count": 0.0, "ports": set()}  # type: ignore[dict-item]
        )
        for flow in traffic.flows:
            entry = agg[(flow.src_ip, flow.dst_ip)]
            entry["orig_bytes"] += float(flow.orig_bytes)
            entry["resp_bytes"] += float(flow.resp_bytes)
            entry["flow_count"] += 1.0
            entry["ports"].add(flow.dst_port)  # type: ignore[attr-defined]

        rows: list[dict[str, Any]] = []
        for (src_ip, dst_ip), stats in agg.items():
            orig_b = stats["orig_bytes"]
            resp_b = stats["resp_bytes"]
            total_b = orig_b + resp_b
            outbound_ratio = orig_b / total_b if total_b > 0 else 0.0
            flow_cnt = max(stats["flow_count"], 1.0)
            rows.append(
                {
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "orig_bytes": orig_b,
                    "resp_bytes": resp_b,
                    "outbound_ratio": round(outbound_ratio, 4),
                    "flow_count": flow_cnt,
                    "bytes_per_flow": round(orig_b / flow_cnt, 2),
                    "distinct_ports": float(len(stats["ports"])),  # type: ignore[arg-type]
                    "is_external_dst": 1.0 if is_external_ip(dst_ip) else 0.0,
                }
            )
        return rows
