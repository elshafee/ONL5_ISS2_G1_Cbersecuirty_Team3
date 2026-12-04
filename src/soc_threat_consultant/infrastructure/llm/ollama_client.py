"""Local Ollama LLM adapter with strict localhost privacy guard and fallback (FR10, FR11)."""

from __future__ import annotations

import json
import urllib.parse
import uuid
from typing import Any

import requests

from ...domain.entities import AiSummary, AlertFinding
from ...domain.enums import ValidationStatus
from ...domain.ports import LlmConsultantPort

_INCIDENT_PROMPT = """You are a Tier-2 SOC Analyst Assistant. Summarize ONLY the verified facts provided in the JSON evidence below.
Do NOT invent IP addresses, domains, timestamps, or MITRE techniques not present in the input.
Include:
1. Executive Risk Overview (2 sentences)
2. Top Findings & Why Flagged (cite exact risk scores and top features)
3. MITRE ATT&CK Stages Observed
4. Immediate Containment & Suricata/Firewall Actions
5. Explicitly mark uncertainties requiring human analyst verification.

EVIDENCE_JSON:
{evidence_json}
"""

_IOC_PROMPT = """You are an Incident Response Assistant. Given the verified IOC list below, group IOCs into:
- Block immediately (high-confidence C2 / Exfiltration / Web Shell)
- Hunt & monitor (medium-confidence scanning or suspicious DNS)
State ONLY IOCs present in the input.

IOC_JSON:
{ioc_json}
"""


def _ensure_local_url(base_url: str) -> str:
    """Enforce Security NFR: never transmit traffic findings off-machine."""
    parsed = urllib.parse.urlparse(base_url)
    if parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(
            f"Security policy violation: Ollama endpoint must be localhost, got {parsed.hostname}"
        )
    return base_url.rstrip("/")


class OllamaConsultant(LlmConsultantPort):
    """Generates analyst summaries via local Ollama, with deterministic offline fallback."""

    def __init__(
        self,
        model_name: str = "llama3.2:3b",
        base_url: str = "http://localhost:11434",
        timeout_seconds: float = 15.0,
        enable_live_ollama: bool = True,
    ) -> None:
        self._model_name = model_name
        self._base_url = _ensure_local_url(base_url)
        self._timeout = timeout_seconds
        self._enable_live = enable_live_ollama

    def summarize_findings(
        self,
        findings: list[AlertFinding],
        iocs: list[dict[str, Any]],
    ) -> list[AiSummary]:
        """Produce Incident Triage and IOC Actionability summaries marked for human review."""
        evidence_payload = [
            {
                "title": f.title,
                "category": f.category.value,
                "severity": f.severity.value,
                "risk_score": f.risk_score,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "domain": f.domain,
                "mitre": [f"{m.technique_id} ({m.tactic})" for m in f.mitre],
                "top_features": [
                    f"{tf.feature_name}={tf.value} (contrib={tf.contribution})"
                    for tf in f.top_features[:3]
                ],
            }
            for f in findings[:12]
        ]

        triage_prompt = _INCIDENT_PROMPT.format(
            evidence_json=json.dumps(evidence_payload, indent=2)
        )
        triage_text, triage_fallback = self._query_or_fallback(
            triage_prompt,
            lambda: self._deterministic_triage_summary(findings),
        )

        ioc_prompt = _IOC_PROMPT.format(ioc_json=json.dumps(iocs[:25], indent=2))
        ioc_text, ioc_fallback = self._query_or_fallback(
            ioc_prompt,
            lambda: self._deterministic_ioc_summary(iocs),
        )

        return [
            AiSummary(
                summary_id=f"AI-{str(uuid.uuid4())[:6]}",
                prompt_name="incident_triage_v1",
                model_name=self._model_name if not triage_fallback else f"{self._model_name} (offline-template)",
                content=triage_text,
                used_fallback=triage_fallback,
                validation_status=ValidationStatus.PENDING_HUMAN_VALIDATION,
            ),
            AiSummary(
                summary_id=f"AI-{str(uuid.uuid4())[:6]}",
                prompt_name="ioc_actionability_v1",
                model_name=self._model_name if not ioc_fallback else f"{self._model_name} (offline-template)",
                content=ioc_text,
                used_fallback=ioc_fallback,
                validation_status=ValidationStatus.PENDING_HUMAN_VALIDATION,
            ),
        ]

    def _query_or_fallback(self, prompt: str, fallback_fn: Any) -> tuple[str, bool]:
        if not self._enable_live:
            return fallback_fn(), True
        try:
            resp = requests.post(
                f"{self._base_url}/api/generate",
                json={"model": self._model_name, "prompt": prompt, "stream": False},
                timeout=self._timeout,
            )
            resp.raise_for_status()
            text = str(resp.json().get("response", "")).strip()
            if text:
                return text, False
        except Exception:  # noqa: BLE001
            pass
        return fallback_fn(), True

    @staticmethod
    def _deterministic_triage_summary(findings: list[AlertFinding]) -> str:
        if not findings:
            return (
                "[REQUIRES HUMAN VALIDATION] No high-risk anomalies detected in the analyzed traffic. "
                "Human analyst verification is required before closing the case."
            )
        tactics = sorted({m.tactic for f in findings for m in f.mitre})
        lines = [
            "### [PENDING HUMAN VALIDATION] Analyst Triage Summary",
            f"**Executive Overview:** Detected {len(findings)} security findings across MITRE ATT&CK tactics: {', '.join(tactics) or 'None'}. Highest observed risk score is {findings[0].risk_score:.1f}/100.",
            "",
            "**Top Verified Findings:**",
        ]
        for f in findings[:6]:
            reasons = ", ".join(f"{tf.feature_name}={tf.value}" for tf in f.top_features[:2])
            reason_str = f" | Key drivers: {reasons}" if reasons else ""
            lines.append(
                f"- **{f.title}** (Score: {f.risk_score:.1f}, Severity: {f.severity.value.upper()}){reason_str}"
            )
        lines.extend(
            [
                "",
                "**Recommended Actions:** Isolate affected internal hosts, block confirmed C2/exfiltration indicators at perimeter firewall, and verify Suricata rules in blocking mode.",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def _deterministic_ioc_summary(iocs: list[dict[str, Any]]) -> str:
        if not iocs:
            return "[REQUIRES HUMAN VALIDATION] No actionable IOCs extracted."
        high = [i for i in iocs if float(i.get("risk_score", 0)) >= 85.0]
        med = [i for i in iocs if float(i.get("risk_score", 0)) < 85.0]
        lines = ["### [PENDING HUMAN VALIDATION] IOC Actionability Brief", "**Block Immediately (Risk >= 85):**"]
        for item in high[:10]:
            lines.append(f"- `{item['indicator']}` ({item['ioc_type']}) — {item['threat_category']}")
        lines.append("\n**Hunt & Monitor (Risk < 85):**")
        for item in med[:10]:
            lines.append(f"- `{item['indicator']}` ({item['ioc_type']}) — {item['threat_category']}")
        return "\n".join(lines)
