"""Human-in-the-loop validation workflow for findings and AI summaries (FR11)."""

from __future__ import annotations

from datetime import datetime, timezone

from ..domain.entities import AiSummary, AlertFinding, ThreatReport
from ..domain.enums import ValidationStatus


def validate_ai_summary(
    summary: AiSummary,
    status: ValidationStatus,
    analyst_name: str,
    notes: str = "",
    edited_content: str | None = None,
) -> AiSummary:
    """Record human analyst validation for an AI-generated summary."""
    summary.validation_status = status
    summary.analyst_name = analyst_name
    summary.analyst_notes = notes
    summary.validated_at = datetime.now(timezone.utc).isoformat()
    if status == ValidationStatus.EDITED and edited_content is not None:
        summary.content = edited_content
    return summary


def validate_finding(
    finding: AlertFinding,
    status: ValidationStatus,
) -> AlertFinding:
    """Record human analyst verdict on an alert finding."""
    finding.validation_status = status
    return finding


def validate_report_summaries(
    report: ThreatReport,
    status: ValidationStatus,
    analyst_name: str,
    notes: str = "",
) -> ThreatReport:
    """Apply analyst validation status across all AI summaries in a report."""
    for summary in report.ai_summaries:
        validate_ai_summary(summary, status=status, analyst_name=analyst_name, notes=notes)
    return report


def compute_ai_validation_accuracy(summaries: list[AiSummary]) -> float | None:
    """Compute AI summary accuracy across reviewed summaries (approved=1.0, edited=0.5, rejected=0.0)."""
    reviewed = [
        s for s in summaries if s.validation_status != ValidationStatus.PENDING_HUMAN_VALIDATION
    ]
    if not reviewed:
        return None
    score = 0.0
    for s in reviewed:
        if s.validation_status == ValidationStatus.APPROVED:
            score += 1.0
        elif s.validation_status == ValidationStatus.EDITED:
            score += 0.5
    return round(score / len(reviewed), 4)
