"""End-to-end pipeline integration tests covering FR1–FR13 and security guardrails."""

import csv
import json
from pathlib import Path

import pytest

from soc_threat_consultant.application.validation import (
    compute_ai_validation_accuracy,
    validate_ai_summary,
)
from soc_threat_consultant.domain.enums import ThreatCategory, ValidationStatus
from soc_threat_consultant.infrastructure.llm.ollama_client import OllamaConsultant
from soc_threat_consultant.infrastructure.samples.pcap_generator import generate_sample_pcaps
from soc_threat_consultant.presentation.cli import build_default_pipeline, main


def test_ollama_rejects_non_local_urls() -> None:
    with pytest.raises(ValueError, match="Security policy violation"):
        OllamaConsultant(base_url="https://api.example.com:11434")


def test_end_to_end_mixed_pcap_pipeline(tmp_path: Path) -> None:
    sample_paths = generate_sample_pcaps(tmp_path / "pcaps")
    out_dir = tmp_path / "reports"

    pipeline = build_default_pipeline(enable_live_ollama=False)
    report, exported = pipeline.run(sample_paths["mixed"], out_dir)

    categories = {f.category for f in report.findings}
    # All 5 core threat scenarios + SMB discovery must be detected
    assert ThreatCategory.NMAP_SCAN in categories
    assert ThreatCategory.C2_BEACONING in categories
    assert ThreatCategory.DGA_DOMAIN in categories
    assert ThreatCategory.DNS_TUNNELING in categories
    assert ThreatCategory.DATA_EXFILTRATION in categories
    assert ThreatCategory.WEB_SHELL in categories

    # 100% MITRE ATT&CK mapping KPI
    assert all(len(f.mitre) >= 1 for f in report.findings)

    # At least 5 distinct Suricata/Sigma rule IDs fired
    rule_ids = {f.rule_id for f in report.findings if f.rule_id}
    assert len(rule_ids) >= 5

    # Rule vs ML comparison populated
    assert report.comparison is not None
    assert report.comparison.ml_finding_count >= 3
    assert report.comparison.rule_finding_count >= 5

    # AI summaries marked as requiring human validation
    assert len(report.ai_summaries) == 2
    assert all(
        s.validation_status == ValidationStatus.PENDING_HUMAN_VALIDATION
        for s in report.ai_summaries
    )

    # Human validation accuracy workflow
    validate_ai_summary(report.ai_summaries[0], ValidationStatus.APPROVED, analyst_name="Ahmad")
    validate_ai_summary(report.ai_summaries[1], ValidationStatus.EDITED, analyst_name="Ahmad")
    assert compute_ai_validation_accuracy(report.ai_summaries) == 0.75

    # Verify exported artifacts (CSV, JSON, Markdown)
    assert exported["iocs_csv"].exists()
    assert exported["iocs_json"].exists()
    assert exported["report_json"].exists()
    assert exported["report_md"].exists()

    with exported["iocs_csv"].open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) >= 5
    parsed_json = json.loads(exported["report_json"].read_text(encoding="utf-8"))
    assert len(parsed_json["findings"]) == len(report.findings)


def test_cli_benchmark_command(tmp_path: Path) -> None:
    rc = main([
        "benchmark",
        "--samples-dir", str(tmp_path / "samples"),
        "--out-dir", str(tmp_path / "bench_out"),
    ])
    assert rc == 0
    assert (tmp_path / "bench_out" / "threat_report.md").exists()
