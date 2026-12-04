"""Main SOC Analysis Pipeline orchestrating UC1–UC5 and FR1–FR13."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ..domain.entities import AlertFinding, IocItem, ThreatReport
from ..domain.enums import IocType
from ..domain.net_utils import is_external_ip
from ..domain.ports import (
    FeatureExtractorPort,
    LlmConsultantPort,
    ReportExporterPort,
    RuleEnginePort,
    ThreatModelPort,
    TrafficIngestorPort,
)
from .evaluator import compare_detections
from .mitre_mapper import MitreMapper


def extract_iocs(findings: list[AlertFinding]) -> list[IocItem]:
    """Deduplicate and extract actionable IOCs from alert findings (FR9)."""
    seen: set[tuple[str, IocType]] = set()
    iocs: list[IocItem] = []

    for finding in sorted(findings, key=lambda f: f.risk_score, reverse=True):
        candidates: list[tuple[str, IocType, str]] = []
        if finding.dst_ip and is_external_ip(finding.dst_ip):
            candidates.append((finding.dst_ip, IocType.IP, f"Destination IP in {finding.title}"))
        if finding.src_ip:
            candidates.append((finding.src_ip, IocType.IP, f"Source host in {finding.title}"))
        if finding.domain:
            candidates.append((finding.domain, IocType.DOMAIN, f"Suspicious domain in {finding.title}"))
        if finding.dst_port and finding.dst_port not in (80, 443, 53):
            candidates.append((str(finding.dst_port), IocType.PORT, f"Port observed in {finding.title}"))
        uri = finding.evidence.get("uri")
        if isinstance(uri, str) and uri:
            candidates.append((uri, IocType.URL, f"Suspicious HTTP URI in {finding.title}"))

        for value, ioc_type, context in candidates:
            key = (value, ioc_type)
            if key not in seen:
                seen.add(key)
                iocs.append(
                    IocItem(
                        indicator=value,
                        ioc_type=ioc_type,
                        threat_category=finding.category,
                        risk_score=finding.risk_score,
                        source=finding.source,
                        context=context,
                    )
                )
    return iocs


class SocAnalysisPipeline:
    """End-to-end orchestration of PCAP ingestion, ML scoring, rules, MITRE, AI & reporting."""

    def __init__(
        self,
        ingestor: TrafficIngestorPort,
        rule_engine: RuleEnginePort,
        feature_extractor: FeatureExtractorPort,
        threat_model: ThreatModelPort,
        llm_consultant: LlmConsultantPort,
        exporter: ReportExporterPort,
        mitre_mapper: MitreMapper | None = None,
    ) -> None:
        self._ingestor = ingestor
        self._rule_engine = rule_engine
        self._feature_extractor = feature_extractor
        self._threat_model = threat_model
        self._llm_consultant = llm_consultant
        self._exporter = exporter
        self._mitre_mapper = mitre_mapper or MitreMapper()

    def run(self, source_path: Path, out_dir: Path | None = None) -> tuple[ThreatReport, dict[str, Path]]:
        """Execute full analysis pipeline on a PCAP file or Zeek log directory."""
        start = time.perf_counter()

        traffic = self._ingestor.ingest(source_path)
        rule_findings = self._rule_engine.detect(traffic, source_path)
        features = self._feature_extractor.extract(traffic)
        ml_findings = self._threat_model.predict_and_explain(features)

        all_findings = sorted(
            ml_findings + rule_findings,
            key=lambda f: f.risk_score,
            reverse=True,
        )
        self._mitre_mapper.enrich_findings(all_findings)

        iocs = extract_iocs(all_findings)
        comparison = compare_detections(all_findings)
        ai_summaries = self._llm_consultant.summarize_findings(
            all_findings,
            [ioc.to_dict() for ioc in iocs],
        )

        elapsed = round(time.perf_counter() - start, 4)
        report = ThreatReport(
            report_id=str(uuid.uuid4())[:8],
            generated_at=datetime.now(timezone.utc).isoformat(),
            input_file=str(source_path),
            processing_seconds=elapsed,
            protocol_summary=traffic.protocol_counts,
            findings=all_findings,
            iocs=iocs,
            ai_summaries=ai_summaries,
            comparison=comparison,
            warnings=traffic.parse_errors,
        )

        exported_paths: dict[str, Path] = {}
        if out_dir is not None:
            exported_paths = self._exporter.export(report, out_dir)

        return report, exported_paths
