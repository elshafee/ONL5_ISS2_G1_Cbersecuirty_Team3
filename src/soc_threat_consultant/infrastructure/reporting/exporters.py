"""Structured IOC (CSV/JSON) and SOC Threat Detection Report (Markdown/JSON) exporters (FR9, FR13)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from ...domain.entities import ThreatReport
from ...domain.ports import ReportExporterPort


class FileReportExporter(ReportExporterPort):
    """Writes SOC findings, IOC lists, AI validation states, and metrics to disk."""

    def export(self, report: ThreatReport, out_dir: Path) -> dict[str, Path]:
        """Export iocs.csv, iocs.json, threat_report.json, and threat_report.md."""
        out_dir.mkdir(parents=True, exist_ok=True)
        paths: dict[str, Path] = {}

        # 1. IOC JSON
        ioc_json_path = out_dir / "iocs.json"
        ioc_json_path.write_text(
            json.dumps([ioc.to_dict() for ioc in report.iocs], indent=2),
            encoding="utf-8",
        )
        paths["iocs_json"] = ioc_json_path

        # 2. IOC CSV
        ioc_csv_path = out_dir / "iocs.csv"
        with ioc_csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(
                fh,
                fieldnames=["indicator", "ioc_type", "threat_category", "risk_score", "source", "context"],
            )
            writer.writeheader()
            for ioc in report.iocs:
                row = ioc.to_dict()
                row["ioc_type"] = ioc.ioc_type.value
                row["threat_category"] = ioc.threat_category.value
                row["source"] = ioc.source.value
                writer.writerow(row)
        paths["iocs_csv"] = ioc_csv_path

        # 3. Full JSON report
        report_json_path = out_dir / "threat_report.json"
        report_json_path.write_text(
            json.dumps(report.to_dict(), indent=2, default=str),
            encoding="utf-8",
        )
        paths["report_json"] = report_json_path

        # 4. SOC Markdown Executive & Technical Report
        report_md_path = out_dir / "threat_report.md"
        report_md_path.write_text(self._render_markdown(report), encoding="utf-8")
        paths["report_md"] = report_md_path

        return paths

    @staticmethod
    def _render_markdown(report: ThreatReport) -> str:
        lines = [
            f"# SOC Threat Detection Report (`{report.report_id}`)",
            f"- **Generated (UTC):** {report.generated_at}",
            f"- **Input Source:** `{report.input_file}`",
            f"- **Pipeline Runtime:** {report.processing_seconds:.3f}s",
            f"- **Total Findings:** {len(report.findings)} | **Extracted IOCs:** {len(report.iocs)}",
            "",
            "## 1. Executive Summary & Protocol Baseline",
            "| Protocol | Packet / Flow Count |",
            "|---|---|",
        ]
        for proto, cnt in sorted(report.protocol_summary.items()):
            lines.append(f"| {proto} | {cnt} |")

        if report.comparison:
            comp = report.comparison
            lines.extend(
                [
                    "",
                    "## 2. ML Threat Consultant vs. Rule-Based Detection Comparison",
                    f"- **ML Findings:** {comp.ml_finding_count}",
                    f"- **Rule Findings (Suricata/Sigma):** {comp.rule_finding_count}",
                    f"- **Overlapping Categories:** {', '.join(comp.overlap_categories) or 'None'}",
                    f"- **ML-Only Categories:** {', '.join(comp.ml_only_categories) or 'None'}",
                    f"- **Rule-Only Categories:** {', '.join(comp.rule_only_categories) or 'None'}",
                ]
            )

        lines.extend(["", "## 3. Detailed Findings & MITRE ATT&CK Mapping"])
        for f in report.findings:
            mitre_str = ", ".join(f"{m.technique_id} ({m.tactic})" for m in f.mitre) or "Unmapped"
            lines.append(
                f"### [{f.severity.value.upper()}] {f.title} — Risk Score: `{f.risk_score:.1f}/100`"
            )
            lines.append(
                f"- **Source:** `{f.source.value}` | **MITRE ATT&CK:** {mitre_str} | **Validation:** `{f.validation_status.value}`"
            )
            lines.append(
                f"- **Hosts:** `{f.src_ip}` -> `{f.dst_ip or f.domain}` | **Protocol:** `{f.protocol.value}`"
            )
            if f.top_features:
                feat_str = "; ".join(
                    f"`{tf.feature_name}={tf.value}` (SHAP/contrib `{tf.contribution:+.3f}`)"
                    for tf in f.top_features
                )
                lines.append(f"- **Explainability (Top Features):** {feat_str}")
            lines.append("")

        lines.append("## 4. AI-Assisted Analyst Summaries (Human Validation Tracked)")
        for s in report.ai_summaries:
            lines.extend(
                [
                    f"### Summary `{s.summary_id}` (`{s.prompt_name}`) — Status: `{s.validation_status.value}`",
                    f"- **Model:** `{s.model_name}` | **Fallback Used:** `{s.used_fallback}`",
                    "",
                    s.content,
                    "",
                ]
            )

        lines.extend(
            [
                "## 5. Remediation & Detection Recommendations",
                "1. Block high-risk external C2/exfiltration IPs and DGA domains at firewall and DNS sinkhole.",
                "2. Deploy `rules/suricata/soc_detections.rules` and `rules/sigma/sigma_rules.yml` into alert/IPS pipeline.",
                "3. Investigate compromised internal endpoints for persistence mechanisms (web shells / scheduled tasks).",
            ]
        )
        return "\n".join(lines)
