"""Command-line interface for the SOC Threat Consultant pipeline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..application.evaluator import compute_classification_metrics
from ..application.pipeline import SocAnalysisPipeline
from ..domain.enums import ValidationStatus
from ..infrastructure.features.extractor import NetworkFeatureExtractor
from ..infrastructure.ingestion.pcap_reader import PcapAndZeekIngestor
from ..infrastructure.ingestion.suricata_adapter import SuricataAndSigmaRuleEngine
from ..infrastructure.llm.ollama_client import OllamaConsultant
from ..infrastructure.ml.beaconing_detector import BeaconingDetector
from ..infrastructure.ml.consultant import MlThreatConsultant
from ..infrastructure.ml.dga_detector import DGADetector
from ..infrastructure.reporting.exporters import FileReportExporter
from ..infrastructure.samples.pcap_generator import generate_sample_pcaps


def build_default_pipeline(
    rules_path: Path | None = None,
    ollama_model: str = "llama3.2:3b",
    enable_live_ollama: bool = True,
) -> SocAnalysisPipeline:
    """Wire Clean Architecture dependencies into SocAnalysisPipeline."""
    default_rules = rules_path or Path("rules/suricata/soc_detections.rules")
    return SocAnalysisPipeline(
        ingestor=PcapAndZeekIngestor(),
        rule_engine=SuricataAndSigmaRuleEngine(rules_path=default_rules),
        feature_extractor=NetworkFeatureExtractor(),
        threat_model=MlThreatConsultant(),
        llm_consultant=OllamaConsultant(
            model_name=ollama_model,
            enable_live_ollama=enable_live_ollama,
        ),
        exporter=FileReportExporter(),
    )


def _cmd_generate_samples(args: argparse.Namespace) -> int:
    paths = generate_sample_pcaps(Path(args.out_dir))
    for label, path in paths.items():
        print(f"Generated {label}: {path}")
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    pipeline = build_default_pipeline(
        rules_path=Path(args.rules) if args.rules else None,
        ollama_model=args.ollama_model,
        enable_live_ollama=not args.offline_llm,
    )
    report, exported = pipeline.run(Path(args.pcap), Path(args.out_dir))
    print(f"Analysis complete in {report.processing_seconds:.3f}s | Findings: {len(report.findings)} | IOCs: {len(report.iocs)}")
    for kind, path in exported.items():
        print(f"  - {kind}: {path}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    """Evaluate KPI thresholds on labeled Beaconing & DGA test batches + sample PCAPs."""
    samples_dir = Path(args.samples_dir)
    if not (samples_dir / "mixed_soc_scenarios.pcap").exists():
        generate_sample_pcaps(samples_dir)

    # Evaluate DGA/DNS model F1 & FPR on held-out labeled test set
    dga = DGADetector()
    benign_eval = [
        ("docs.google.com", "A"), ("api.github.com", "A"), ("login.live.com", "A"),
        ("cdn.cloudflare.net", "A"), ("archive.ubuntu.com", "A"), ("pypi.org", "A"),
        ("news.bbc.co.uk", "A"), ("portal.azure.com", "A"), ("slack.com", "A"),
        ("mail.proton.me", "A"), ("status.aws.amazon.com", "A"), ("en.wikipedia.org", "A"),
    ]
    mal_eval = [
        ("xk9q7m2p8v4z1n6r.xyz", "A"), ("f8d2k9m3p7q1x4v2.top", "A"),
        ("9a8b7c6d5e4f3a2b.cc", "A"), ("q7w8e9r0t1y2u3i4.biz", "A"),
        ("a9f8c7d6e5b4a3f2e1d0c9b8a7f6e5d4.tunnel.example.com", "TXT"),
        ("deadbeefcafebabe1234567890abcdef.exfil.bad.cc", "TXT"),
        ("z4x8c2v6b9n1m3k5.info", "A"), ("m7n2b9v4c6x1z8q3.xyz", "A"),
    ]
    eval_pairs = benign_eval + mal_eval
    y_true_dga = [0] * len(benign_eval) + [1] * len(mal_eval)
    dga_probs = dga.score_domains(eval_pairs)
    y_pred_dga = [1 if p >= 0.65 else 0 for p in dga_probs]
    dga_metrics = compute_classification_metrics(y_true_dga, y_pred_dga)

    # Evaluate Beaconing detector recall & FPR on held-out labeled feature rows
    beacon = BeaconingDetector()
    beacon_rows = [
        {"cv_interval": 0.03, "mad_interval": 0.2, "size_cv": 0.05, "callback_count": 15, "is_external_dst": 1.0},
        {"cv_interval": 0.12, "mad_interval": 0.9, "size_cv": 0.10, "callback_count": 10, "is_external_dst": 1.0},
        {"cv_interval": 0.18, "mad_interval": 1.4, "size_cv": 0.15, "callback_count": 8, "is_external_dst": 1.0},
        {"cv_interval": 0.08, "mad_interval": 0.5, "size_cv": 0.04, "callback_count": 24, "is_external_dst": 1.0},
        {"cv_interval": 0.85, "mad_interval": 12.0, "size_cv": 0.90, "callback_count": 6, "is_external_dst": 1.0},
        {"cv_interval": 1.25, "mad_interval": 22.0, "size_cv": 1.10, "callback_count": 5, "is_external_dst": 0.0},
        {"cv_interval": 0.68, "mad_interval": 9.5, "size_cv": 0.60, "callback_count": 9, "is_external_dst": 1.0},
        {"cv_interval": 1.40, "mad_interval": 30.0, "size_cv": 1.30, "callback_count": 7, "is_external_dst": 1.0},
    ]
    y_true_beacon = [1, 1, 1, 1, 0, 0, 0, 0]
    y_pred_beacon = [1 if p >= 0.65 else 0 for p in beacon.score_batch(beacon_rows)]
    beacon_metrics = compute_classification_metrics(y_true_beacon, y_pred_beacon)

    pipeline = build_default_pipeline(enable_live_ollama=False)
    report, exported = pipeline.run(samples_dir / "mixed_soc_scenarios.pcap", Path(args.out_dir))

    summary = {
        "dga_metrics": dga_metrics.__dict__,
        "beaconing_metrics": beacon_metrics.__dict__,
        "mixed_pcap_runtime_sec": report.processing_seconds,
        "findings_count": len(report.findings),
        "ioc_count": len(report.iocs),
        "exported": {k: str(v) for k, v in exported.items()},
    }
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    status = ValidationStatus[args.status.upper()].value
    for summary in data.get("ai_summaries", []):
        summary["validation_status"] = status
        summary["analyst_name"] = args.analyst
        summary["analyst_notes"] = args.notes
    report_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Updated AI validation status to {status} by {args.analyst} in {report_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="soc-consultant",
        description="Network Traffic Analysis & C2/Exfiltration Detection for SOC with ML Threat Consultant",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate-samples", help="Generate synthetic baseline and attack PCAPs")
    p_gen.add_argument("--out-dir", default="pcaps/samples")
    p_gen.set_defaults(func=_cmd_generate_samples)

    p_ana = sub.add_parser("analyze", help="Analyze a PCAP file or Zeek log folder")
    p_ana.add_argument("--pcap", required=True, help="Path to .pcap file or Zeek log directory")
    p_ana.add_argument("--out-dir", default="reports/latest", help="Directory for IOC & report exports")
    p_ana.add_argument("--rules", default="", help="Optional path to Suricata rules file")
    p_ana.add_argument("--ollama-model", default="llama3.2:3b")
    p_ana.add_argument("--offline-llm", action="store_true", help="Skip live Ollama HTTP call and use local template")
    p_ana.set_defaults(func=_cmd_analyze)

    p_bench = sub.add_parser("benchmark", help="Run KPI benchmark and mixed-scenario validation")
    p_bench.add_argument("--samples-dir", default="pcaps/samples")
    p_bench.add_argument("--out-dir", default="reports/sample_run")
    p_bench.set_defaults(func=_cmd_benchmark)

    p_val = sub.add_parser("validate", help="Record human validation of AI summaries in a JSON report")
    p_val.add_argument("--report", required=True, help="Path to threat_report.json")
    p_val.add_argument("--status", choices=["approved", "edited", "rejected"], required=True)
    p_val.add_argument("--analyst", required=True)
    p_val.add_argument("--notes", default="")
    p_val.set_defaults(func=_cmd_validate)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
