"""Optional Streamlit SOC Analyst & ML Threat Consultant Dashboard (FR14)."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pandas as pd
import streamlit as st

from soc_threat_consultant.domain.enums import ValidationStatus
from soc_threat_consultant.presentation.cli import build_default_pipeline


def run_dashboard() -> None:
    """Render the interactive SOC Threat Consultant Streamlit application."""
    st.set_page_config(page_title="SOC ML Threat Consultant", layout="wide")
    st.title("Network Traffic Analysis & C2/Exfiltration Detection — ML Threat Consultant")
    st.caption("DEPI Cybersecurity Graduation Project | Team ONL5_ISS2_G1_Cbersecuirty_Team3")

    uploaded = st.file_uploader("Upload PCAP file for offline analysis", type=["pcap"])
    sample_path = Path("pcaps/samples/mixed_soc_scenarios.pcap")
    use_sample = st.checkbox("Use bundled sample attack PCAP", value=sample_path.exists())

    target_path: Path | None = None
    if uploaded is not None:
        tmp = Path(tempfile.gettempdir()) / uploaded.name
        tmp.write_bytes(uploaded.getvalue())
        target_path = tmp
    elif use_sample and sample_path.exists():
        target_path = sample_path

    if target_path and st.button("Run SOC Pipeline", type="primary"):
        pipeline = build_default_pipeline(enable_live_ollama=False)
        report, _ = pipeline.run(target_path, Path("reports/dashboard_run"))

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Findings", len(report.findings))
        c2.metric("Extracted IOCs", len(report.iocs))
        c3.metric("Runtime (s)", f"{report.processing_seconds:.2f}")
        c4.metric("Protocols Seen", len(report.protocol_summary))

        st.subheader("Protocol Baseline Distribution")
        if report.protocol_summary:
            st.bar_chart(pd.Series(report.protocol_summary))

        st.subheader("Prioritized Threat Findings & Explainability")
        for f in report.findings:
            mitre = ", ".join(f"{m.technique_id} ({m.tactic})" for m in f.mitre)
            with st.expander(f"[{f.severity.value.upper()}] {f.title} — Risk {f.risk_score:.1f}/100"):
                st.write(f"**Source:** `{f.source.value}` | **MITRE ATT&CK:** {mitre}")
                st.write(f"**Hosts:** `{f.src_ip}` → `{f.dst_ip or f.domain}`")
                if f.top_features:
                    st.dataframe(
                        pd.DataFrame([tf.__dict__ for tf in f.top_features]),
                        use_container_width=True,
                    )

        st.subheader("Extracted IOCs")
        if report.iocs:
            st.dataframe(pd.DataFrame([i.to_dict() for i in report.iocs]), use_container_width=True)

        st.subheader("AI-Assisted Analyst Summaries (Human Validation Required)")
        for s in report.ai_summaries:
            st.warning(f"Status: {s.validation_status.value} | Model: {s.model_name}")
            st.markdown(s.content)
            st.selectbox(
                f"Validate {s.summary_id}",
                [v.value for v in ValidationStatus],
                key=s.summary_id,
            )


if __name__ == "__main__":
    run_dashboard()
