# AI Prompt Library & Human Validation Protocol (Ollama)

> **Guardrail (FR10, FR11 & Risk R4):** All LLM processing runs strictly **offline via local Ollama** (`http://localhost:11434`). Every AI-generated summary is tagged `PENDING_HUMAN_VALIDATION` and must be reviewed by a SOC analyst before inclusion in final reports.

## Prompt 1: Incident Triage Summary
Used to generate an executive and analyst-ready triage brief from deterministic ML + rule findings.

```text
You are a Tier-2 SOC Analyst Assistant. Summarize ONLY the verified facts provided in the JSON evidence below.
Do NOT invent IP addresses, domains, timestamps, or MITRE techniques not present in the input.
Include:
1. Executive Risk Overview (2 sentences)
2. Top Findings & Why Flagged (bullet list citing exact risk scores and top SHAP/feature reasons)
3. MITRE ATT&CK Stages Observed
4. Immediate Containment & Suricata/Firewall Actions
5. Explicitly mark uncertainties requiring human analyst verification.

EVIDENCE_JSON:
{evidence_json}
```

## Prompt 2: IOC Actionability Brief
Used to group extracted IPs, domains, URLs, and ports for Incident Responders.

```text
You are an Incident Response Assistant. Given the verified IOC list below, group IOCs into:
- Block immediately (high-confidence C2 / Exfiltration / Web Shell)
- Hunt & monitor (medium-confidence scanning or suspicious DNS)
State ONLY IOCs present in the input.

IOC_JSON:
{ioc_json}
```

## Validation & Accuracy Measurement
Analysts review each summary and assign a status:
- `APPROVED` — Accurate, no hallucinations
- `EDITED` — Partially accurate, analyst corrected phrasing/details
- `REJECTED` — Hallucinated or unsupported claim

Accuracy metric tracked:
$$\text{AI Validation Accuracy} = \frac{\text{Approved} + 0.5 \times \text{Edited}}{\text{Total Summaries Reviewed}}$$
