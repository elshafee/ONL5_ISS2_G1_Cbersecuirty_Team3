# System Architecture & Design

## 1. Architectural Pattern: Clean Architecture (Ports & Adapters)
The project follows **Clean Architecture** (Hexagonal / Ports & Adapters) so the core SOC detection logic, domain entities, and MITRE mapping remain decoupled from file parsers, scikit-learn/SHAP libraries, Ollama HTTP calls, and CLI/Streamlit UI layers.

```
src/soc_threat_consultant/
├── domain/            # Pure entities, enums, port interfaces (no external deps)
├── application/       # Use cases: pipeline orchestration, MITRE mapper, evaluator, validation
├── infrastructure/    # Adapters: PCAP/Zeek/Suricata ingestion, features, ML+SHAP, Ollama, exporters
└── presentation/      # CLI (argparse) and optional Streamlit dashboard
```

### Layer Responsibilities
1. **Domain (`domain/`)**
   - Entities: `ConnectionFlow`, `DnsQueryEvent`, `HttpEvent`, `AlertFinding`, `MlExplanation`, `IocItem`, `MitreTechnique`, `AiSummary`, `ValidationRecord`, `PipelineMetrics`, `ThreatReport`.
   - Ports (`Protocol` / ABCs): `TrafficIngestorPort`, `RuleEnginePort`, `FeatureExtractorPort`, `ThreatModelPort`, `LlmConsultantPort`, `ReportExporterPort`.
2. **Application (`application/`)**
   - `SocAnalysisPipeline` executes `UC1`–`UC5`:
     1. Ingest PCAP / Zeek logs (`FR1`) + run Suricata/Sigma rule engine (`FR6`).
     2. Extract connection, volume, port, and DNS lexical features (`FR2`).
     3. Score threats via ML models (`BeaconingDetector`, `DGADetector`, `ExfiltrationDetector`) + SHAP explanations (`FR3`–`FR5`, `FR7`).
     4. Map every finding to MITRE ATT&CK (`FR8`).
     5. Compare ML vs. rule-based detections (`FR12`).
     6. Generate local Ollama analyst summary tagged `PENDING_HUMAN_VALIDATION` (`FR10`, `FR11`).
     7. Export IOC list (CSV/JSON) and structured Threat Detection Report (`FR9`, `FR13`).
3. **Infrastructure (`infrastructure/`)**
   - **Ingestion:** Pure-Python binary `.pcap` parser + Zeek/Suricata CLI integration + offline Suricata/Sigma matcher.
   - **ML & Explainability:** `scikit-learn` (`RandomForestClassifier`, `IsolationForest`) + `SHAP` (`TreeExplainer` / permutation attribution fallback).
   - **LLM Consultant:** Local Ollama REST adapter (`localhost:11434`) with deterministic offline fallback template when Ollama is stopped.
   - **Exporters:** CSV, JSON, and Markdown SOC reports.
4. **Presentation (`presentation/`)**
   - `cli.py`: Commands `analyze`, `benchmark`, `validate`, `generate-samples`.
   - `dashboard.py`: Streamlit SOC Analyst & ML Threat Consultant dashboard (`FR14`).
