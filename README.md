# CloudPulse v2.0.0 — Enterprise Cloud Threat Detection, SOAR & Adaptive MLOps Platform

[![Build Status](https://img.shields.io/badge/Build-168%20Tests%20Passing-success.svg)](#)
[![Release](https://img.shields.io/badge/Release-v2.0.0%20Enterprise-38BDF8.svg)](#)
[![Python Version](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.14-blue.svg)](#)
[![Explainable AI](https://img.shields.io/badge/XAI-Tree--SHAP%20+%20MITRE%20ATT%26CK-orange.svg)](#)
[![SOAR](https://img.shields.io/badge/SOAR-WAFv2%20%7C%20iptables%20%7C%20K8s-red.svg)](#)
[![MLOps](https://img.shields.io/badge/MLOps-Page--Hinkley%20+%20KS%20Drift-purple.svg)](#)
[![Observability](https://img.shields.io/badge/Observability-Prometheus%20+%20OTel-009688.svg)](#)
[![SIEM](https://img.shields.io/badge/Threat%20Intel-STIX%202.1%20+%20ECS-2496ED.svg)](#)

> **Monitoring the Heartbeat of Cloud Telemetry with Transparent AI Defense, Active SOAR Containment, and Adaptive MLOps.**

**CloudPulse** is a production-grade, 100% offline-capable cloud security platform that ingests real-world cloud logs (**AWS VPC Flow v2/v5, ALB, CloudTrail**), detects volumetric and contextual cyberattacks in real time via a **Dual-Tier ML Ensemble + Tree-SHAP XAI**, maps adversary tactics to **MITRE ATT&CK**, executes reversible **Active SOAR** defenses (**AWS WAFv2, Linux `iptables`/`nftables`, Kubernetes `NetworkPolicy`**), self-calibrates against **Concept Drift**, and exports **OASIS STIX 2.1**, **Prometheus**, and **OpenTelemetry** telemetry.

---

## 🏛️ Enterprise v2.0.0 System Architecture

```mermaid
flowchart TD
    subgraph Ingestion ["1. Universal Log Ingestion & Forensic CLI"]
        A["Raw Cloud Logs\n(VPC Flow v2/v5, ALB, CloudTrail .gz)"] -->|POST /ingest/raw or CLI| B["UniversalLogIngestor\n(16,666+ logs/sec)"]
        B -->|Queue Buffer| C["Message Queue Driver\n(In-Memory or AWS SQS + DLQ)"]
    end

    subgraph Windowing ["2. Temporal Windowing & Drift Monitor"]
        C -->|Rolling 60s / 10s Hop| D["13-Dim Feature Vectorizer"]
        D --> E["ConceptDriftMonitor\n(Page-Hinkley + Two-Sample KS Test)"]
        E -->|DRIFT_DETECTED + Anti-Poisoning| F["AdaptiveCalibrationManager\n(Zero-Downtime Hot-Swap)"]
    end

    subgraph Detection ["3. Dual-Tier Detection & Explainable AI"]
        D --> G["Tier 1: MAD Z-Score & EWMA\n(< 0.5 ms Fast Path)"]
        D --> H["Tier 2: Isolation Forest\n(9.2 ms Multivariate AI)"]
        G & H --> I["Hybrid Ensemble (100% Recall)"]
        I -->|Anomaly| J["Tree-SHAP Explainer (3.3 ms)\n+ MITRE ATT&CK Mapper"]
    end

    subgraph Response ["4. Active SOAR & Threat Intelligence"]
        J --> K["SOARDispatcher\n(SHA-256 Idempotency + Rollback)"]
        K --> L["AWS WAFv2 | iptables/nftables | K8s NetworkPolicy"]
        J --> M["STIX 2.1 Bundle Exporter\n& HMAC SIEM Webhooks (Splunk / Elastic ECS)"]
    end

    subgraph Platform ["5. Enterprise Security, Observability & UI"]
        N["RBAC Security (HS256 JWT + PBKDF2 API Keys)"] --> B & I & K
        O["Prometheus (/prometheus/metrics) + W3C OpenTelemetry Traces"] --> Platform
        J & K --> P["Streamlit Cyber Operations Workbench (localhost:8501)\nSimulator • SOAR Center • MITRE Matrix • Threat Hunting"]
    end
```

---

## 🌟 Core Capabilities & Enterprise Modules

| Pillar | Capability | Key Engineering Implementation |
| :--- | :--- | :--- |
| **1. Universal Ingestion** | Real-world AWS log normalization & CLI replay | [`ingest/parsers.py`](ingest/parsers.py), [`ingest/cli.py`](ingest/cli.py) (`cloudpulse-ingest`), `POST /ingest/raw` |
| **2. Dual-Tier + XAI** | MAD/EWMA + Isolation Forest + Tree-SHAP | [`engine/zscore_filter.py`](engine/zscore_filter.py), [`engine/isolation_forest.py`](engine/isolation_forest.py), [`engine/explainability.py`](engine/explainability.py) |
| **3. Active SOAR** | Idempotent, reversible cloud containment + approval queue | [`engine/soar.py`](engine/soar.py), [`engine/soar_adapters.py`](engine/soar_adapters.py), [`dashboard/components/soar_center.py`](dashboard/components/soar_center.py) |
| **4. MITRE & Hunting** | 7-Tactic MITRE ATT&CK Matrix, Navigator v4.5, SOC query DSL | [`engine/mitre.py`](engine/mitre.py), [`dashboard/components/threat_hunting.py`](dashboard/components/threat_hunting.py) |
| **5. Adaptive MLOps** | Page-Hinkley + KS Drift + anti-poisoning online hot-swap | [`engine/drift.py`](engine/drift.py), [`engine/calibration.py`](engine/calibration.py) |
| **6. Enterprise Security** | RFC 7519 HS256 JWT (`jti` revocation), PBKDF2 API Keys, RBAC | [`api/security.py`](api/security.py) (`VIEWER < ANALYST < ADMIN`) |
| **7. Observability & SIEM** | Prometheus v0.0.4, W3C OTel traces, STIX 2.1, Splunk/ECS webhooks | [`observability/telemetry.py`](observability/telemetry.py), [`cloud/siem.py`](cloud/siem.py) |
| **8. DevSecOps CI/CD** | Ruff lint, Mypy strict types, Bandit SAST, cross-OS Pytest matrix | [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`.github/workflows/forensic-gate.yml`](.github/workflows/forensic-gate.yml) |

---

## 🌐 100% Offline Localhost Web Workbench (`localhost:8501`)

Launch the modern dark-glassmorphic operations UI with **zero internet connection** and **zero cloud dependencies**:

```bash
# Windows 1-Click Launcher:
launch_website.bat

# Or Windows PowerShell:
.\run_website.ps1

# Or Linux / macOS / Direct CLI:
streamlit run dashboard/app.py --server.port 8501
```

### Interactive Dashboard Tabs:
1. **`🎮 Live Input → Output Simulator`:** Adjust live telemetry sliders or click attack presets (`Nominal`, `DDoS`, `Credential Stuffing`, `Off-Hour Probing`, `Data Exfiltration`) to watch the Risk Gauge, Dual-Tier Arbitration, Tree-SHAP bar chart, and MITRE/Mitigation Playbooks compute in real time.
2. **`🛡️ SOAR Remediation Center`:** Toggle Safe Dry-Run vs. Live Autonomous Mode, test human-in-the-loop analyst approval queues, inspect generated **Kubernetes `NetworkPolicy` YAML**, **`iptables`/`nftables` rules**, and **AWS WAFv2 JSON**, and trigger **1-Click Rollbacks**.
3. **`🎯 Threat Hunting & MITRE`:** Explore the live 7-tactic MITRE ATT&CK matrix heatmap, export **ATT&CK Navigator v4.5** layers, and execute structured hunt queries (`severity>=HIGH technique:T1498 request_count>500`).
4. **`📊 Pipeline & Telemetry Timeline`**, **`🔍 XAI Attribution Deep Dive`**, **`⚡ Attack Injection Center`**, and **`🏛️ System Architecture`**.

> 📖 See [`docs/RECRUITER_DEMO_GUIDE.md`](docs/RECRUITER_DEMO_GUIDE.md) for a structured 5-minute walkthrough script.

---

## 🚀 Quickstart, CLI Forensics & Docker Deployment

### 1. Offline Forensic Log Replay CLI (`cloudpulse-ingest`)
Analyze real AWS VPC Flow (v2/v5), ALB, and `.json.gz` CloudTrail files from the terminal or CI/CD pipelines:
```bash
python -m ingest.cli ./logs --recursive --output-json report.json --fail-on-threat
```

### 2. FastAPI Detection & SOAR Engine (Optional RBAC Strict Mode)
```bash
# Local development mode (zero auth friction):
uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload

# Production RBAC strict lockdown mode (401/403 enforcement):
CLOUDPULSE_AUTH_ENABLED=true uvicorn api.main:app --host 0.0.0.0 --port 8000
```
- Swagger OpenAPI UI: [http://localhost:8000/docs](http://localhost:8000/docs)
- Prometheus Metrics: [http://localhost:8000/prometheus/metrics](http://localhost:8000/prometheus/metrics)

### 3. Full Container Stack (LocalStack + Provisioner + API + Dashboard)
```bash
docker compose -f docker/docker-compose.yml up --build -d
docker compose -f docker/docker-compose.yml down -v
```

---

## 📊 Verified Performance & Accuracy Benchmarks

### 1. Enterprise v2.0.0 End-to-End Pipeline Benchmark (`make benchmark-enterprise`)
Measured across 1,500 mixed AWS VPC Flow, ALB, and CloudTrail logs with **all enterprise modules enabled**:

| Pipeline Stage | Mean Latency | P95 Latency | Throughput / Notes |
| :--- | :---: | :---: | :--- |
| **Universal Cloud Log Parsing** (`300 logs/batch`) | `18.000 ms` | `18.792 ms` | **`16,666.7 logs/sec`** |
| **Temporal Window Aggregation** (`300 events`) | `1.224 ms` | `1.328 ms` | Sliding `60s` windows |
| **Dual-Tier Ensemble + Tree-SHAP XAI** (`per window`) | `10.546 ms` | `12.504 ms` | Tier 1 + iForest + SHAP |
| **Concept Drift Check** (`Page-Hinkley + KS`) | `0.587 ms` | `2.122 ms` | Per-window drift telemetry |
| **MITRE ATT&CK Mapping** | `0.049 ms` | `0.066 ms` | Multi-technique scoring |
| **SOAR Dispatch & Rollback** | `0.273 ms` | `0.412 ms` | Idempotent + reversible |
| **STIX 2.1 & Elastic ECS Export** | `0.229 ms` | `0.332 ms` | OASIS 2.1 + ECS v8 |
| **Prometheus Exposition Render** | `0.053 ms` | `0.076 ms` | Format v0.0.4 |
| **Full Enterprise Pipeline Throughput** | — | — | **`5,512.5 events/sec`** |

### 2. Multi-Vector Threat Detection Accuracy
| Threat Attack Vector | Tier 1 (MAD/EWMA) | Tier 2 (iForest) | Hybrid Threat Ensemble |
| :--- | :---: | :---: | :---: |
| **High Volumetric HTTP Flood (DDoS)** | 20.6% | 97.8% | **100.0%** |
| **Credential Stuffing & Auth Failure** | 21.7% | 97.8% | **100.0%** |
| **Off-Hour Reconnaissance Probing** | 22.0% | 97.8% | **100.0%** |
| **Massive Data Exfiltration** | 41.0% | 97.8% | **100.0%** |
| **Overall Ensemble F1-Score** | 0.390 | 0.848 | **0.859** |

---

## 📡 Complete REST API Reference

| Category | Method & Endpoint | Description | RBAC Role |
| :--- | :--- | :--- | :--- |
| **Core** | `GET /`, `GET /health`, `GET /metrics` | Metadata, subsystem readiness, and KPI counters | Public / `VIEWER` |
| **Ingestion** | `POST /ingest`, `POST /ingest/batch`, `POST /ingest/raw` | Single, batch, & raw VPC/ALB/CloudTrail ingestion | `ANALYST` |
| **Detection & XAI** | `POST /detect`, `GET /alerts`, `GET /xai/waterfall/{id}` | Dual-tier detection, alert query, & SHAP waterfall | `ANALYST` / `VIEWER` |
| **Active SOAR** | `POST /soar/dispatch`, `/approve/{id}`, `/rollback/{id}`, `GET /soar/audit` | Plan, approve, execute, & undo defenses | `ADMIN` (`GET`: `VIEWER`) |
| **MITRE Intel** | `GET /intel/mitre/catalog`, `/coverage`, `/navigator`, `/alert/{id}` | ATT&CK mapping & Navigator v4.5 layer export | `VIEWER` |
| **Adaptive MLOps** | `GET /mlops/status`, `POST /mlops/observe`, `POST /mlops/recalibrate` | Drift inspection & zero-downtime recalibration | `ANALYST` (`recalibrate`: `ADMIN`) |
| **Security** | `POST /auth/token`, `/auth/revoke`, `GET /auth/me`, `/auth/keys` | HS256 JWT issuance/revocation & API key registry | Public / `ADMIN` |
| **Observability** | `GET /prometheus/metrics`, `GET /observability/traces` | Prometheus v0.0.4 scrape & W3C OTel spans | Public / `VIEWER` |
| **SIEM & STIX 2.1** | `GET /siem/stix/bundle`, `POST /siem/webhooks`, `POST /siem/dispatch` | STIX 2.1 export & HMAC-signed SIEM webhooks | `VIEWER` / `ADMIN` |
| **Stress Test** | `POST /inject` | Inject parameterized synthetic attacks into queue | `ADMIN` |

---

## 📁 Repository Structure

```
temporal-threat-detector/
├── .github/workflows/             # DevSecOps CI/CD (ci.yml) & Offline Forensic Gate
├── api/                           # FastAPI REST API, Pydantic v2 schemas, JWT/RBAC security
├── ingest/                        # Universal VPC/ALB/CloudTrail parsers & `cloudpulse-ingest` CLI
├── engine/                        # Windowing, MAD/EWMA, iForest, Tree-SHAP, MITRE, SOAR, Drift & Calibration
├── observability/                 # Zero-dependency Prometheus v0.0.4 exporter & W3C OpenTelemetry tracer
├── cloud/                         # SQS/DynamoDB/S3/LocalStack drivers, STIX 2.1 & HMAC SIEM webhooks
├── dashboard/                     # 100% Offline Streamlit UI (Simulator, SOAR Center, Threat Hunting, Timeline)
├── benchmarks/                    # Latency, multi-vector accuracy, and Enterprise v2.0 benchmark runners
├── docker/                        # Hardened multi-stage Dockerfile & LocalStack docker-compose stack
├── docs/                          # ARCHITECTURE.md, RECRUITER_DEMO_GUIDE.md, VIVA_PRESENTATION_GUIDE.md
├── tests/                         # 168 automated unit, security, CI, and E2E integration tests
├── pyproject.toml                 # Packaging, cloudpulse-ingest entrypoint, Ruff/Mypy/Bandit/Pytest config
└── launch_website.bat             # 1-click 100% Offline Localhost Website launcher
```

---

## 🧪 Automated Tests & DevSecOps Gates

```bash
# Run complete 168-test suite
python -m pytest tests/ -v

# Run full local DevSecOps quality & security pipeline (Ruff + Mypy + Bandit + Pytest)
make ci
```
