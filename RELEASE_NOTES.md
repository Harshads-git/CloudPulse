# Release Notes: CloudPulse Enterprise Platform

## Version 2.0.0 (Enterprise SecOps & Adaptive MLOps Release)
**Release Date:** December 19, 2026  
**Status:** Production-Hardened & Offline-Ready | 168/168 Automated Tests Passing  
**Git Tag:** `v2.0.0`

---

### 🚀 Major Enterprise Upgrades (Days 16–30)

1. **Universal Multi-Cloud Log Ingestion & Offline Forensics CLI ([`ingest/`](ingest/))**
   - Real-world parsers for **AWS VPC Flow Logs (v2 & header-driven v5)**, **AWS ALB Access Logs**, and **AWS CloudTrail JSON/JSONL/S3 `.gz` bundles** (`POST /ingest/raw`).
   - Standalone offline replay CLI (`cloudpulse-ingest` / `python -m ingest.cli`) supporting directory recursion, `.gz` decompression, `--baseline` calibration, `--output-json`, and `--fail-on-threat` CI/CD exit codes.
   - Measured parsing throughput: **16,666.7 raw logs/sec**.

2. **Active Autonomous SOAR & Cloud Defense Adapters ([`engine/soar.py`](engine/soar.py), [`engine/soar_adapters.py`](engine/soar_adapters.py))**
   - Action dispatcher with deterministic SHA-256 TTL **Idempotency Guards**, reversible **Rollback Registry**, durable JSONL audit logs, **Dry-Run Mode**, and **Human-in-the-Loop Approval Queues** (`PENDING_APPROVAL`).
   - Native adapters for **AWS WAFv2 IPSets & Rate-Based Rules** (with `LockToken` concurrency), **Linux `iptables`/`ip6tables`/`nftables`** rule scripts, and **Kubernetes `networking.k8s.io/v1` `NetworkPolicy`** quarantine YAML manifests.
   - Interactive Streamlit **🛡️ SOAR Remediation Center** and `/soar/*` REST endpoints.

3. **MITRE ATT&CK Mapping & Threat Hunting Workbench ([`engine/mitre.py`](engine/mitre.py), [`dashboard/components/threat_hunting.py`](dashboard/components/threat_hunting.py))**
   - Formal evidence-scored mapping across **7 Enterprise Tactics** and **9 Cloud Techniques** (`T1498`, `T1499`, `T1110.004`, `T1110.003`, `T1078.004`, `T1595.002`, `T1580`, `T1530`, `T1048`), with **ATT&CK Navigator v4.5** JSON layer export.
   - Visual 7-tactic heatmap matrix and structured SOC hunt query workbench (`severity>=HIGH technique:T1498 request_count>500`).

4. **Concept Drift Detection & Zero-Downtime Adaptive Calibration ([`engine/drift.py`](engine/drift.py), [`engine/calibration.py`](engine/calibration.py))**
   - Bidirectional scale-normalized **Page-Hinkley** sequential change-point test + **Two-Sample Kolmogorov-Smirnov (KS)** distribution divergence tracker.
   - Zero-downtime shadow-model atomic hot-swap (`AdaptiveCalibrationManager`) refreshing Isolation Forest, Tier-1 MAD/EWMA buffers, and Tree-SHAP background statistics while blocking attack poisoning via strict security guardrails.

5. **Enterprise RBAC Security, Observability, SIEM & DevSecOps CI/CD**
   - **Security ([`api/security.py`](api/security.py)):** Zero-dependency RFC 7519 **HS256 JWT** (`jti` revocation), **PBKDF2-HMAC-SHA256** prefix-tagged API keys, and 3-tier **RBAC** (`VIEWER < ANALYST < ADMIN`, toggled via `CLOUDPULSE_AUTH_ENABLED`).
   - **Observability ([`observability/telemetry.py`](observability/telemetry.py)):** Standard `/prometheus/metrics` (Exposition Format v0.0.4) and **W3C `traceparent` OpenTelemetry** nested span tracing across pipeline hops (`/observability/traces`).
   - **SIEM & STIX 2.1 ([`cloud/siem.py`](cloud/siem.py)):** OASIS **STIX 2.1** JSON bundle exporter + HMAC-SHA256-signed webhooks for **Splunk HEC**, **Elastic ECS v8**, and **Microsoft Sentinel**.
   - **GitHub Actions CI/CD ([`.github/workflows/`](.github/workflows/)):** Multi-OS/Python matrix (`3.10–3.12`), Ruff lint, Mypy static typing, Bandit SAST scan, Docker build verification, and automated offline forensic gate.

### 📊 Measured Enterprise v2.0.0 Benchmark Results

| Stage | Mean Latency | P95 Latency | Notes |
| :--- | :---: | :---: | :--- |
| **Universal Log Parse (300 mixed logs)** | **18.000 ms** | **18.792 ms** | 16,666.7 logs/sec |
| **Window Aggregation (300 events)** | **1.224 ms** | **1.328 ms** | Sliding 60s windows |
| **Ensemble + Tree-SHAP XAI (per window)** | **10.546 ms** | **12.504 ms** | Dual-tier + TreeExplainer |
| **Concept Drift Observe (PH + KS)** | **0.587 ms** | **2.122 ms** | Per-window check |
| **MITRE ATT&CK Mapping** | **0.049 ms** | **0.066 ms** | Multi-technique scoring |
| **SOAR Dispatch & Rollback** | **0.273 ms** | **0.412 ms** | Idempotent + reversible |
| **STIX 2.1 & Elastic ECS Export** | **0.229 ms** | **0.332 ms** | OASIS 2.1 + ECS v8 |
| **End-to-End Enterprise Throughput** | **5,512.5 events/sec** | — | All modules active |

---

## Version 1.0.0 (Production & Defense Release)
**Release Date:** October 22, 2026  
**Status:** Certified Demo-Ready | 100% Test Pass Rate (112/112 tests)  
**Git Tag:** `v1.0.0`

### Key Capabilities Delivered in v1.0.0:
1. Event-Driven Telemetry Ingestion & Diurnal Modeling (`60s` rolling windows, `10s` hops).
2. Dual-Tier Detection Architecture: Tier 1 MAD/EWMA (`0.43 ms`) + Tier 2 Isolation Forest (`9.26 ms`) with `100%` Recall & `0.859` F1.
3. Novelty Tree-SHAP XAI Attribution (`3.32 ms`) + Semantic Reasoning & Playbooks.
4. Zero-Cost Local Emulation & AWS Boto3 / LocalStack Drivers (SQS, DynamoDB, S3).
5. Interactive Streamlit Operations Dashboard + Hardened Multi-Stage Docker Compose Stack.
