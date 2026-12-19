# CloudPulse v2.0.0 — Recruiter & Engineering Manager Demo Guide

**5-Minute Live Walkthrough of an End-to-End Cloud Security, Active SOAR, & Adaptive MLOps Platform**

> **Elevator Pitch (30 Seconds):**  
> *"CloudPulse is an enterprise cloud workload threat detection and active response platform. It parses raw AWS VPC Flow, ALB, and CloudTrail logs at 16,600+ logs/sec, catches both volumetric floods and stealthy multivariate attacks with 100% recall via a dual-tier MAD/EWMA + Isolation Forest ensemble, explains every alert mathematically via Tree-SHAP and MITRE ATT&CK, mitigates threats automatically via AWS WAFv2, iptables, and Kubernetes NetworkPolicies, and adapts its own ML baseline online using Page-Hinkley and KS-test drift detection — all verified across 168 automated tests and CI/CD SAST gates."*

---

## 1. Two-Command Launch (100% Offline, Zero Cloud Cost)

```bash
# Option A: 1-Click Windows Localhost Web Workbench (http://localhost:8501)
launch_website.bat

# Option B: Direct Cross-Platform Launch
python -m streamlit run dashboard/app.py --server.port 8501
```

---

## 2. Live UI Demonstration Flow (3 Minutes)

### Minute 1: `🎮 Live Input → Output Simulator` (Dual-Tier + SHAP XAI)
1. Click **`🟢 Nominal Baseline`** ➔ **`🔥 RUN DUAL-TIER THREAT DETECTION PIPELINE`**:
   - Show the **Green Threat Risk Gauge (5.0 / 100)** and unanimous `NORMAL` verdicts across Tier 1 & Tier 2 (proving low false-positive calibration).
2. Click **`🌊 DDoS HTTP Flood`** ➔ Run Pipeline:
   - Point out the **Red Gauge (> 90 / 100)**, **Hybrid Ensemble Confirmation**, **Horizontal Tree-SHAP Attribution Chart**, **Plain-English Narrative**, and **Automated Mitigation Playbook**.

### Minute 2: `🛡️ SOAR Remediation Center` (Active Cloud Defense & Rollback)
1. Switch to **`🛡️ SOAR Remediation Center`**.
2. Demonstrate **Safe Dry-Run Mode** first: preview generated **AWS WAFv2 RateBasedRule JSON** and **`iptables`/`nftables` rules**.
3. Toggle **Require Analyst Approval** ON, switch to **Live Autonomous Mode**, and click **`🚀 EXECUTE REMEDIATION PLAYBOOK`**:
   - Show the `🟡 PENDING_APPROVAL` human-in-the-loop queue.
   - Click **`✅ Approve & Execute Live`** ➔ moves to `🟢 EXECUTED` and acquires a **SHA-256 TTL Idempotency Lock**.
   - Click execute again to show `⚪ SKIPPED (IDEMPOTENT)` preventing duplicate firewall mutations, then click **`↩️ 1-Click Rollback Remediation`** (`🟣 ROLLED_BACK`).

### Minute 3: `🎯 Threat Hunting & MITRE` (Enterprise Threat Intel)
1. Switch to **`🎯 Threat Hunting & MITRE`**.
2. Click **`🌱 Seed Multi-Vector Alerts`** if empty to populate all 4 attack families.
3. Show the **7-Tactic Visual MITRE ATT&CK Heatmap Grid** (`T1498`, `T1110.004`, `T1595.002`, `T1048`) and **`📥 Export ATT&CK Navigator (.json)`** button.
4. Run a live SOC hunt query in the workbench:
   - `severity>=HIGH request_count>1000` or `technique:T1110.004 auth_failure_count>=10`.

---

## 3. CLI Forensics & Enterprise API Showcase (2 Minutes)

### A. Offline Forensic Log Replay CLI
```bash
# Replay real or compressed (.gz) AWS VPC Flow, ALB, and CloudTrail logs
python -m ingest.cli ./logs --recursive --fail-on-threat --output-json forensic_report.json
```

### B. Strict RBAC, Observability & STIX 2.1 Verification
```bash
# Run full Enterprise v2.0 Latency & Throughput Benchmark
make benchmark-enterprise

# Run full 168-test suite (unit, integration, RBAC security, E2E, DevSecOps static gates)
python -m pytest tests/ -v
```

---

## 4. Key Engineering Highlights to Discuss in Interviews
- **Why Dual-Tier + Tree-SHAP?** Tier 1 filters obvious floods in $<0.5\text{ ms}$; Tier 2 catches low-and-slow multivariate anomalies in $\sim 9\text{ ms}$; Tree-SHAP solves SOC alert fatigue by ranking exact feature contributions ($\phi_i$) in $\sim 3.3\text{ ms}$.
- **Why Anti-Poisoning Adaptive Calibration?** Real production traffic grows over time (concept drift). `ConceptDriftMonitor` (Page-Hinkley + KS-test) detects organic shifts while blocking auth-flood/5xx attack windows from entering retraining buffers, hot-swapping the model atomically with zero downtime.
- **Why Zero-Dependency Security & Observability?** RFC 7519 HS256 JWTs, PBKDF2-HMAC-SHA256 API keys, Prometheus v0.0.4 metrics, and W3C `traceparent` spans are implemented cleanly with zero external paid SaaS dependencies, ensuring 100% reproducible offline demos and deterministic CI/CD builds.
