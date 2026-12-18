"""End-to-End Cross-Module Integration Tests for CloudPulse v2.0 Enterprise Platform.

Validates full-stack interoperability across all 5 enterprise modules:
1. Universal Cloud Log Ingestion (VPC Flow, ALB, CloudTrail) + CLI Replay
2. Dual-Tier Detection + SHAP XAI + MITRE ATT&CK Mapping + Threat Hunting
3. Active SOAR Dispatch (WAFv2, iptables, Kubernetes NetworkPolicy) & Rollback
4. Statistical Concept Drift + Zero-Downtime Adaptive Calibration
5. RBAC JWT Security + Prometheus/OTel Observability + STIX 2.1/SIEM Webhooks
"""

from __future__ import annotations

import hashlib
import hmac
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from api.main import app
from benchmarks.benchmark_enterprise import EnterpriseBenchmarkRunner
from engine.windowing import TemporalWindowAggregator
from ingest.parsers import UniversalLogIngestor


def _generate_alb_credential_stuffing_logs(count: int = 120) -> str:
    """Create raw AWS ALB logs simulating an automated 401 credential stuffing campaign."""
    lines = []
    for i in range(count):
        sec = i % 60
        ip = f"203.0.113.{(i % 25) + 10}"
        lines.append(
            f'https 2026-12-18T03:15:{sec:02d}.000000Z app/cloudpulse-auth/99aabb '
            f"{ip}:51000 10.0.1.20:8080 0.002 0.055 0.001 401 401 620 280 "
            f'"POST https://api.cloudpulse.io:443/api/v1/auth/login HTTP/2.0" '
            f'"python-requests/2.31.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 '
            f'arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/auth/xyz '
            f'"Root=1-cs-{i}" "api.cloudpulse.io" "-" 0 2026-12-18T03:15:{sec:02d}.000000Z '
            f'"forward" "-" "-"'
        )
    return "\n".join(lines)


def test_full_enterprise_v2_incident_lifecycle_under_strict_rbac() -> None:
    """Trace one real ALB attack stream end-to-end from raw logs through SOAR, STIX, SIEM, & OTel."""
    raw_alb = _generate_alb_credential_stuffing_logs(count=120)

    # Parse raw logs and aggregate into one 60s window
    ingestor = UniversalLogIngestor()
    parse_res = ingestor.ingest_payload(raw_alb)
    assert parse_res.parsed_count == 120
    windows = TemporalWindowAggregator(window_size_seconds=60.0, hop_seconds=60.0).aggregate_batch(
        parse_res.events
    )
    assert len(windows) >= 1
    attack_window = windows[0]

    with TestClient(app) as client:
        orig_enforce = app.state.security_manager.enforce_auth
        app.state.security_manager.enforce_auth = True
        try:
            # 1. Authenticate ADMIN and ANALYST principals via JWT
            admin_tok = client.post(
                "/auth/token",
                json={"username": "admin", "password": "cloudpulse-admin"},
            ).json()["access_token"]
            analyst_tok = client.post(
                "/auth/token",
                json={"username": "analyst", "password": "cloudpulse-analyst"},
            ).json()["access_token"]

            admin_headers = {"Authorization": f"Bearer {admin_tok}"}
            analyst_headers = {"Authorization": f"Bearer {analyst_tok}"}

            # 2. Analyst ingests raw ALB logs and runs /detect with W3C traceparent propagation
            ingest_resp = client.post(
                "/ingest/raw",
                json={"payload": raw_alb, "enqueue": True},
                headers=analyst_headers,
            )
            assert ingest_resp.status_code == 202
            assert ingest_resp.json()["detected_format"] == "alb_access"

            trace_id = "fedcba9876543210fedcba9876543210"
            det_resp = client.post(
                "/detect",
                json={"window": attack_window.model_dump(mode="json")},
                headers={**analyst_headers, "traceparent": f"00-{trace_id}-1122334455667788-01"},
            )
            assert det_resp.status_code == 200
            det_data = det_resp.json()
            assert det_data["is_anomaly"] is True
            alert_id = det_data["alert"]["alert_id"]

            # 3. Map triggered alert to MITRE ATT&CK & verify Credential Access techniques
            mitre_resp = client.get(f"/intel/mitre/alert/{alert_id}", headers=analyst_headers)
            assert mitre_resp.status_code == 200
            mitre_ids = mitre_resp.json()["all_technique_ids"]
            assert any(tid.startswith("T1110") for tid in mitre_ids)

            # 4. Enforce RBAC: Analyst gets 403 on SOAR dispatch; Admin executes WAF block + rolls back
            forbid_soar = client.post(
                "/soar/dispatch",
                json={"alert_id": alert_id, "target_cidr": "203.0.113.0/24", "dry_run": False},
                headers=analyst_headers,
            )
            assert forbid_soar.status_code == 403

            soar_resp = client.post(
                "/soar/dispatch",
                json={"alert_id": alert_id, "target_cidr": "203.0.113.0/24", "dry_run": False},
                headers=admin_headers,
            )
            assert soar_resp.status_code == 200
            exec_rec = soar_resp.json()["records"][0]
            assert exec_rec["status"] == "EXECUTED"
            exec_id = exec_rec["execution_id"]

            rb_resp = client.post(
                f"/soar/rollback/{exec_id}",
                json={"analyst": "admin", "dry_run": False},
                headers=admin_headers,
            )
            assert rb_resp.status_code == 200
            assert rb_resp.json()["status"] == "ROLLED_BACK"

            # 5. Export OASIS STIX 2.1 bundle & dispatch HMAC-signed Elastic ECS payload to SIEM webhook
            stix_resp = client.get(f"/siem/stix/alert/{alert_id}", headers=analyst_headers)
            assert stix_resp.status_code == 200
            assert stix_resp.json()["spec_version"] == "2.1"

            wh_resp = client.post(
                "/siem/webhooks",
                json={
                    "name": "E2E Elastic",
                    "url": "https://elastic.internal:9200/_webhook",
                    "siem_format": "elastic_ecs",
                    "min_severity": "MEDIUM",
                    "hmac_secret": "e2e-hmac-key",
                },
                headers=admin_headers,
            )
            assert wh_resp.status_code == 201
            wh_id = wh_resp.json()["target_id"]

            ok_mock = MagicMock()
            ok_mock.status_code = 202
            with patch("requests.post", return_value=ok_mock) as mock_post:
                siem_resp = client.post(
                    "/siem/dispatch",
                    json={"alert_id": alert_id, "dry_run": False, "target_ids": [wh_id]},
                    headers=admin_headers,
                )
            assert siem_resp.status_code == 200
            assert siem_resp.json()["deliveries"][0]["status"] == "delivered"

            wire_bytes = mock_post.call_args.kwargs["data"]
            wire_sig = mock_post.call_args.kwargs["headers"]["X-CloudPulse-Signature"]
            expected_sig = "sha256=" + hmac.new(b"e2e-hmac-key", wire_bytes, hashlib.sha256).hexdigest()
            assert wire_sig == expected_sig
            client.delete(f"/siem/webhooks/{wh_id}", headers=admin_headers)

            # 6. Verify OpenTelemetry nested trace spans & Prometheus metrics exposition
            trace_resp = client.get(
                "/observability/traces",
                params={"trace_id": trace_id},
                headers=analyst_headers,
            )
            assert trace_resp.status_code == 200
            span_names = {s["name"] for s in trace_resp.json()["spans"]}
            assert "http.POST /detect" in span_names
            assert "pipeline.ensemble_eval" in span_names
            assert "pipeline.shap_xai" in span_names

            prom_text = client.get("/prometheus/metrics").text
            assert "cloudpulse_alerts_emitted_total" in prom_text
            assert "cloudpulse_soar_actions_total" in prom_text
        finally:
            app.state.security_manager.enforce_auth = orig_enforce


def test_enterprise_v2_benchmark_runner_and_latency_bounds() -> None:
    """Verify full v2.0 enterprise benchmark exercises all stages with bounded latency."""
    report = EnterpriseBenchmarkRunner().run_benchmark(log_count=150, iterations=3)
    assert report.raw_logs_parsed == 450
    assert report.windows_evaluated >= 3
    assert report.parse_throughput_logs_per_sec > 100.0
    assert report.pipeline_throughput_events_per_sec > 10.0

    required_stages = {
        "universal_ingest_parse",
        "window_aggregation",
        "ensemble_plus_shap",
        "concept_drift_observe",
        "mitre_mapping",
        "soar_dispatch_and_rollback",
        "stix_and_siem_export",
        "prometheus_render",
    }
    assert required_stages.issubset(set(report.stage_latencies.keys()))
    for stage in required_stages:
        assert report.stage_latencies[stage].sample_count >= 3
        assert report.stage_latencies[stage].p95_ms < 250.0

    md = report.to_markdown()
    assert "CloudPulse Enterprise v2.0 Pipeline Benchmark" in md
