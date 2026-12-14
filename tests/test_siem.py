"""Unit and integration tests for Day 27 STIX 2.1 Exporter & SIEM Webhook Dispatcher."""

from __future__ import annotations

import hashlib
import hmac
import json
from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from api.main import app
from api.schemas import (
    DetectorTier,
    FeatureAttribution,
    SeverityLevel,
    ThreatAlert,
)
from cloud.siem import (
    SIEMFormat,
    SIEMWebhookDispatcher,
    STIX2Exporter,
    WebhookTarget,
)
from dashboard.components.live_simulator import get_preset_window
from dashboard.engine_bridge import OfflineDetectionEngine


def _make_sample_alert(
    alert_id: str = "alert-stix-001",
    severity: SeverityLevel = SeverityLevel.CRITICAL,
    hypothesis: str = "High Volumetric HTTP Flood (DDoS)",
) -> ThreatAlert:
    win = get_preset_window("ddos")
    return ThreatAlert(
        alert_id=alert_id,
        window_id=win.window_id,
        detector_tier=DetectorTier.HYBRID_ENSEMBLE,
        severity=severity,
        confidence_score=0.98,
        anomaly_score=15.5,
        decision_threshold=3.0,
        top_contributions=[
            FeatureAttribution(
                feature_name="request_count",
                observed_value=3500.0,
                baseline_expected=20.0,
                shap_value=-2.1,
                importance_rank=1,
            ),
            FeatureAttribution(
                feature_name="unique_source_ips",
                observed_value=3100.0,
                baseline_expected=20.0,
                shap_value=-1.6,
                importance_rank=2,
            ),
        ],
        threat_hypothesis=hypothesis,
        explanation_narrative="SHAP identified 175x volumetric spike.",
        recommended_mitigation="Deploy AWS WAF rate limiting.",
        raw_window_metrics=win,
    )


def test_stix2_bundle_structure_deduplication_and_relationships() -> None:
    """Verify OASIS STIX 2.1 Bundle exports valid SDOs, SROs, MITRE refs, and deduplicates shared IDs."""
    exporter = STIX2Exporter()
    a1 = _make_sample_alert("stix-a1")
    a2 = _make_sample_alert("stix-a2")

    bundle = exporter.export_bundle([a1, a2])
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert bundle["id"].startswith("bundle--")

    objs = bundle["objects"]
    types = [o["type"] for o in objs]
    assert types.count("identity") == 1  # Deduplicated shared producer identity
    assert types.count("indicator") == 2
    assert types.count("incident") == 2
    assert types.count("attack-pattern") >= 2
    assert types.count("relationship") >= 6

    indicators = [o for o in objs if o["type"] == "indicator"]
    assert indicators[0]["pattern_type"] == "stix"
    assert "x-cloudpulse-telemetry:request_count >= 3500.0" in indicators[0]["pattern"]

    attack_patterns = [o for o in objs if o["type"] == "attack-pattern"]
    mitre_ids = {ap["external_references"][0]["external_id"] for ap in attack_patterns}
    assert "T1498" in mitre_ids


def test_siem_payload_formats_hmac_severity_gating_and_retries() -> None:
    """Verify Splunk HEC, Elastic ECS, HMAC-SHA256 signing, severity gating, and retries."""
    dispatcher = SIEMWebhookDispatcher(max_retries=2)
    alert_high = _make_sample_alert("siem-1", severity=SeverityLevel.HIGH)
    alert_low = _make_sample_alert("siem-low", severity=SeverityLevel.LOW)

    # 1. Payload format checks
    splunk_payload = dispatcher.format_payload(alert_high, SIEMFormat.SPLUNK_HEC)
    assert splunk_payload["sourcetype"] == "cloudpulse:threat_alert"
    assert "T1498" in splunk_payload["event"]["mitre_techniques"]

    ecs_payload = dispatcher.format_payload(alert_high, SIEMFormat.ELASTIC_ECS)
    assert ecs_payload["ecs"]["version"] == "8.11.0"
    assert ecs_payload["threat"]["technique"]["id"] == "T1498"

    # 2. Register targets: Splunk (min CRITICAL), Elastic (min HIGH with HMAC)
    t_splunk = dispatcher.register_target(
        WebhookTarget(
            name="Splunk Prod",
            url="https://splunk.local:8088/services/collector",
            siem_format=SIEMFormat.SPLUNK_HEC,
            min_severity=SeverityLevel.CRITICAL,
        )
    )
    t_elastic = dispatcher.register_target(
        WebhookTarget(
            name="Elastic Security",
            url="https://elastic.local:9200/_webhook",
            siem_format=SIEMFormat.ELASTIC_ECS,
            min_severity=SeverityLevel.HIGH,
            hmac_secret="my-shared-webhook-secret",
        )
    )

    # Low alert skipped by both
    low_recs = dispatcher.dispatch_alert(alert_low)
    assert all(r.status == "skipped_severity" for r in low_recs)

    # High alert skipped by Splunk (needs CRITICAL), sent with retry + HMAC to Elastic
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    fail_resp = MagicMock()
    fail_resp.status_code = 503
    fail_resp.text = "Service Unavailable"

    with patch("requests.post", side_effect=[fail_resp, ok_resp]) as mock_post:
        recs = dispatcher.dispatch_alert(alert_high, dry_run=False)

    by_name = {r.target_name: r for r in recs}
    assert by_name["Splunk Prod"].status == "skipped_severity"
    assert by_name["Elastic Security"].status == "delivered"
    assert by_name["Elastic Security"].attempts == 2
    assert by_name["Elastic Security"].http_status == 200

    # Verify authentic HMAC-SHA256 signature on wire payload
    sent_call = mock_post.call_args
    sent_body = sent_call.kwargs["data"]
    sent_sig = sent_call.kwargs["headers"]["X-CloudPulse-Signature"]
    expected_sig = "sha256=" + hmac.new(b"my-shared-webhook-secret", sent_body, hashlib.sha256).hexdigest()
    assert sent_sig == expected_sig

    # 3. Clean removal check
    assert dispatcher.remove_target(t_splunk.target_id) is True
    assert dispatcher.remove_target(t_elastic.target_id) is True


def test_offline_engine_and_api_siem_endpoints() -> None:
    """Verify OfflineDetectionEngine STIX export and FastAPI /siem/* REST endpoints."""
    engine = OfflineDetectionEngine.get_instance()
    engine.seed_threat_hunt_dataset()
    bundle = engine.export_stix_bundle(limit=10)
    assert bundle["type"] == "bundle"
    assert any(o["type"] == "incident" for o in bundle["objects"])

    with TestClient(app) as client:
        # Generate a live alert via /detect
        det_resp = client.post("/detect", json={"window": get_preset_window("exfiltration").model_dump(mode="json")})
        assert det_resp.status_code == 200
        alert_id = det_resp.json()["alert"]["alert_id"]

        # 1. STIX bundle export endpoints
        single_stix = client.get(f"/siem/stix/alert/{alert_id}")
        assert single_stix.status_code == 200
        assert single_stix.json()["spec_version"] == "2.1"

        all_stix = client.get("/siem/stix/bundle")
        assert all_stix.status_code == 200
        assert len(all_stix.json()["objects"]) >= 4

        # 2. Register SIEM webhook (verify secret masked in response)
        wh_resp = client.post(
            "/siem/webhooks",
            json={
                "name": "Sentinel Test",
                "url": "https://sentinel.example.com/ingest",
                "siem_format": "stix_bundle",
                "min_severity": "MEDIUM",
                "hmac_secret": "top-secret-hmac",
            },
        )
        assert wh_resp.status_code == 201
        target_id = wh_resp.json()["target_id"]
        assert wh_resp.json()["hmac_secret"] == "***"

        # 3. Dry-run dispatch via API
        disp_resp = client.post("/siem/dispatch", json={"alert_id": alert_id, "dry_run": True})
        assert disp_resp.status_code == 200
        assert disp_resp.json()["deliveries"][0]["status"] == "dry_run"

        deliv_resp = client.get("/siem/deliveries")
        assert deliv_resp.status_code == 200
        assert deliv_resp.json()["count"] >= 1

        # 4. Cleanup webhook
        assert client.delete(f"/siem/webhooks/{target_id}").status_code == 200
