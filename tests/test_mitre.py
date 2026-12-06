"""Unit and integration tests for Day 21 MITRE ATT&CK Matrix Mapping & Threat Intel."""

from __future__ import annotations

from datetime import datetime, timezone
from fastapi.testclient import TestClient

from api.main import app
from api.schemas import (
    DetectorTier,
    FeatureAttribution,
    SeverityLevel,
    ThreatAlert,
    WindowAggregate,
)
from dashboard.components.live_simulator import get_preset_window
from dashboard.engine_bridge import OfflineDetectionEngine
from engine.mitre import MITRE_TECHNIQUE_CATALOG, MITREAttackMapper


def _make_alert(
    hypothesis: str,
    window: WindowAggregate,
    attributions: list[FeatureAttribution],
    alert_id: str = "alert-mitre-1",
) -> ThreatAlert:
    return ThreatAlert(
        alert_id=alert_id,
        window_id=window.window_id,
        detector_tier=DetectorTier.HYBRID_ENSEMBLE,
        severity=SeverityLevel.CRITICAL,
        confidence_score=0.96,
        anomaly_score=14.0,
        decision_threshold=3.0,
        top_contributions=attributions,
        threat_hypothesis=hypothesis,
        explanation_narrative="MITRE test alert.",
        recommended_mitigation="Apply playbook.",
        raw_window_metrics=window,
    )


def test_mitre_catalog_urls_and_metadata() -> None:
    """Verify catalog entries populate official MITRE ATT&CK URLs and mitigations."""
    assert len(MITRE_TECHNIQUE_CATALOG) >= 9
    for tid, tech in MITRE_TECHNIQUE_CATALOG.items():
        assert tech.technique_id == tid
        assert tech.reference_url.startswith("https://attack.mitre.org/techniques/")
        assert len(tech.mitigations) >= 1


def test_mitre_mapping_across_all_attack_vectors() -> None:
    """Verify hypothesis + SHAP attribution scoring maps accurately to MITRE techniques."""
    mapper = MITREAttackMapper()

    # 1. DDoS HTTP Flood -> T1498 (Network DoS) + T1499 (Endpoint DoS)
    ddos_win = get_preset_window("ddos")
    ddos_alert = _make_alert(
        "High Volumetric HTTP Flood (DDoS)",
        ddos_win,
        [
            FeatureAttribution(
                feature_name="request_count",
                observed_value=3500.0,
                baseline_expected=20.0,
                shap_value=-1.9,
                importance_rank=1,
            ),
            FeatureAttribution(
                feature_name="p95_duration_ms",
                observed_value=450.0,
                baseline_expected=65.0,
                shap_value=-1.2,
                importance_rank=2,
            ),
        ],
    )
    ddos_assess = mapper.map_alert(ddos_alert)
    assert ddos_assess.primary_technique.technique.technique_id == "T1498"
    assert "T1499" in ddos_assess.all_technique_ids
    assert "TA0040: Impact" in ddos_assess.tactics_involved

    # 2. Credential Stuffing across many accounts -> T1110.004 + T1110.003
    cred_win = get_preset_window("credential_stuffing")
    cred_alert = _make_alert(
        "Distributed Credential Stuffing Campaign",
        cred_win,
        [
            FeatureAttribution(
                feature_name="auth_failure_count",
                observed_value=385.0,
                baseline_expected=0.2,
                shap_value=-2.4,
                importance_rank=1,
            )
        ],
    )
    cred_assess = mapper.map_alert(cred_alert)
    assert cred_assess.primary_technique.technique.technique_id == "T1110.004"
    assert "T1110.003" in cred_assess.all_technique_ids
    assert "TA0006: Credential Access" in cred_assess.tactics_involved

    # 3. Off-Hour Probing -> T1595.002 + T1580
    off_win = get_preset_window("off_hour")
    off_assess = mapper.map_window_and_attributions(
        "Off-Hours Reconnaissance Probing",
        off_win,
        [
            FeatureAttribution(
                feature_name="off_hour_ratio",
                observed_value=1.0,
                baseline_expected=0.05,
                shap_value=-1.8,
                importance_rank=1,
            )
        ],
    )
    assert off_assess.primary_technique.technique.technique_id == "T1595.002"
    assert "T1580" in off_assess.all_technique_ids

    # 4. Data Exfiltration -> T1048 + T1530
    exfil_win = get_preset_window("exfiltration")
    exfil_assess = mapper.map_window_and_attributions(
        "Privileged Data Exfiltration Surge",
        exfil_win,
        [
            FeatureAttribution(
                feature_name="total_response_bytes",
                observed_value=85000000.0,
                baseline_expected=42000.0,
                shap_value=-2.6,
                importance_rank=1,
            )
        ],
    )
    assert exfil_assess.primary_technique.technique.technique_id == "T1048"
    assert "T1530" in exfil_assess.all_technique_ids


def test_mitre_matrix_coverage_and_navigator_layer_export() -> None:
    """Verify matrix heatmap aggregation and ATT&CK Navigator v4.5 JSON schema."""
    mapper = MITREAttackMapper()
    alerts = [
        _make_alert(
            "High Volumetric HTTP Flood (DDoS)",
            get_preset_window("ddos"),
            [],
            alert_id="a1",
        ),
        _make_alert(
            "Privileged Data Exfiltration Surge",
            get_preset_window("exfiltration"),
            [],
            alert_id="a2",
        ),
    ]

    cov = mapper.get_matrix_coverage(alerts)
    assert cov["total_alerts_mapped"] == 2
    assert "T1498" in cov["observed_techniques"]
    assert "T1048" in cov["observed_techniques"]

    layer = mapper.export_navigator_layer(alerts)
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    scored = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scored["T1498"] >= 80
    assert scored["T1048"] >= 80


def test_offline_engine_and_api_mitre_endpoints() -> None:
    """Verify OfflineDetectionEngine enrichment and FastAPI /intel/mitre/* routes."""
    engine = OfflineDetectionEngine.get_instance()
    ddos_res = engine.evaluate_window(get_preset_window("ddos"))
    assert ddos_res["mitre"] is not None
    assert len(ddos_res["mitre"]["all_technique_ids"]) >= 1

    cov = engine.get_mitre_matrix_coverage()
    assert cov["total_alerts_mapped"] >= 1
    nav = engine.export_mitre_navigator_layer()
    assert nav["domain"] == "enterprise-attack"

    with TestClient(app) as client:
        cat_resp = client.get("/intel/mitre/catalog")
        assert cat_resp.status_code == 200
        assert cat_resp.json()["count"] >= 9

        # Trigger on-demand detection so alert exists for /intel/mitre/alert/{id}
        det_resp = client.post(
            "/detect",
            json={"window": get_preset_window("credential_stuffing").model_dump(mode="json")},
        )
        assert det_resp.status_code == 200
        alert_id = det_resp.json()["alert"]["alert_id"]

        alert_mitre = client.get(f"/intel/mitre/alert/{alert_id}")
        assert alert_mitre.status_code == 200
        assert "T1110.004" in alert_mitre.json()["all_technique_ids"]

        cov_resp = client.get("/intel/mitre/coverage")
        assert cov_resp.status_code == 200
        assert cov_resp.json()["total_alerts_mapped"] >= 1

        nav_resp = client.get("/intel/mitre/navigator")
        assert nav_resp.status_code == 200
        assert nav_resp.json()["versions"]["layer"] == "4.5"
