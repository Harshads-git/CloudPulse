"""Tests for Day 20 Interactive SOAR Operations UI, Offline Bridge, and REST Endpoints."""

from __future__ import annotations

from unittest.mock import MagicMock, patch
from fastapi.testclient import TestClient

from api.main import app
from dashboard.api_client import DashboardApiClient
from dashboard.components.alert_cards import get_sample_xai_alert
from dashboard.components.soar_center import format_artifact_preview, get_soar_status_badge
from dashboard.engine_bridge import OfflineDetectionEngine


def test_soar_ui_status_badges_and_artifact_formatting() -> None:
    """Verify UI badge formatting and syntax-highlighted artifact extraction."""
    assert "EXECUTED" in get_soar_status_badge("EXECUTED")
    assert "DRY RUN" in get_soar_status_badge("DRY_RUN_SIMULATED")
    assert "PENDING APPROVAL" in get_soar_status_badge("PENDING_APPROVAL")
    assert "ROLLED BACK" in get_soar_status_badge("ROLLED_BACK")

    lang_k8s, text_k8s = format_artifact_preview(
        {
            "provider": "kubernetes",
            "kubectl_apply": "kubectl apply -f quarantine.yaml",
            "manifest_yaml": "kind: NetworkPolicy\nmetadata:\n  name: test\n",
        }
    )
    assert lang_k8s == "yaml"
    assert "kind: NetworkPolicy" in text_k8s

    lang_fw, text_fw = format_artifact_preview(
        {
            "provider": "linux_firewall",
            "iptables_apply": "iptables -I INPUT 1 -j DROP",
            "nftables_apply": "nft add element ...",
            "iptables_rollback": "iptables -D INPUT -j DROP",
        }
    )
    assert lang_fw == "bash"
    assert "iptables -I INPUT 1" in text_fw
    assert "Rollback" in text_fw


def test_offline_engine_soar_workflow() -> None:
    """Verify OfflineDetectionEngine executes dry-run, approval gate, live run, and rollback."""
    engine = OfflineDetectionEngine.get_instance()
    sample_alert = get_sample_xai_alert()
    sample_alert["threat_hypothesis"] = "Privileged Data Exfiltration Surge"

    # 1. Preview planned actions
    planned = engine.plan_soar_for_alert(sample_alert, workload_target="export-api")
    assert len(planned) == 2

    # 2. Dry-run dispatch
    dry_records = engine.dispatch_soar_for_alert(sample_alert, workload_target="export-api", dry_run=True)
    assert all(r["status"] == "DRY_RUN_SIMULATED" for r in dry_records)

    # 3. Approval-gated dispatch + analyst approval
    queued = engine.dispatch_soar_for_alert(
        sample_alert,
        workload_target="export-api",
        dry_run=False,
        require_approval=True,
    )
    assert all(r["status"] == "PENDING_APPROVAL" for r in queued)
    assert engine.get_soar_summary()["pending_approval"] >= 2

    approved = engine.approve_soar_execution(queued[0]["execution_id"], analyst="alice", dry_run=False)
    assert approved["status"] == "EXECUTED"
    assert approved["actor"] == "analyst:alice"

    # Approve second action so queue drains cleanly
    approved2 = engine.approve_soar_execution(queued[1]["execution_id"], analyst="alice", dry_run=False)
    assert approved2["status"] == "EXECUTED"

    # 4. Rollback both executed controls cleanly
    for rec in (approved, approved2):
        rb = engine.rollback_soar_execution(rec["execution_id"], actor="alice", dry_run=False)
        assert rb["status"] == "ROLLED_BACK"

    audit = engine.get_soar_audit_records(limit=10, status_filter="ROLLED_BACK")
    assert len(audit) >= 2


def test_dashboard_api_client_soar_methods() -> None:
    """Verify DashboardApiClient wrappers serialize SOAR requests and parse responses."""
    client = DashboardApiClient(base_url="http://127.0.0.1:8000")

    mock_post = MagicMock()
    mock_post.status_code = 200
    mock_post.json.return_value = {"dispatched_count": 1, "records": [{"execution_id": "ex-1"}]}
    with patch("requests.post", return_value=mock_post):
        res = client.dispatch_soar(threat_hypothesis="High Volumetric HTTP Flood (DDoS)", dry_run=True)
        assert res["dispatched_count"] == 1

    mock_get = MagicMock()
    mock_get.status_code = 200
    mock_get.json.return_value = {"count": 1, "records": [{"execution_id": "ex-1", "status": "EXECUTED"}]}
    with patch("requests.get", return_value=mock_get):
        audit = client.get_soar_audit(limit=10, execution_status="EXECUTED")
        assert len(audit) == 1
        assert audit[0]["status"] == "EXECUTED"


def test_api_soar_endpoints_end_to_end() -> None:
    """Integration test for /soar/dispatch, /soar/audit, /soar/approve, and /soar/rollback."""
    with TestClient(app) as client:
        # 1. Dispatch with approval gate
        resp = client.post(
            "/soar/dispatch",
            json={
                "threat_hypothesis": "High Volumetric HTTP Flood (DDoS)",
                "target_cidr": "198.51.100.0/24",
                "dry_run": False,
                "require_approval": True,
                "actor": "api-test",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["dispatched_count"] == 2
        exec_ids = [r["execution_id"] for r in body["records"]]
        assert all(r["status"] == "PENDING_APPROVAL" for r in body["records"])

        # 2. Approve first pending action
        app_resp = client.post(
            f"/soar/approve/{exec_ids[0]}",
            json={"analyst": "secops-lead", "dry_run": False},
        )
        assert app_resp.status_code == 200
        approved_payload = app_resp.json()
        assert approved_payload["status"] == "EXECUTED"
        approved_exec_id = approved_payload["execution_id"]

        # 3. Verify audit log query
        audit_resp = client.get("/soar/audit", params={"execution_status": "EXECUTED"})
        assert audit_resp.status_code == 200
        assert audit_resp.json()["count"] >= 1

        # 4. Rollback executed action
        rb_resp = client.post(
            f"/soar/rollback/{approved_exec_id}",
            json={"analyst": "secops-lead", "dry_run": False},
        )
        assert rb_resp.status_code == 200
        assert rb_resp.json()["status"] == "ROLLED_BACK"

        # 5. Double rollback returns 409 Conflict
        rb_dup = client.post(
            f"/soar/rollback/{approved_exec_id}",
            json={"analyst": "secops-lead", "dry_run": False},
        )
        assert rb_dup.status_code == 409
