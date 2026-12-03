"""Unit tests for Day 18 Active SOAR Core (Action Dispatcher, Audit Trail, Idempotency, Rollback)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import time
import pytest

from api.schemas import DetectorTier, SeverityLevel, ThreatAlert, WindowAggregate
from engine.soar import (
    AdapterExecutionResult,
    BaseRemediationAdapter,
    ExecutionStatus,
    IdempotencyRegistry,
    RemediationAction,
    RemediationActionType,
    SOARAuditLog,
    SOARDispatcher,
    compute_idempotency_key,
)


def _make_sample_alert(hypothesis: str, severity: SeverityLevel = SeverityLevel.CRITICAL) -> ThreatAlert:
    """Construct a valid ThreatAlert fixture for SOAR planning tests."""
    now = datetime.now(timezone.utc)
    window = WindowAggregate(
        window_start=now,
        window_end=now,
        duration_seconds=60.0,
        request_count=2500,
        request_rate_per_sec=41.67,
        error_count_4xx=15,
        error_count_5xx=90,
        error_rate_4xx=0.006,
        error_rate_5xx=0.036,
        mean_duration_ms=220.0,
        p95_duration_ms=480.0,
        unique_source_ips=1800,
        unique_users=25,
        total_request_bytes=1250000,
        total_response_bytes=5000000,
        mean_response_bytes=2000.0,
        auth_failure_count=4,
        off_hour_ratio=0.0,
        bot_agent_ratio=0.82,
    )
    return ThreatAlert(
        window_id=window.window_id,
        detector_tier=DetectorTier.HYBRID_ENSEMBLE,
        severity=severity,
        confidence_score=0.98,
        anomaly_score=14.2,
        decision_threshold=3.0,
        threat_hypothesis=hypothesis,
        explanation_narrative="Automated test incident narrative.",
        recommended_mitigation="Deploy mitigation playbook.",
        raw_window_metrics=window,
    )


def test_idempotency_key_and_registry_ttl() -> None:
    """Verify deterministic SHA-256 key generation and TTL acquisition/release."""
    k1 = compute_idempotency_key(
        RemediationActionType.BLOCK_IP_WAF,
        "198.51.100.0/24",
        {"scope": "REGIONAL", "ip_set": "A"},
    )
    k2 = compute_idempotency_key(
        RemediationActionType.BLOCK_IP_WAF,
        "198.51.100.0/24",
        {"ip_set": "A", "scope": "REGIONAL"},
    )
    assert k1 == k2

    reg = IdempotencyRegistry(default_ttl_seconds=1.0)
    assert reg.check_and_acquire(k1, "exec-1", ttl_seconds=1.0) is None
    assert reg.is_locked(k1) is True
    assert reg.check_and_acquire(k1, "exec-2", ttl_seconds=1.0) == "exec-1"

    assert reg.release(k1) is True
    assert reg.is_locked(k1) is False
    assert reg.check_and_acquire(k1, "exec-3", ttl_seconds=1.0) is None


def test_soar_dry_run_live_idempotency_and_rollback_cycle(tmp_path: Path) -> None:
    """Verify dry-run does not block live run, live run locks duplicates, and rollback releases lock."""
    audit_path = tmp_path / "soar_audit.jsonl"
    dispatcher = SOARDispatcher(dry_run_default=True, audit_log_path=audit_path)

    action = RemediationAction(
        alert_id="alert-001",
        playbook_id="IR-AWS-AUTH-02",
        action_type=RemediationActionType.BLOCK_IP_WAF,
        target_resource="198.51.100.44/32",
        parameters={"ip_set_name": "AbusiveAuthIPs"},
        reason="Credential Stuffing surge",
    )

    # 1. Dry-run should simulate without creating an idempotency lock
    dry_rec = dispatcher.dispatch_action(action, dry_run=True)
    assert dry_rec.status == ExecutionStatus.DRY_RUN_SIMULATED
    assert dry_rec.rollback_available is False
    assert dispatcher.idempotency.is_locked(action.idempotency_key) is False

    # 2. Live execution succeeds and registers rollback state
    live_rec = dispatcher.dispatch_action(action, dry_run=False)
    assert live_rec.status == ExecutionStatus.EXECUTED
    assert live_rec.rollback_available is True
    assert live_rec.rollback_token is not None
    assert dispatcher.idempotency.is_locked(action.idempotency_key) is True

    # 3. Duplicate live dispatch within TTL is blocked by idempotency guard
    dup_rec = dispatcher.dispatch_action(action, dry_run=False)
    assert dup_rec.status == ExecutionStatus.SKIPPED_IDEMPOTENT

    # 4. Rollback reverts control and frees idempotency lock
    rb_rec = dispatcher.rollback_execution(live_rec.execution_id, actor="analyst:bob", dry_run=False)
    assert rb_rec.status == ExecutionStatus.ROLLED_BACK
    assert rb_rec.rolled_back_at is not None
    assert dispatcher.idempotency.is_locked(action.idempotency_key) is False

    # Double rollback fails cleanly
    with pytest.raises(ValueError, match="already been rolled back"):
        dispatcher.rollback_execution(live_rec.execution_id)

    # 5. Re-executing after rollback succeeds again
    reapply_rec = dispatcher.dispatch_action(action, dry_run=False)
    assert reapply_rec.status == ExecutionStatus.EXECUTED

    # 6. Audit JSONL persistence reloads cleanly
    reloaded = SOARAuditLog(log_path=audit_path)
    records = reloaded.query(limit=20, alert_id="alert-001")
    assert len(records) == 5


def test_human_in_the_loop_approval_workflow() -> None:
    """Verify PENDING_APPROVAL queueing and analyst approval execution."""
    dispatcher = SOARDispatcher(dry_run_default=False, require_approval_default=True)
    action = RemediationAction(
        alert_id="alert-hil-1",
        playbook_id="IR-AWS-EXFIL-04",
        action_type=RemediationActionType.QUARANTINE_IAM_ROLE,
        target_resource="arn:aws:iam::123456789012:role/export-svc",
        reason="Privileged Data Exfiltration Surge",
    )

    queued = dispatcher.dispatch_action(action)
    assert queued.status == ExecutionStatus.PENDING_APPROVAL
    assert dispatcher.idempotency.is_locked(action.idempotency_key) is False

    approved = dispatcher.approve_pending(queued.execution_id, analyst="alice", dry_run=False)
    assert approved.status == ExecutionStatus.EXECUTED
    assert approved.actor == "analyst:alice"
    assert approved.rollback_available is True

    with pytest.raises(KeyError):
        dispatcher.approve_pending(queued.execution_id, analyst="alice")


def test_soar_alert_planning_across_attack_vectors() -> None:
    """Verify ThreatAlert hypotheses plan appropriate SOAR remediation actions."""
    dispatcher = SOARDispatcher(dry_run_default=False)

    ddos_records = dispatcher.dispatch_alert(_make_sample_alert("High Volumetric HTTP Flood (DDoS)"))
    assert {r.action_type for r in ddos_records} == {
        RemediationActionType.RATE_LIMIT_WAF,
        RemediationActionType.BLOCK_IP_IPTABLES,
    }
    assert all(r.status == ExecutionStatus.EXECUTED for r in ddos_records)

    exfil_records = dispatcher.dispatch_alert(_make_sample_alert("Privileged Data Exfiltration Surge"))
    assert {r.action_type for r in exfil_records} == {
        RemediationActionType.QUARANTINE_IAM_ROLE,
        RemediationActionType.ISOLATE_K8S_POD,
    }


def test_failing_adapter_releases_idempotency_lock() -> None:
    """Verify failed adapter execution logs FAILED and does not leave a stale lock."""

    class FailingWAFAdapter(BaseRemediationAdapter):
        adapter_name = "failing-waf"
        supported_actions = (RemediationActionType.BLOCK_IP_WAF,)

        def execute(self, action: RemediationAction, dry_run: bool = True) -> AdapterExecutionResult:
            raise ConnectionError("LocalStack WAFv2 timeout")

        def rollback(self, action, rollback_token, rollback_payload, dry_run=True):
            return AdapterExecutionResult(success=False, message="unused")

    dispatcher = SOARDispatcher(dry_run_default=False, adapters=[FailingWAFAdapter()])
    action = RemediationAction(
        alert_id="alert-fail",
        playbook_id="IR-AWS-AUTH-02",
        action_type=RemediationActionType.BLOCK_IP_WAF,
        target_resource="203.0.113.5/32",
        reason="Credential Stuffing",
    )

    failed_rec = dispatcher.dispatch_action(action, dry_run=False)
    assert failed_rec.status == ExecutionStatus.FAILED
    assert "timeout" in failed_rec.message.lower()
    assert dispatcher.idempotency.is_locked(action.idempotency_key) is False
