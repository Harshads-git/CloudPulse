"""Unit and integration tests for Day 19 Enterprise Cloud Defense Adapters."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock
import pytest
import yaml

from api.schemas import DetectorTier, SeverityLevel, ThreatAlert, WindowAggregate
from engine.soar import ExecutionStatus, RemediationAction, RemediationActionType
from engine.soar_adapters import (
    AWSWAFv2Adapter,
    KubernetesNetworkPolicyAdapter,
    LinuxFirewallAdapter,
    build_enterprise_soar_dispatcher,
    normalize_cidr,
)


def _make_alert(hypothesis: str) -> ThreatAlert:
    now = datetime.now(timezone.utc)
    win = WindowAggregate(
        window_start=now,
        window_end=now,
        duration_seconds=60.0,
        request_count=3200,
        request_rate_per_sec=53.3,
        error_count_4xx=40,
        error_count_5xx=110,
        error_rate_4xx=0.0125,
        error_rate_5xx=0.034,
        mean_duration_ms=260.0,
        p95_duration_ms=520.0,
        unique_source_ips=2100,
        unique_users=30,
        total_request_bytes=1500000,
        total_response_bytes=6000000,
        mean_response_bytes=1875.0,
        auth_failure_count=12,
        off_hour_ratio=0.0,
        bot_agent_ratio=0.88,
    )
    return ThreatAlert(
        window_id=win.window_id,
        detector_tier=DetectorTier.HYBRID_ENSEMBLE,
        severity=SeverityLevel.CRITICAL,
        confidence_score=0.99,
        anomaly_score=16.4,
        decision_threshold=3.0,
        threat_hypothesis=hypothesis,
        explanation_narrative="Automated adapter test alert.",
        recommended_mitigation="Apply cloud containment adapter.",
        raw_window_metrics=win,
    )


def test_normalize_cidr_ipv4_ipv6_and_validation() -> None:
    """Verify IPv4/IPv6 CIDR normalization and invalid target rejection."""
    assert str(normalize_cidr("198.51.100.44")) == "198.51.100.44/32"
    assert str(normalize_cidr("203.0.113.45/24")) == "203.0.113.0/24"
    assert str(normalize_cidr("2001:db8::1")) == "2001:db8::1/128"

    with pytest.raises(ValueError):
        normalize_cidr("not-an-ip")


def test_aws_wafv2_adapter_boto3_ipset_and_rollback() -> None:
    """Verify Boto3 WAFv2 IPSet creation, CIDR update, and rollback with LockToken."""
    mock_waf = MagicMock()
    mock_waf.list_ip_sets.return_value = {"IPSets": []}
    mock_waf.create_ip_set.return_value = {
        "Summary": {"Id": "ipset-123", "LockToken": "tok-create-1"}
    }
    mock_waf.update_ip_set.return_value = {"NextLockToken": "tok-upd-2"}
    mock_waf.get_ip_set.return_value = {
        "IPSet": {"Addresses": ["10.9.9.9/32", "198.51.100.77/32"]},
        "LockToken": "tok-get-3",
    }

    adapter = AWSWAFv2Adapter(wafv2_client=mock_waf)
    action = RemediationAction(
        alert_id="alert-waf-1",
        playbook_id="IR-AWS-AUTH-02",
        action_type=RemediationActionType.BLOCK_IP_WAF,
        target_resource="198.51.100.77",
        parameters={"ip_set_name": "AbusiveAuthIPs", "scope": "REGIONAL"},
        reason="Credential Stuffing",
    )

    dry_res = adapter.execute(action, dry_run=True)
    assert dry_res.success is True
    mock_waf.update_ip_set.assert_not_called()

    live_res = adapter.execute(action, dry_run=False)
    assert live_res.success is True
    assert live_res.artifacts["ip_set_id"] == "ipset-123"
    mock_waf.create_ip_set.assert_called_once()
    mock_waf.update_ip_set.assert_called_with(
        Name="AbusiveAuthIPs",
        Scope="REGIONAL",
        Id="ipset-123",
        Addresses=["198.51.100.77/32"],
        LockToken="tok-create-1",
    )

    rb_res = adapter.rollback(
        action,
        rollback_token=live_res.rollback_token or "",
        rollback_payload=live_res.rollback_payload,
        dry_run=False,
    )
    assert rb_res.success is True
    assert rb_res.artifacts["remaining_addresses"] == ["10.9.9.9/32"]


def test_linux_firewall_adapter_ipv4_ipv6_and_script_lifecycle(tmp_path: Path) -> None:
    """Verify iptables/ip6tables/nftables generation and script cleanup on rollback."""
    adapter = LinuxFirewallAdapter(backend="both", output_dir=tmp_path)

    v4_action = RemediationAction(
        alert_id="alert-fw-4",
        playbook_id="IR-AWS-RECON-03",
        action_type=RemediationActionType.BLOCK_IP_IPTABLES,
        target_resource="203.0.113.0/24",
        parameters={"protocol": "tcp", "port": 8080},
        reason="Off-Hours Probing",
    )
    res4 = adapter.execute(v4_action, dry_run=False)
    assert res4.success is True
    assert "iptables -I INPUT 1 -s 203.0.113.0/24 -p tcp --dport 8080" in res4.artifacts["iptables_apply"]
    assert "nft add element inet cloudpulse_filter cloudpulse_block_v4" in res4.artifacts["nftables_apply"]
    script_path = Path(res4.artifacts["script_path"])
    assert script_path.exists()

    rb4 = adapter.rollback(
        v4_action,
        rollback_token=res4.rollback_token or "",
        rollback_payload=res4.rollback_payload,
        dry_run=False,
    )
    assert rb4.success is True
    assert not script_path.exists()

    v6_action = RemediationAction(
        alert_id="alert-fw-6",
        playbook_id="IR-AWS-RECON-03",
        action_type=RemediationActionType.BLOCK_IP_IPTABLES,
        target_resource="2001:db8:abcd::1",
        parameters={"protocol": "tcp", "port": 443},
        reason="IPv6 Flood",
    )
    res6 = adapter.execute(v6_action, dry_run=True)
    assert "ip6tables -I INPUT 1 -s 2001:db8:abcd::1/128" in res6.artifacts["iptables_apply"]
    assert "cloudpulse_block_v6" in res6.artifacts["nftables_apply"]


def test_kubernetes_network_policy_adapter_manifest_and_rollback(tmp_path: Path) -> None:
    """Verify K8s NetworkPolicy YAML manifest correctness and disk rollback cleanup."""
    adapter = KubernetesNetworkPolicyAdapter(output_dir=tmp_path)
    action = RemediationAction(
        alert_id="alert-k8s-1",
        playbook_id="IR-AWS-EXFIL-04",
        action_type=RemediationActionType.ISOLATE_K8S_POD,
        target_resource="billing-worker",
        parameters={"namespace": "finops", "deny_ingress": True, "deny_egress": True, "allow_dns": True},
        reason="Privileged Data Exfiltration Surge",
    )

    res = adapter.execute(action, dry_run=False)
    assert res.success is True
    yaml_path = Path(res.artifacts["yaml_path"])
    assert yaml_path.exists()

    parsed_manifest = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert parsed_manifest["apiVersion"] == "networking.k8s.io/v1"
    assert parsed_manifest["kind"] == "NetworkPolicy"
    assert parsed_manifest["metadata"]["namespace"] == "finops"
    assert parsed_manifest["spec"]["podSelector"]["matchLabels"] == {"app": "billing-worker"}
    assert parsed_manifest["spec"]["policyTypes"] == ["Ingress", "Egress"]
    assert parsed_manifest["spec"]["ingress"] == []
    assert parsed_manifest["spec"]["egress"][0]["ports"][0]["port"] == 53

    rb = adapter.rollback(
        action,
        rollback_token=res.rollback_token or "",
        rollback_payload=res.rollback_payload,
        dry_run=False,
    )
    assert rb.success is True
    assert "kubectl delete networkpolicy" in rb.artifacts["kubectl_delete"]
    assert not yaml_path.exists()


def test_enterprise_soar_dispatcher_end_to_end(tmp_path: Path) -> None:
    """Verify build_enterprise_soar_dispatcher orchestrates WAFv2, firewall, and K8s end-to-end."""
    dispatcher = build_enterprise_soar_dispatcher(
        dry_run_default=False,
        audit_log_path=tmp_path / "audit.jsonl",
        artifacts_dir=tmp_path / "artifacts",
    )

    ddos_records = dispatcher.dispatch_alert(_make_alert("High Volumetric HTTP Flood (DDoS)"))
    assert len(ddos_records) == 2
    assert all(r.status == ExecutionStatus.EXECUTED for r in ddos_records)

    waf_rec, fw_rec = ddos_records
    assert waf_rec.artifacts["provider"] == "aws_wafv2"
    assert "RateBasedStatement" in str(waf_rec.artifacts["rule_spec"])
    assert fw_rec.artifacts["provider"] == "linux_firewall"
    assert Path(fw_rec.artifacts["script_path"]).exists()

    exfil_records = dispatcher.dispatch_alert(_make_alert("Privileged Data Exfiltration Surge"))
    assert len(exfil_records) == 2
    k8s_rec = next(r for r in exfil_records if r.action_type == RemediationActionType.ISOLATE_K8S_POD)
    assert k8s_rec.artifacts["provider"] == "kubernetes"
    assert Path(k8s_rec.artifacts["yaml_path"]).exists()

    # Rollback all live artifacts cleanly
    for rec in ddos_records + exfil_records:
        rb = dispatcher.rollback_execution(rec.execution_id, actor="secops-lead", dry_run=False)
        assert rb.status == ExecutionStatus.ROLLED_BACK
    assert not Path(fw_rec.artifacts["script_path"]).exists()
    assert not Path(k8s_rec.artifacts["yaml_path"]).exists()
