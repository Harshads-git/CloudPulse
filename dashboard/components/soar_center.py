"""Interactive SOAR Remediation Center & Approval Workflow Dashboard Component.

Provides operators with real-time security orchestration controls:
- Dry-Run Simulation vs. Live Autonomous Execution toggle
- Human-in-the-Loop (PENDING_APPROVAL) analyst sign-off queue
- 1-Click Mitigation Playbook Dispatch (AWS WAFv2, iptables/nftables, K8s NetworkPolicy)
- Filterable Execution Audit Trail with generated infrastructure code & 1-Click Rollback
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple
import streamlit as st

from dashboard.api_client import DashboardApiClient
from dashboard.components.alert_cards import get_sample_xai_alert
from dashboard.engine_bridge import OfflineDetectionEngine


_STATUS_BADGES: Dict[str, str] = {
    "EXECUTED": "🟢 EXECUTED",
    "DRY_RUN_SIMULATED": "🔵 DRY RUN",
    "PENDING_APPROVAL": "🟡 PENDING APPROVAL",
    "SKIPPED_IDEMPOTENT": "⚪ SKIPPED (IDEMPOTENT)",
    "ROLLED_BACK": "🟣 ROLLED BACK",
    "FAILED": "🔴 FAILED",
}

_CANONICAL_HYPOTHESES: List[str] = [
    "High Volumetric HTTP Flood (DDoS)",
    "Distributed Credential Stuffing Campaign",
    "Off-Hours Reconnaissance Probing",
    "Privileged Data Exfiltration Surge",
    "Workload Latency Degradation / Service Saturation",
]


def get_soar_status_badge(status: str) -> str:
    """Return formatted UI badge string for an ExecutionStatus value."""
    return _STATUS_BADGES.get(status.upper(), f"⚪ {status}")


def format_artifact_preview(artifacts: Dict[str, Any]) -> Tuple[str, str]:
    """Select the cleanest syntax-highlighted code snippet from SOAR adapter artifacts."""
    if not artifacts:
        return "json", "{}"

    provider = artifacts.get("provider", "")
    if provider == "kubernetes" and artifacts.get("manifest_yaml"):
        header = f"# {artifacts.get('kubectl_apply', '')}\n"
        return "yaml", header + str(artifacts["manifest_yaml"])

    if provider == "linux_firewall":
        lines = [
            "# iptables rule:",
            str(artifacts.get("iptables_apply", "")),
            "\n# nftables atomic rule:",
            str(artifacts.get("nftables_apply", "")),
        ]
        if artifacts.get("iptables_rollback"):
            lines.extend(["\n# Rollback command:", str(artifacts["iptables_rollback"])])
        return "bash", "\n".join(lines)

    if provider == "aws_wafv2":
        snippet = {
            "cli_command": artifacts.get("cli_command"),
            "scope": artifacts.get("scope"),
            "ip_set_name": artifacts.get("ip_set_name"),
            "cidr": artifacts.get("cidr"),
            "rule_spec": artifacts.get("rule_spec"),
        }
        cleaned = {k: v for k, v in snippet.items() if v is not None}
        return "json", json.dumps(cleaned, indent=2)

    return "json", json.dumps(artifacts, indent=2, default=str)


def render_soar_remediation_center(
    engine: OfflineDetectionEngine,
    client: Optional[DashboardApiClient] = None,
    is_online: bool = False,
) -> None:
    """Render the interactive SOAR Remediation Center tab."""
    st.subheader("Active SOAR Remediation Center & Approval Workflows")
    st.markdown(
        "Orchestrate defensive cloud controls (**AWS WAFv2**, **`iptables`/`nftables`**, "
        "**Kubernetes `NetworkPolicy`**) with TTL idempotency guards, safe dry-run previews, "
        "human analyst sign-off, and 1-click rollback."
    )

    # 1. Policy & Safety Controls
    col_p1, col_p2, col_p3, col_p4 = st.columns([1.2, 1.3, 1.2, 1.3])
    with col_p1:
        dry_run = st.toggle(
            "Safe Dry-Run Mode",
            value=True,
            key="soar_dry_run_toggle",
            help="When enabled, simulates defenses and previews generated configs without mutating active state or setting idempotency locks.",
        )
    with col_p2:
        require_approval = st.toggle(
            "Require Analyst Approval",
            value=False,
            key="soar_require_approval_toggle",
            help="Queue planned remediations as PENDING_APPROVAL for human-in-the-loop authorization.",
        )
    with col_p3:
        target_cidr = st.text_input(
            "Target Offending CIDR",
            value="198.51.100.0/24",
            key="soar_target_cidr",
        )
    with col_p4:
        workload_target = st.text_input(
            "Target K8s Workload",
            value="cloudpulse-api-deployment",
            key="soar_target_workload",
        )

    if dry_run:
        st.info("🛡️ **SAFE DRY-RUN ACTIVE:** Planned WAFv2, firewall, and Kubernetes policies are previewed without live mutation.")
    else:
        st.warning("⚡ **LIVE AUTONOMOUS MODE:** Dispatched defenses apply reversible controls and acquire SHA-256 idempotency locks.")

    # 2. SOAR KPI Strip
    summary = engine.get_soar_summary()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Active Reversible Controls", summary["active_reversible"])
    m2.metric("Pending Analyst Approvals", summary["pending_approval"])
    m3.metric("Live Executions", summary["executed_live"])
    m4.metric("Dry-Runs / Rollbacks", f"{summary['dry_run_simulated']} / {summary['rolled_back']}")

    st.markdown("---")

    # 3. 1-Click Mitigation Playbook Trigger
    st.markdown("### 1. Select Incident & Trigger 1-Click Mitigation")
    active_alerts = client.get_alerts(limit=20) if (is_online and client) else engine.get_alerts(limit=20)

    source_mode = st.radio(
        "Remediation Target Source:",
        options=["Detected Incident Alert" if active_alerts else "Simulated Threat Scenario", "Custom Threat Scenario"],
        horizontal=True,
        key="soar_source_mode",
    )

    selected_alert: Dict[str, Any]
    if active_alerts and source_mode == "Detected Incident Alert":
        alert_labels = {
            f"[{a.get('severity', 'HIGH')}] {a.get('threat_hypothesis', 'Anomaly')} ({str(a.get('alert_id', ''))[:8]})": a
            for a in active_alerts
        }
        chosen_label = st.selectbox("Select Active ThreatAlert:", list(alert_labels.keys()), key="soar_alert_select")
        selected_alert = alert_labels[chosen_label]
    else:
        chosen_hyp = st.selectbox("Select Threat Scenario Playbook:", _CANONICAL_HYPOTHESES, key="soar_hyp_select")
        selected_alert = get_sample_xai_alert()
        selected_alert["threat_hypothesis"] = chosen_hyp

    planned_preview = engine.plan_soar_for_alert(
        selected_alert,
        target_cidr=target_cidr,
        workload_target=workload_target,
    )

    with st.expander(f"🔎 Preview Planned Actions ({len(planned_preview)} actions)", expanded=True):
        for act in planned_preview:
            st.markdown(
                f"- **`{act['action_type']}`** ➔ Target: `{act['target_resource']}` "
                f"| Playbook: `{act['playbook_id']}` | Idempotency Key: `{act['idempotency_key'][:12]}...`"
            )

    if st.button("🚀 EXECUTE REMEDIATION PLAYBOOK", type="primary", use_container_width=True, key="soar_execute_btn"):
        try:
            if is_online and client:
                resp = client.dispatch_soar(
                    alert_id=selected_alert.get("alert_id") if active_alerts and source_mode == "Detected Incident Alert" else None,
                    threat_hypothesis=selected_alert.get("threat_hypothesis"),
                    target_cidr=target_cidr,
                    workload_target=workload_target,
                    dry_run=dry_run,
                    require_approval=require_approval,
                )
                dispatched = resp.get("records", [])
            else:
                dispatched = engine.dispatch_soar_for_alert(
                    selected_alert,
                    target_cidr=target_cidr,
                    workload_target=workload_target,
                    dry_run=dry_run,
                    require_approval=require_approval,
                )

            if dispatched:
                statuses = ", ".join(r.get("status", "") for r in dispatched)
                st.success(f"✅ Dispatched {len(dispatched)} SOAR action(s): `{statuses}`")
            else:
                st.warning("No actions were dispatched.")
        except Exception as err:
            st.error(f"SOAR dispatch failed: {err}")

    st.markdown("---")

    # 4. Human-in-the-Loop Pending Approvals Queue
    pending_map = engine.soar_dispatcher.list_pending_actions()
    st.markdown(f"### 2. Human-in-the-Loop Approval Queue ({len(pending_map)})")
    if not pending_map:
        st.caption("No actions currently awaiting analyst approval. Toggle 'Require Analyst Approval' above to test the approval gate.")
    else:
        analyst_name = st.text_input("Approving SOC Analyst Identity:", value="alice", key="soar_analyst_name")
        for exec_id, pending_action in pending_map.items():
            c1, c2 = st.columns([3.5, 1.5])
            with c1:
                st.markdown(
                    f"🟡 **`{pending_action.action_type.value}`** on `{pending_action.target_resource}` "
                    f"| Reason: *{pending_action.reason}* | Exec ID: `{exec_id[:8]}`"
                )
            with c2:
                if st.button("✅ Approve & Execute Live", key=f"approve_{exec_id}", use_container_width=True):
                    res = (
                        client.approve_soar(exec_id, analyst=analyst_name, dry_run=False)
                        if (is_online and client)
                        else engine.approve_soar_execution(exec_id, analyst=analyst_name, dry_run=False)
                    )
                    st.success(f"Approved by `{analyst_name}` ➔ `{res.get('status')}`")
                    st.rerun()

    st.markdown("---")

    # 5. Execution Audit Trail & 1-Click Rollback
    st.markdown("### 3. SOAR Execution Audit Trail & 1-Click Rollback")
    status_filter = st.selectbox(
        "Filter Audit Records by Status:",
        options=["ALL", "EXECUTED", "DRY_RUN_SIMULATED", "PENDING_APPROVAL", "SKIPPED_IDEMPOTENT", "ROLLED_BACK", "FAILED"],
        key="soar_audit_filter",
    )

    records = (
        client.get_soar_audit(limit=50, execution_status=status_filter)
        if (is_online and client)
        else engine.get_soar_audit_records(limit=50, status_filter=status_filter)
    )

    if not records:
        st.caption("No SOAR executions logged yet. Click 'EXECUTE REMEDIATION PLAYBOOK' above to run your first automated defense.")
        return

    reversible_ids = {entry.execution_id for entry in engine.soar_dispatcher.rollback_registry.list_reversible()}

    for rec in records:
        exec_id = rec.get("execution_id", "")
        badge = get_soar_status_badge(rec.get("status", ""))
        title = (
            f"{badge} | {rec.get('action_type')} ➔ `{rec.get('target_resource')}` "
            f"| Actor: `{rec.get('actor')}` | `{exec_id[:8]}`"
        )
        with st.expander(title, expanded=False):
            st.markdown(f"**Message:** {rec.get('message')}")
            st.markdown(
                f"**Timestamp:** `{rec.get('timestamp')}` &bull; "
                f"**Playbook:** `{rec.get('playbook_id')}` &bull; "
                f"**Idempotency Key:** `{rec.get('idempotency_key')}`"
            )
            artifacts = rec.get("artifacts") or {}
            if artifacts:
                lang, code_text = format_artifact_preview(artifacts)
                st.markdown("**Generated Defense Configuration / Artifact:**")
                st.code(code_text, language=lang)

            is_reversible_now = (exec_id in reversible_ids) or (
                is_online and rec.get("status") == "EXECUTED" and rec.get("rollback_available")
            )
            if is_reversible_now:
                if st.button("↩️ 1-Click Rollback Remediation", key=f"rb_{exec_id}"):
                    rb_res = (
                        client.rollback_soar(exec_id, analyst="soc-analyst", dry_run=False)
                        if (is_online and client)
                        else engine.rollback_soar_execution(exec_id, actor="soc-analyst", dry_run=False)
                    )
                    st.info(f"Rollback result: `{rb_res.get('status')}` — {rb_res.get('message')}")
                    st.rerun()
