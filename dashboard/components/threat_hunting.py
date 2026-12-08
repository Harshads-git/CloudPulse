"""Visual MITRE ATT&CK Matrix Explorer & Interactive Threat Hunting Workbench.

Provides SOC analysts with:
1. Interactive MITRE ATT&CK Enterprise Matrix heatmap across 7 tactics and 9 techniques.
2. One-click ATT&CK Navigator v4.5 JSON heatmap export.
3. Structured Threat Hunting query engine supporting numeric/comparison predicates
   (e.g. `severity>=HIGH request_count>500 technique:T1498`), tactic filters,
   and free-text narrative search.
4. Forensic drill-down views linking alerts to SHAP root causes and MITRE mitigations.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from api.schemas import ThreatAlert
from dashboard.api_client import DashboardApiClient
from dashboard.engine_bridge import OfflineDetectionEngine
from engine.mitre import MITRE_TECHNIQUE_CATALOG, MITREAttackMapper


_SEVERITY_RANK: Dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

_PREDICATE_RE = re.compile(r"^([a-zA-Z0-9_]+)\s*(>=|<=|!=|==|>|<|:|=)\s*(.+)$")

HUNT_PRESET_QUERIES: Dict[str, str] = {
    "All Critical Alerts": "severity>=CRITICAL",
    "DDoS / Network Impact (T1498)": "technique:T1498 request_count>200",
    "Credential Stuffing (T1110.004)": "technique:T1110.004 auth_failure_count>=10",
    "Exfiltration > 1MB (T1048)": "total_response_bytes>=1048576",
    "Off-Hour Recon (T1595.002)": "off_hour_ratio>=0.3",
}


def _compare_numeric(lhs: float, op: str, rhs: float) -> bool:
    """Evaluate numeric comparison predicate."""
    if op in (":", "=", "=="):
        return abs(lhs - rhs) < 1e-6
    if op == "!=":
        return abs(lhs - rhs) >= 1e-6
    if op == ">":
        return lhs > rhs
    if op == ">=":
        return lhs >= rhs
    if op == "<":
        return lhs < rhs
    if op == "<=":
        return lhs <= rhs
    return False


def _compare_severity(alert_sev: str, op: str, target_sev: str) -> bool:
    """Compare severity strings respecting ordinal threat rank."""
    lhs = _SEVERITY_RANK.get(alert_sev.upper(), -1)
    rhs = _SEVERITY_RANK.get(target_sev.upper(), -1)
    if rhs == -1:
        return False
    if op in (":", "=", "=="):
        return lhs == rhs
    if op == "!=":
        return lhs != rhs
    if op == ">":
        return lhs > rhs
    if op == ">=":
        return lhs >= rhs
    if op == "<":
        return lhs < rhs
    if op == "<=":
        return lhs <= rhs
    return False


def _enrich_alert_for_hunting(
    alert_dict: Dict[str, Any],
    mapper: MITREAttackMapper,
) -> Dict[str, Any]:
    """Attach normalized MITRE assessment fields to a serialized ThreatAlert dict."""
    enriched = dict(alert_dict)
    if "mitre" not in enriched or not enriched["mitre"]:
        try:
            alert_obj = ThreatAlert.model_validate(alert_dict)
            assess = mapper.map_alert(alert_obj)
            enriched["mitre"] = {
                **assess.model_dump(mode="json"),
                "all_technique_ids": assess.all_technique_ids,
            }
        except Exception:
            enriched["mitre"] = {
                "all_technique_ids": [],
                "tactics_involved": [],
                "primary_technique": None,
            }
    return enriched


def _matches_token(alert: Dict[str, Any], token: str) -> bool:
    """Evaluate a single space-delimited hunt predicate or keyword against an alert dict."""
    m = _PREDICATE_RE.match(token.strip())
    raw_metrics = alert.get("raw_window_metrics") or {}
    mitre_info = alert.get("mitre") or {}
    tech_ids: List[str] = mitre_info.get("all_technique_ids", [])
    tactics: List[str] = mitre_info.get("tactics_involved", [])

    if not m:
        needle = token.lower()
        haystack = " ".join(
            [
                str(alert.get("alert_id", "")),
                str(alert.get("threat_hypothesis", "")),
                str(alert.get("explanation_narrative", "")),
                str(alert.get("detector_tier", "")),
                " ".join(tech_ids),
                " ".join(tactics),
            ]
        ).lower()
        return needle in haystack

    field, op, raw_val = m.group(1).lower(), m.group(2), m.group(3).strip().strip('"').strip("'")

    if field in ("severity", "sev"):
        return _compare_severity(str(alert.get("severity", "INFO")), op, raw_val)

    if field in ("technique", "mitre", "tech"):
        needle = raw_val.upper()
        matched = any(needle in tid.upper() for tid in tech_ids)
        return (not matched) if op == "!=" else matched

    if field == "tactic":
        needle = raw_val.lower()
        matched = any(needle in tac.lower() for tac in tactics)
        return (not matched) if op == "!=" else matched

    if field in ("tier", "detector_tier"):
        matched = raw_val.lower() in str(alert.get("detector_tier", "")).lower()
        return (not matched) if op == "!=" else matched

    if field in ("confidence", "confidence_score", "anomaly_score"):
        lhs = float(alert.get("confidence_score" if field.startswith("conf") else "anomaly_score", 0.0))
        try:
            return _compare_numeric(lhs, op, float(raw_val))
        except ValueError:
            return False

    if field in raw_metrics:
        try:
            return _compare_numeric(float(raw_metrics[field]), op, float(raw_val))
        except (TypeError, ValueError):
            return False

    # Top-level string substring match fallback
    if field in alert:
        matched = raw_val.lower() in str(alert.get(field, "")).lower()
        return (not matched) if op == "!=" else matched
    return False


def hunt_alerts(
    alerts: Sequence[Dict[str, Any]],
    mapper: Optional[MITREAttackMapper] = None,
    query_text: str = "",
    severities: Optional[Sequence[str]] = None,
    tactics: Optional[Sequence[str]] = None,
    min_confidence: float = 0.0,
) -> List[Dict[str, Any]]:
    """Filter and enrich ThreatAlerts using interactive SOC hunt query predicates."""
    active_mapper = mapper or MITREAttackMapper()
    tokens = [tok for tok in query_text.strip().split() if tok]
    sev_set = {s.upper() for s in severities} if severities else None
    tactic_set = {t.lower() for t in tactics} if tactics else None

    results: List[Dict[str, Any]] = []
    for raw_alert in alerts:
        enriched = _enrich_alert_for_hunting(raw_alert, active_mapper)
        if sev_set and str(enriched.get("severity", "")).upper() not in sev_set:
            continue
        if float(enriched.get("confidence_score", 0.0)) < min_confidence:
            continue
        if tactic_set:
            alert_tactics = " ".join(enriched.get("mitre", {}).get("tactics_involved", [])).lower()
            if not any(tac in alert_tactics for tac in tactic_set):
                continue
        if tokens and not all(_matches_token(enriched, tok) for tok in tokens):
            continue
        results.append(enriched)

    return results


def build_hunt_dataframe(matched_alerts: Sequence[Dict[str, Any]]) -> pd.DataFrame:
    """Convert matched threat alerts into a clean tabular DataFrame for UI rendering."""
    rows: List[Dict[str, Any]] = []
    for a in matched_alerts:
        raw = a.get("raw_window_metrics") or {}
        mitre = a.get("mitre") or {}
        rows.append(
            {
                "Alert ID": str(a.get("alert_id", ""))[:8],
                "Timestamp": str(a.get("timestamp", ""))[:19].replace("T", " "),
                "Severity": a.get("severity", "MEDIUM"),
                "Hypothesis": a.get("threat_hypothesis", "Anomaly"),
                "MITRE IDs": ", ".join(mitre.get("all_technique_ids", [])) or "—",
                "Confidence": round(float(a.get("confidence_score", 0.0)), 2),
                "Requests": int(raw.get("request_count", 0)),
                "Unique IPs": int(raw.get("unique_source_ips", 0)),
                "Auth Fails": int(raw.get("auth_failure_count", 0)),
                "P95 (ms)": round(float(raw.get("p95_duration_ms", 0.0)), 1),
                "Egress (MB)": round(float(raw.get("total_response_bytes", 0.0)) / (1024 * 1024), 2),
            }
        )
    return pd.DataFrame(rows)


def build_mitre_tactic_bar_chart(coverage: Dict[str, Any]) -> go.Figure:
    """Render an interactive Plotly bar chart showing observed hits per MITRE Tactic."""
    matrix = coverage.get("matrix", [])
    tactic_names = [f"{col['tactic_id']}\n{col['tactic_name']}" for col in matrix]
    hits = [int(col.get("total_hits", 0)) for col in matrix]
    colors = ["#EF4444" if h >= 3 else ("#F59E0B" if h > 0 else "#334155") for h in hits]

    fig = go.Figure(
        go.Bar(
            x=tactic_names,
            y=hits,
            marker=dict(color=colors, line=dict(color="#475569", width=1)),
            text=hits,
            textposition="auto",
        )
    )
    fig.update_layout(
        title="MITRE ATT&CK Tactic Detections Distribution",
        template="plotly_dark",
        paper_bgcolor="#0F172A",
        plot_bgcolor="#1E293B",
        yaxis_title="Observed Detections",
        height=250,
        margin=dict(l=20, r=20, t=40, b=30),
    )
    return fig


def _render_mitre_matrix_grid(coverage: Dict[str, Any]) -> None:
    """Render visual 7-tactic MITRE ATT&CK columns with color-coded technique cells."""
    matrix_cols = coverage.get("matrix", [])
    if not matrix_cols:
        st.info("No MITRE ATT&CK matrix columns available.")
        return

    st_cols = st.columns(len(matrix_cols))
    for idx, tactic_col in enumerate(matrix_cols):
        with st_cols[idx]:
            st.markdown(
                f"""
                <div style="background:#111827;border:1px solid #334155;border-radius:8px;padding:8px;margin-bottom:8px;text-align:center;">
                    <div style="font-size:0.72rem;color:#38BDF8;font-weight:700;">{tactic_col['tactic_id']}</div>
                    <div style="font-size:0.85rem;color:#F8FAFC;font-weight:700;">{tactic_col['tactic_name']}</div>
                    <div style="font-size:0.72rem;color:#94A3B8;">Hits: {tactic_col['total_hits']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            for tech in tactic_col.get("techniques", []):
                hits = int(tech.get("hit_count", 0))
                conf = float(tech.get("max_confidence", 0.0))
                if hits > 0 and conf >= 0.8:
                    bg, border, badge_col = "rgba(239, 68, 68, 0.18)", "#EF4444", "#FCA5A5"
                elif hits > 0:
                    bg, border, badge_col = "rgba(245, 158, 11, 0.18)", "#F59E0B", "#FCD34D"
                else:
                    bg, border, badge_col = "#0F172A", "#1E293B", "#64748B"

                st.markdown(
                    f"""
                    <div style="background:{bg};border:1px solid {border};border-radius:6px;padding:8px;margin-bottom:6px;">
                        <div style="font-size:0.75rem;font-weight:700;color:{badge_col};">{tech['technique_id']}</div>
                        <div style="font-size:0.78rem;color:#E2E8F0;line-height:1.2;margin:2px 0;">{tech['name']}</div>
                        <div style="font-size:0.70rem;color:#94A3B8;">Hits: {hits} &bull; Conf: {conf:.2f}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


def render_threat_hunting_workbench(
    engine: OfflineDetectionEngine,
    client: Optional[DashboardApiClient] = None,
    is_online: bool = False,
) -> None:
    """Render the Visual MITRE ATT&CK Explorer & Interactive Threat Hunting Workbench."""
    st.subheader("Visual MITRE ATT&CK Matrix & Interactive Threat Hunting Workbench")
    st.markdown(
        "Explore live adversary tactic coverage mapped from SHAP attributions, export "
        "**ATT&CK Navigator v4.5** layers, and run structured hunt queries across threat telemetry."
    )

    alerts = client.get_alerts(limit=200) if (is_online and client) else engine.get_alerts(limit=200)

    # Quick Seeder Banner if no alerts have been generated yet
    if not alerts:
        c_msg, c_seed = st.columns([3.2, 1.3])
        with c_msg:
            st.info(
                "No incidents are currently stored in the session alert sink. "
                "Run scenarios in the Simulator or seed a sample multi-vector hunt dataset to populate the MITRE heatmap."
            )
        with c_seed:
            if st.button("🌱 Seed Multi-Vector Alerts", type="primary", use_container_width=True, key="hunt_seed_btn"):
                seeded = engine.seed_threat_hunt_dataset()
                st.success(f"Seeded {seeded} multi-vector detections!")
                st.rerun()

    # 1. MITRE ATT&CK Matrix Coverage & Navigator Export
    coverage = (
        client.get_mitre_coverage(limit=200)
        if (is_online and client)
        else engine.get_mitre_matrix_coverage()
    )
    navigator_layer = (
        client.export_mitre_navigator(limit=200)
        if (is_online and client)
        else engine.export_mitre_navigator_layer()
    )

    k1, k2, k3, k4 = st.columns([1, 1, 1, 1.4])
    k1.metric("Mapped Alerts", coverage.get("total_alerts_mapped", 0))
    k2.metric(
        "Observed Techniques",
        f"{coverage.get('observed_techniques_count', 0)} / {coverage.get('total_catalog_techniques', 9)}",
    )
    active_tactics = sum(1 for col in coverage.get("matrix", []) if col.get("total_hits", 0) > 0)
    k3.metric("Active Tactics", f"{active_tactics} / {len(coverage.get('matrix', []))}")
    with k4:
        st.download_button(
            label="📥 Export ATT&CK Navigator (.json)",
            data=json.dumps(navigator_layer, indent=2),
            file_name="cloudpulse_attack_navigator_layer.json",
            mime="application/json",
            use_container_width=True,
        )

    st.markdown("#### Enterprise Cloud MITRE ATT&CK Coverage Grid")
    _render_mitre_matrix_grid(coverage)

    col_chart, col_ref = st.columns([1.4, 1.1])
    with col_chart:
        st.plotly_chart(build_mitre_tactic_bar_chart(coverage), use_container_width=True)
    with col_ref:
        st.markdown("#### Technique Intelligence Lookup")
        chosen_tid = st.selectbox(
            "Inspect MITRE Technique Specification:",
            options=list(MITRE_TECHNIQUE_CATALOG.keys()),
            format_func=lambda tid: f"{tid} — {MITRE_TECHNIQUE_CATALOG[tid].name}",
            key="mitre_lookup_tid",
        )
        tech_obj = MITRE_TECHNIQUE_CATALOG[chosen_tid]
        st.markdown(
            f"**Tactic:** `{tech_obj.tactic_id}: {tech_obj.tactic_name}`  \n"
            f"**Platforms:** `{', '.join(tech_obj.cloud_platforms)}`  \n"
            f"**Mitigations:** `{', '.join(tech_obj.mitigations)}`  \n"
            f"*{tech_obj.description}*"
        )

    st.markdown("---")

    # 2. Interactive Query-Based Threat Hunting Workbench
    st.markdown("### Interactive SOC Threat Hunting Workbench")

    preset_cols = st.columns(len(HUNT_PRESET_QUERIES))
    if "hunt_query_text" not in st.session_state:
        st.session_state.hunt_query_text = ""

    for idx, (label, preset_q) in enumerate(HUNT_PRESET_QUERIES.items()):
        with preset_cols[idx]:
            if st.button(label, use_container_width=True, key=f"hunt_preset_{idx}"):
                st.session_state.hunt_query_text = preset_q

    q_col1, q_col2, q_col3, q_col4 = st.columns([2.4, 1.1, 1.1, 0.9])
    with q_col1:
        query_text = st.text_input(
            "Hunt Query (supports `field>val`, `severity>=HIGH`, `technique:T1498`, `tactic:Impact`, keywords):",
            key="hunt_query_text",
            placeholder="e.g. severity>=HIGH request_count>500 technique:T1498",
        )
    with q_col2:
        sev_filter = st.multiselect(
            "Severity Filter:",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=[],
            key="hunt_sev_filter",
        )
    with q_col3:
        tactic_filter = st.multiselect(
            "Tactic Filter:",
            options=["Reconnaissance", "Initial Access", "Credential Access", "Discovery", "Collection", "Exfiltration", "Impact"],
            default=[],
            key="hunt_tactic_filter",
        )
    with q_col4:
        min_conf = st.slider("Min Conf:", 0.0, 1.0, 0.0, 0.05, key="hunt_min_conf")

    matched = hunt_alerts(
        alerts=alerts,
        mapper=engine.mitre_mapper,
        query_text=query_text,
        severities=sev_filter or None,
        tactics=tactic_filter or None,
        min_confidence=min_conf,
    )

    st.markdown(f"**Hunt Matches:** `{len(matched)}` alert(s) out of `{len(alerts)}` total records")
    if not matched:
        st.caption("No alerts matched the current hunt filter criteria. Clear filters or seed sample multi-vector incidents above.")
        return

    df_hunt = build_hunt_dataframe(matched)
    st.dataframe(df_hunt, use_container_width=True, hide_index=True)

    for a in matched[:15]:
        aid = str(a.get("alert_id", ""))
        mitre_data = a.get("mitre") or {}
        primary = mitre_data.get("primary_technique") or {}
        tech_meta = primary.get("technique") or {}
        tid = tech_meta.get("technique_id", "N/A")
        tname = tech_meta.get("name", "Anomaly")
        title = (
            f"🎯 `{tid}` ({tname}) | [{a.get('severity')}] {a.get('threat_hypothesis')} "
            f"| Conf: {float(a.get('confidence_score', 0.0))*100:.0f}% | ID: `{aid[:8]}`"
        )
        with st.expander(title, expanded=False):
            st.markdown(f"**Narrative:** {a.get('explanation_narrative')}")
            signals = primary.get("matched_signals", [])
            if signals:
                st.markdown("**Corroborated MITRE & SHAP Signals:** `" + "` &bull; `".join(signals) + "`")
            st.markdown(f"**Recommended Mitigation:** {a.get('recommended_mitigation')}")
