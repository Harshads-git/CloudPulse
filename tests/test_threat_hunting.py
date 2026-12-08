"""Tests for Day 22 Visual MITRE ATT&CK Matrix & Interactive Threat Hunting Workbench."""

from __future__ import annotations

from unittest.mock import MagicMock, patch
import pandas as pd
import plotly.graph_objects as go

from dashboard.api_client import DashboardApiClient
from dashboard.components.threat_hunting import (
    HUNT_PRESET_QUERIES,
    build_hunt_dataframe,
    build_mitre_tactic_bar_chart,
    hunt_alerts,
)
from dashboard.engine_bridge import OfflineDetectionEngine
from engine.mitre import MITREAttackMapper


def test_seed_multi_vector_hunt_and_query_predicates() -> None:
    """Verify Threat Hunting query engine filters alerts by severity, MITRE, tactics, and metrics."""
    engine = OfflineDetectionEngine.get_instance()
    engine.seed_threat_hunt_dataset()
    alerts = engine.get_alerts(limit=50)
    assert len(alerts) >= 4

    mapper = MITREAttackMapper()

    # 1. Severity & volumetric predicate
    ddos_hits = hunt_alerts(alerts, mapper=mapper, query_text="severity>=HIGH request_count>1000")
    assert len(ddos_hits) >= 1
    assert all(h["raw_window_metrics"]["request_count"] > 1000 for h in ddos_hits)

    # 2. MITRE technique predicate
    cred_hits = hunt_alerts(alerts, mapper=mapper, query_text="technique:T1110.004 auth_failure_count>=10")
    assert len(cred_hits) >= 1
    assert any("T1110.004" in h["mitre"]["all_technique_ids"] for h in cred_hits)

    # 3. Exfiltration egress byte threshold predicate
    exfil_hits = hunt_alerts(alerts, mapper=mapper, query_text="total_response_bytes>=1048576")
    assert len(exfil_hits) >= 1

    # 4. Tactic & free-text keyword combined filter
    recon_hits = hunt_alerts(
        alerts,
        mapper=mapper,
        query_text="off_hour_ratio>=0.5",
        tactics=["Reconnaissance"],
    )
    assert len(recon_hits) >= 1

    # 5. Preset queries execute cleanly without errors
    for q in HUNT_PRESET_QUERIES.values():
        res = hunt_alerts(alerts, mapper=mapper, query_text=q)
        assert isinstance(res, list)


def test_hunt_dataframe_and_mitre_bar_chart() -> None:
    """Verify DataFrame transformation and Plotly tactic distribution chart."""
    engine = OfflineDetectionEngine.get_instance()
    engine.seed_threat_hunt_dataset()
    alerts = engine.get_alerts(limit=20)

    matched = hunt_alerts(alerts, mapper=engine.mitre_mapper)
    df = build_hunt_dataframe(matched)
    assert isinstance(df, pd.DataFrame)
    assert len(df) == len(matched)
    assert {"Alert ID", "Severity", "Hypothesis", "MITRE IDs", "Egress (MB)"}.issubset(set(df.columns))

    coverage = engine.get_mitre_matrix_coverage()
    fig = build_mitre_tactic_bar_chart(coverage)
    assert isinstance(fig, go.Figure)
    assert len(fig.data) == 1


def test_api_client_mitre_methods() -> None:
    """Verify DashboardApiClient wraps /intel/mitre/coverage and /navigator cleanly."""
    client = DashboardApiClient(base_url="http://127.0.0.1:8000")

    mock_cov = MagicMock()
    mock_cov.status_code = 200
    mock_cov.json.return_value = {"total_alerts_mapped": 4, "observed_techniques_count": 5, "matrix": []}
    with patch("requests.get", return_value=mock_cov):
        cov = client.get_mitre_coverage(limit=100)
        assert cov["observed_techniques_count"] == 5

    mock_nav = MagicMock()
    mock_nav.status_code = 200
    mock_nav.json.return_value = {"domain": "enterprise-attack", "versions": {"layer": "4.5"}}
    with patch("requests.get", return_value=mock_nav):
        nav = client.export_mitre_navigator(limit=100)
        assert nav["versions"]["layer"] == "4.5"
