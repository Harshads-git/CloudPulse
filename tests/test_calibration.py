"""Unit and integration tests for Day 24 Adaptive Online Calibration & Baseline Updater."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import numpy as np
import pytest
from fastapi.testclient import TestClient

from api.main import app
from api.schemas import WindowAggregate
from dashboard.engine_bridge import OfflineDetectionEngine
from data.synthetic_generator import SyntheticTelemetryGenerator
from engine.calibration import AdaptiveCalibrationManager, CalibrationPolicy
from engine.drift import ConceptDriftMonitor, DriftStatus
from engine.explainability import ShapExplainerEngine
from engine.isolation_forest import HybridThreatEnsemble, IsolationForestDetector
from engine.windowing import TemporalWindowAggregator
from engine.zscore_filter import StatisticalFilterEngine


def _make_window(
    idx: int,
    request_count: int = 25,
    mean_duration_ms: float = 42.0,
    p95_duration_ms: float = 68.0,
    unique_source_ips: int = 20,
    total_response_bytes: int = 45000,
    auth_failure_count: int = 0,
    error_rate_5xx: float = 0.0,
    bot_agent_ratio: float = 0.0,
) -> WindowAggregate:
    base = datetime(2026, 12, 10, 14, 0, tzinfo=timezone.utc) + timedelta(seconds=idx * 60)
    err_5xx_count = int(round(request_count * error_rate_5xx))
    return WindowAggregate(
        window_start=base,
        window_end=base + timedelta(seconds=60),
        duration_seconds=60.0,
        request_count=request_count,
        request_rate_per_sec=round(request_count / 60.0, 4),
        error_count_4xx=1,
        error_count_5xx=err_5xx_count,
        error_rate_4xx=round(1.0 / max(1, request_count), 4),
        error_rate_5xx=round(error_rate_5xx, 4),
        mean_duration_ms=mean_duration_ms,
        p95_duration_ms=p95_duration_ms,
        unique_source_ips=unique_source_ips,
        unique_users=max(2, unique_source_ips // 3),
        total_request_bytes=request_count * 500,
        total_response_bytes=total_response_bytes,
        mean_response_bytes=round(total_response_bytes / max(1, request_count), 2),
        auth_failure_count=auth_failure_count,
        off_hour_ratio=0.0,
        bot_agent_ratio=bot_agent_ratio,
    )


def _build_full_pipeline():
    rng = np.random.default_rng(42)
    baseline_windows = [
        _make_window(
            i,
            request_count=int(rng.normal(25, 3)),
            mean_duration_ms=float(rng.normal(42, 3)),
            p95_duration_ms=float(rng.normal(68, 5)),
            unique_source_ips=int(rng.normal(20, 2)),
            total_response_bytes=int(rng.normal(45000, 3000)),
        )
        for i in range(40)
    ]

    stat_engine = StatisticalFilterEngine(z_threshold=3.0)
    for w in baseline_windows:
        stat_engine.evaluate_window(w)

    detector = IsolationForestDetector(n_estimators=40, contamination=0.03, random_state=42)
    detector.fit(baseline_windows)
    detector.calibrate_threshold(baseline_windows, target_fpr=0.02)

    ensemble = HybridThreatEnsemble(statistical_engine=stat_engine, ai_detector=detector)
    raw_bg = np.array(
        [[w.to_feature_vector().get(c, 0.0) for c in detector.feature_names] for w in baseline_windows],
        dtype=np.float64,
    )
    explainer = ShapExplainerEngine(
        model=detector.model,
        scaler=detector.scaler,
        background_data=raw_bg,
        feature_names=detector.feature_names,
    )
    drift_monitor = ConceptDriftMonitor(
        ph_delta=0.2,
        ph_lambda=12.0,
        ks_min_samples=15,
    ).fit_reference(baseline_windows)

    manager = AdaptiveCalibrationManager(
        detector=detector,
        stat_engine=stat_engine,
        drift_monitor=drift_monitor,
        explainer=explainer,
        ensemble=ensemble,
        policy=CalibrationPolicy(min_candidate_windows=15, cooldown_seconds=0.0),
    )
    return detector, stat_engine, ensemble, explainer, manager


def test_anti_poisoning_guardrails_reject_attacks() -> None:
    """Verify AdaptiveCalibrationManager blocks malicious attack windows from baseline updates."""
    _, _, _, _, manager = _build_full_pipeline()

    cred_attack = _make_window(1, request_count=120, auth_failure_count=45, bot_agent_ratio=0.9)
    res_cred = manager.observe_and_adapt(cred_attack)
    assert res_cred["candidate_accepted"] is False
    assert manager.poison_filtered_total == 1

    ddos_crash = _make_window(2, request_count=1000, error_rate_5xx=0.25, bot_agent_ratio=0.8)
    res_ddos = manager.observe_and_adapt(ddos_crash)
    assert res_ddos["candidate_accepted"] is False

    exfil_spike = _make_window(3, request_count=40, total_response_bytes=20_000_000)
    res_exfil = manager.observe_and_adapt(exfil_spike)
    assert res_exfil["candidate_accepted"] is False

    with pytest.raises(ValueError, match="Insufficient clean baseline windows"):
        manager.recalibrate_from_windows([cred_attack] * 12)


def test_zero_downtime_auto_recalibration_on_organic_drift() -> None:
    """Verify drift triggers online hot-swap eliminating false alarms while catching real DDoS."""
    detector, _, ensemble, explainer, manager = _build_full_pipeline()
    rng = np.random.default_rng(77)

    # Organic 4x traffic growth (clean workload, zero errors/bots)
    organic_scaled = [
        _make_window(
            100 + i,
            request_count=int(rng.normal(95, 5)),
            mean_duration_ms=float(rng.normal(75, 4)),
            p95_duration_ms=float(rng.normal(115, 6)),
            unique_source_ips=int(rng.normal(75, 4)),
            total_response_bytes=int(rng.normal(180000, 9000)),
        )
        for i in range(25)
    ]

    # Before adaptation, the new 4x workload triggers false alarms against old 25-req baseline
    pre_adapt_alert = ensemble.evaluate(organic_scaled[0])
    assert pre_adapt_alert is not None

    # Stream shifted clean windows through online adaptive manager
    triggered_events = []
    for w in organic_scaled:
        res = manager.observe_and_adapt(w)
        if res["calibration_triggered"] and res["calibration_event"] is not None:
            triggered_events.append(res["calibration_event"])

    assert len(triggered_events) >= 1
    cal_evt = triggered_events[-1]
    assert cal_evt.old_baseline_request_mean < 40.0
    assert cal_evt.new_baseline_request_mean > 80.0
    assert cal_evt.rebuilt_model is True

    # SHAP background also updated dynamically without service restart
    req_idx = detector.feature_names.index("request_count")
    assert explainer.baseline_unscaled_means[req_idx] > 80.0

    # After adaptation, fresh 4x organic traffic passes normally without false alarms
    fresh_organic = _make_window(
        200,
        request_count=96,
        mean_duration_ms=74.0,
        p95_duration_ms=114.0,
        unique_source_ips=76,
        total_response_bytes=182000,
    )
    assert ensemble.evaluate(fresh_organic) is None

    # Real volumetric DDoS flood MUST STILL be caught immediately!
    real_ddos = _make_window(
        201,
        request_count=3500,
        mean_duration_ms=260.0,
        p95_duration_ms=520.0,
        unique_source_ips=2800,
        total_response_bytes=7000000,
        error_rate_5xx=0.05,
        bot_agent_ratio=0.90,
    )
    assert ensemble.evaluate(real_ddos) is not None


def test_offline_engine_and_api_mlops_endpoints() -> None:
    """Verify OfflineDetectionEngine helpers and FastAPI /mlops/* endpoints."""
    engine = OfflineDetectionEngine.get_instance()
    status_before = engine.get_mlops_status()
    assert "calibration" in status_before
    assert status_before["calibration"]["auto_recalibrate_enabled"] is True

    rng = np.random.default_rng(11)
    clean_windows = [
        _make_window(
            i,
            request_count=int(rng.normal(22, 3)),
            mean_duration_ms=float(rng.normal(40, 3)),
            p95_duration_ms=float(rng.normal(62, 5)),
            unique_source_ips=int(rng.normal(18, 2)),
            total_response_bytes=int(rng.normal(40000, 3000)),
        )
        for i in range(15)
    ]

    with TestClient(app) as client:
        st_resp = client.get("/mlops/status")
        assert st_resp.status_code == 200
        assert st_resp.json()["calibration"]["target_fpr"] == 0.02

        obs_resp = client.post(
            "/mlops/observe",
            json={"windows": [w.model_dump(mode="json") for w in clean_windows]},
        )
        assert obs_resp.status_code == 200
        assert obs_resp.json()["candidates_accepted"] == 15

        rec_resp = client.post(
            "/mlops/recalibrate",
            json={
                "windows": [w.model_dump(mode="json") for w in clean_windows],
                "trigger_reason": "API integration recalibration test",
                "target_fpr": 0.03,
            },
        )
        assert rec_resp.status_code == 200
        rec_data = rec_resp.json()
        assert rec_data["status"] == "recalibrated"
        assert rec_data["event"]["samples_used"] == 15
        assert rec_data["mlops_status"]["total_calibrations"] >= 1
