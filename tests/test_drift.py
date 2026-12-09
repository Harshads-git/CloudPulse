"""Unit tests for Day 23 Statistical Concept Drift Detection (Page-Hinkley & KS-Test)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import numpy as np
import pytest

from api.schemas import WindowAggregate
from data.synthetic_generator import SyntheticTelemetryGenerator
from engine.drift import (
    ConceptDriftMonitor,
    DriftStatus,
    KolmogorovSmirnovDriftTracker,
    PageHinkleyDetector,
)
from engine.windowing import TemporalWindowAggregator


def _make_window(
    idx: int,
    request_count: int = 20,
    mean_duration_ms: float = 40.0,
    p95_duration_ms: float = 65.0,
    unique_source_ips: int = 18,
    total_response_bytes: int = 42000,
) -> WindowAggregate:
    base = datetime(2026, 12, 9, 14, 0, tzinfo=timezone.utc) + timedelta(seconds=idx * 10)
    return WindowAggregate(
        window_start=base,
        window_end=base + timedelta(seconds=60),
        duration_seconds=60.0,
        request_count=request_count,
        request_rate_per_sec=round(request_count / 60.0, 4),
        error_count_4xx=1,
        error_count_5xx=0,
        error_rate_4xx=round(1.0 / max(1, request_count), 4),
        error_rate_5xx=0.0,
        mean_duration_ms=mean_duration_ms,
        p95_duration_ms=p95_duration_ms,
        unique_source_ips=unique_source_ips,
        unique_users=5,
        total_request_bytes=request_count * 500,
        total_response_bytes=total_response_bytes,
        mean_response_bytes=round(total_response_bytes / max(1, request_count), 2),
        auth_failure_count=0,
        off_hour_ratio=0.0,
        bot_agent_ratio=0.0,
    )


def test_page_hinkley_bidirectional_drift_detection() -> None:
    """Verify Page-Hinkley remains STABLE on noise and detects upward/downward mean shifts."""
    rng = np.random.default_rng(42)
    ph = PageHinkleyDetector(delta=0.15, threshold_lambda=12.0, min_instances=10)

    # Stable phase (mean=50, std=2)
    for val in rng.normal(50.0, 2.0, size=40):
        res = ph.update("latency_ms", float(val))
        assert res.status == DriftStatus.STABLE

    # Upward mean shift (+12 units -> +6 sigma)
    up_statuses = []
    up_dirs = []
    for val in rng.normal(62.0, 2.0, size=20):
        res = ph.update("latency_ms", float(val))
        up_statuses.append(res.status)
        up_dirs.append(res.drift_direction)

    assert DriftStatus.DRIFT_DETECTED in up_statuses
    assert "INCREASE" in up_dirs

    # Reset and test downward mean shift (-10 units -> -5 sigma)
    ph.reset_metric("latency_ms", keep_reference=True)
    down_statuses = []
    down_dirs = []
    for val in rng.normal(40.0, 2.0, size=20):
        res = ph.update("latency_ms", float(val))
        down_statuses.append(res.status)
        down_dirs.append(res.drift_direction)

    assert DriftStatus.DRIFT_DETECTED in down_statuses
    assert "DECREASE" in down_dirs


def test_ks_drift_tracker_distribution_divergence() -> None:
    """Verify two-sample KS test passes matching windows and flags shifted distributions."""
    rng = np.random.default_rng(7)
    ref_windows = [
        _make_window(
            i,
            request_count=int(rng.normal(25, 3)),
            mean_duration_ms=float(rng.normal(42, 4)),
            p95_duration_ms=float(rng.normal(68, 6)),
            unique_source_ips=int(rng.normal(20, 2)),
            total_response_bytes=int(rng.normal(45000, 4000)),
        )
        for i in range(40)
    ]

    tracker = KolmogorovSmirnovDriftTracker(min_recent_samples=15, alpha=0.01, min_effect_size=0.25)
    tracker.fit_reference(ref_windows)

    # Clean in-distribution windows
    clean_windows = [
        _make_window(
            100 + i,
            request_count=int(rng.normal(25, 3)),
            mean_duration_ms=float(rng.normal(42, 4)),
            p95_duration_ms=float(rng.normal(68, 6)),
            unique_source_ips=int(rng.normal(20, 2)),
            total_response_bytes=int(rng.normal(45000, 4000)),
        )
        for i in range(25)
    ]
    clean_res = tracker.evaluate(comparison_windows=clean_windows)
    assert len(clean_res) == 13
    assert clean_res["request_count"].drifted is False
    assert clean_res["off_hour_ratio"].ks_statistic == 0.0
    assert clean_res["off_hour_ratio"].drifted is False

    # Shifted production traffic (organic 3x workload growth + latency increase)
    shifted_windows = [
        _make_window(
            200 + i,
            request_count=int(rng.normal(80, 5)),
            mean_duration_ms=float(rng.normal(95, 6)),
            p95_duration_ms=float(rng.normal(140, 8)),
            unique_source_ips=int(rng.normal(65, 4)),
            total_response_bytes=int(rng.normal(160000, 10000)),
        )
        for i in range(25)
    ]
    shifted_res = tracker.evaluate(comparison_windows=shifted_windows)
    assert shifted_res["request_count"].drifted is True
    assert shifted_res["mean_duration_ms"].drifted is True
    assert shifted_res["total_response_bytes"].drifted is True
    assert shifted_res["request_count"].p_value < 0.01


def test_concept_drift_monitor_end_to_end() -> None:
    """Verify ConceptDriftMonitor tracks reference baseline vs clean & drifted workloads."""
    gen = SyntheticTelemetryGenerator(seed=42)
    # Use tumbling 60s windows so samples satisfy i.i.d. assumption for two-sample KS tests
    agg = TemporalWindowAggregator(window_size_seconds=60.0, hop_seconds=60.0)

    ref_events = gen.generate_batch(count=900, inject_attack=None)
    ref_windows = agg.aggregate_batch(ref_events)[1:-1]

    monitor = ConceptDriftMonitor(ph_delta=0.25, ph_lambda=25.0, ks_min_samples=15)
    monitor.fit_reference(ref_windows)

    # Observe fresh independent nominal windows from same diurnal distribution & rate
    gen_fresh = SyntheticTelemetryGenerator(seed=99)
    fresh_windows = agg.aggregate_batch(gen_fresh.generate_batch(count=900, inject_attack=None))[1:-1]
    clean_report = monitor.evaluate_batch(fresh_windows)
    assert clean_report.overall_status in (DriftStatus.STABLE, DriftStatus.WARNING)
    assert clean_report.drift_score < 0.35

    # Observe organic scaled workload drift (4x baseline traffic growth)
    rng = np.random.default_rng(123)
    drifted_windows = [
        _make_window(
            i,
            request_count=int(rng.normal(90, 6)),
            mean_duration_ms=float(rng.normal(110, 5)),
            p95_duration_ms=float(rng.normal(175, 8)),
            unique_source_ips=int(rng.normal(75, 5)),
            total_response_bytes=int(rng.normal(220000, 12000)),
        )
        for i in range(25)
    ]
    drift_report = monitor.evaluate_batch(drifted_windows)
    assert drift_report.overall_status == DriftStatus.DRIFT_DETECTED
    assert len(drift_report.drifted_features_ks) >= 2
    assert len(drift_report.drifted_metrics_ph) >= 2
    assert "recalibration" in drift_report.recommendation.lower()

    monitor.reset_monitoring()
    assert monitor.windows_observed == 0
    assert monitor.last_report is None
