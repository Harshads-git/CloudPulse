"""MLOps Statistical Concept Drift Detection Engine.

Monitors production telemetry windows for data and concept drift using two
complementary statistical frameworks:
1. Bidirectional Page-Hinkley Sequential Test: Detects abrupt or gradual mean
   shifts across standardized streaming metrics in O(1) per observation.
2. Two-Sample Kolmogorov-Smirnov (KS) Divergence Tracker: Compares recent
   production feature distributions against the calibrated training baseline
   across all 13 canonical temporal dimensions.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Deque, Dict, List, Optional, Sequence
import numpy as np
from pydantic import BaseModel, Field
from scipy import stats

from api.schemas import WindowAggregate
from engine.windowing import CANONICAL_FEATURE_NAMES


class DriftStatus(str, Enum):
    """Operational concept drift state."""

    STABLE = "STABLE"
    WARNING = "WARNING"
    DRIFT_DETECTED = "DRIFT_DETECTED"


class PageHinkleyResult(BaseModel):
    """Per-metric result from bidirectional Page-Hinkley sequential change detection."""

    metric_name: str
    sample_count: int
    running_mean: float
    ph_statistic_up: float
    ph_statistic_down: float
    ph_score: float
    threshold_lambda: float
    status: DriftStatus
    drift_direction: str = "NONE"


class FeatureKSResult(BaseModel):
    """Per-feature result from Two-Sample Kolmogorov-Smirnov distribution test."""

    feature_name: str
    ks_statistic: float = Field(..., ge=0.0, le=1.0)
    p_value: float = Field(..., ge=0.0, le=1.0)
    reference_mean: float
    current_mean: float
    drifted: bool


class DriftReport(BaseModel):
    """Aggregated concept drift evaluation across Page-Hinkley and KS detectors."""

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    overall_status: DriftStatus
    windows_observed: int
    drift_score: float = Field(..., ge=0.0, le=1.0)
    drifted_metrics_ph: List[str] = Field(default_factory=list)
    drifted_features_ks: List[str] = Field(default_factory=list)
    ph_results: Dict[str, PageHinkleyResult] = Field(default_factory=dict)
    ks_results: Dict[str, FeatureKSResult] = Field(default_factory=dict)
    recommendation: str


@dataclass
class _PHMetricState:
    """Internal sequential accumulator for one standardized metric."""

    sample_count: int = 0
    raw_mean: float = 0.0
    norm_mean: float = 0.0
    cum_up: float = 0.0
    min_up: float = 0.0
    cum_down: float = 0.0
    min_down: float = 0.0
    ref_center: Optional[float] = None
    ref_scale: Optional[float] = None
    warmup_values: Optional[List[float]] = None


class PageHinkleyDetector:
    """Scale-normalized bidirectional Page-Hinkley change-point detector."""

    def __init__(
        self,
        delta: float = 0.1,
        threshold_lambda: float = 15.0,
        warning_ratio: float = 0.65,
        min_instances: int = 15,
    ) -> None:
        """Initialize Page-Hinkley test parameters (in standardized z-units).

        Args:
            delta: Permissible noise magnitude tolerance (in baseline std units).
            threshold_lambda: Cumulative deviation threshold confirming drift.
            warning_ratio: Fraction of `threshold_lambda` triggering WARNING state.
            min_instances: Warmup samples before self-calibration/change checks.
        """
        self.delta = max(1e-4, float(delta))
        self.threshold_lambda = max(1.0, float(threshold_lambda))
        self.warning_ratio = min(0.95, max(0.2, float(warning_ratio)))
        self.min_instances = max(5, int(min_instances))
        self._states: Dict[str, _PHMetricState] = {}

    def set_reference_stats(self, metric_name: str, mean: float, std: float) -> None:
        """Seed baseline normalization parameters from historical reference data."""
        state = self._states.setdefault(metric_name, _PHMetricState())
        state.ref_center = float(mean)
        state.ref_scale = max(1e-3, float(std))
        state.warmup_values = None

    def update(self, metric_name: str, value: float) -> PageHinkleyResult:
        """Ingest one metric observation and update bidirectional CUSUM statistics."""
        val = float(value)
        state = self._states.setdefault(metric_name, _PHMetricState())
        state.sample_count += 1
        n = state.sample_count

        # Update cumulative raw mean incrementally
        state.raw_mean += (val - state.raw_mean) / n

        # Self-calibrate normalization scale during warmup if no explicit reference exists
        if state.ref_center is None or state.ref_scale is None:
            if state.warmup_values is None:
                state.warmup_values = []
            state.warmup_values.append(val)
            if len(state.warmup_values) < self.min_instances:
                return PageHinkleyResult(
                    metric_name=metric_name,
                    sample_count=n,
                    running_mean=round(state.raw_mean, 4),
                    ph_statistic_up=0.0,
                    ph_statistic_down=0.0,
                    ph_score=0.0,
                    threshold_lambda=self.threshold_lambda,
                    status=DriftStatus.STABLE,
                    drift_direction="NONE",
                )
            arr = np.array(state.warmup_values, dtype=np.float64)
            state.ref_center = float(np.mean(arr))
            state.ref_scale = max(1e-3, float(np.std(arr)))
            state.warmup_values = None
            return PageHinkleyResult(
                metric_name=metric_name,
                sample_count=n,
                running_mean=round(state.raw_mean, 4),
                ph_statistic_up=0.0,
                ph_statistic_down=0.0,
                ph_score=0.0,
                threshold_lambda=self.threshold_lambda,
                status=DriftStatus.STABLE,
                drift_direction="NONE",
            )

        # Standardize observation against baseline distribution
        z_val = (val - state.ref_center) / state.ref_scale
        # Keep baseline inertia (>= 30 samples) so sudden shifts after reset are not swallowed at n=1
        effective_n = min(100, max(30, n))
        state.norm_mean += (z_val - state.norm_mean) / effective_n

        # Upward & downward Page-Hinkley cumulative sum statistics
        state.cum_up += z_val - state.norm_mean - self.delta
        state.min_up = min(state.min_up, state.cum_up)
        ph_up = max(0.0, state.cum_up - state.min_up)

        state.cum_down += state.norm_mean - z_val - self.delta
        state.min_down = min(state.min_down, state.cum_down)
        ph_down = max(0.0, state.cum_down - state.min_down)

        ph_score = max(ph_up, ph_down)
        direction = "NONE"
        if ph_score > 0.0:
            direction = "INCREASE" if ph_up >= ph_down else "DECREASE"

        warn_thresh = self.threshold_lambda * self.warning_ratio
        if ph_score >= self.threshold_lambda:
            status = DriftStatus.DRIFT_DETECTED
        elif ph_score >= warn_thresh:
            status = DriftStatus.WARNING
        else:
            status = DriftStatus.STABLE

        return PageHinkleyResult(
            metric_name=metric_name,
            sample_count=n,
            running_mean=round(state.raw_mean, 4),
            ph_statistic_up=round(ph_up, 4),
            ph_statistic_down=round(ph_down, 4),
            ph_score=round(ph_score, 4),
            threshold_lambda=self.threshold_lambda,
            status=status,
            drift_direction=direction if status != DriftStatus.STABLE else "NONE",
        )

    def reset_metric(self, metric_name: str, keep_reference: bool = True) -> None:
        """Reset CUSUM accumulators after drift acknowledgment or recalibration."""
        prev = self._states.get(metric_name)
        new_state = _PHMetricState()
        if keep_reference and prev is not None:
            new_state.ref_center = prev.ref_center
            new_state.ref_scale = prev.ref_scale
        self._states[metric_name] = new_state

    def reset_all(self, keep_reference: bool = True) -> None:
        """Reset all tracked metrics."""
        for name in list(self._states.keys()):
            self.reset_metric(name, keep_reference=keep_reference)


class KolmogorovSmirnovDriftTracker:
    """Two-sample KS feature distribution divergence tracker across temporal windows."""

    def __init__(
        self,
        feature_names: Optional[List[str]] = None,
        recent_window_size: int = 60,
        min_recent_samples: int = 15,
        alpha: float = 0.01,
        min_effect_size: float = 0.25,
    ) -> None:
        self.feature_names = feature_names or list(CANONICAL_FEATURE_NAMES)
        self.recent_window_size = max(10, int(recent_window_size))
        self.min_recent_samples = max(5, int(min_recent_samples))
        self.alpha = float(alpha)
        self.min_effect_size = float(min_effect_size)

        self._reference_matrix: Optional[np.ndarray] = None
        self._recent_buffer: Deque[List[float]] = deque(maxlen=self.recent_window_size)

    def _windows_to_matrix(self, windows: Sequence[WindowAggregate]) -> np.ndarray:
        rows = [
            [float(w.to_feature_vector().get(col, 0.0)) for col in self.feature_names]
            for w in windows
        ]
        return np.array(rows, dtype=np.float64)

    def fit_reference(self, reference_windows: Sequence[WindowAggregate]) -> None:
        """Set clean baseline distribution from reference temporal windows."""
        if len(reference_windows) < 5:
            raise ValueError("Need at least 5 reference windows to initialize KS baseline.")
        self._reference_matrix = self._windows_to_matrix(reference_windows)
        self._recent_buffer.clear()

    def observe(self, window: WindowAggregate) -> None:
        """Append one production temporal window to the sliding comparison buffer."""
        fmap = window.to_feature_vector()
        self._recent_buffer.append([float(fmap.get(col, 0.0)) for col in self.feature_names])

    def evaluate(
        self,
        comparison_windows: Optional[Sequence[WindowAggregate]] = None,
    ) -> Dict[str, FeatureKSResult]:
        """Run two-sample KS test per feature between reference baseline and recent slice."""
        if self._reference_matrix is None:
            return {}

        if comparison_windows is not None:
            if len(comparison_windows) < self.min_recent_samples:
                return {}
            cur_matrix = self._windows_to_matrix(comparison_windows)
        else:
            if len(self._recent_buffer) < self.min_recent_samples:
                return {}
            cur_matrix = np.array(self._recent_buffer, dtype=np.float64)

        results: Dict[str, FeatureKSResult] = {}
        for idx, feat in enumerate(self.feature_names):
            ref_col = self._reference_matrix[:, idx]
            cur_col = cur_matrix[:, idx]

            ref_mean = float(np.mean(ref_col))
            cur_mean = float(np.mean(cur_col))

            # If both distributions are constant and identical, zero divergence
            if np.all(ref_col == ref_col[0]) and np.all(cur_col == ref_col[0]):
                ks_stat, p_val = 0.0, 1.0
            else:
                ks_res = stats.ks_2samp(ref_col, cur_col, method="auto")
                ks_stat = float(ks_res.statistic)
                p_val = float(ks_res.pvalue)

            is_drifted = bool(p_val < self.alpha and ks_stat >= self.min_effect_size)
            results[feat] = FeatureKSResult(
                feature_name=feat,
                ks_statistic=round(ks_stat, 4),
                p_value=round(p_val, 6),
                reference_mean=round(ref_mean, 4),
                current_mean=round(cur_mean, 4),
                drifted=is_drifted,
            )

        return results


class ConceptDriftMonitor:
    """Unified MLOps drift coordinator combining Page-Hinkley and KS-test."""

    def __init__(
        self,
        monitored_features: Optional[List[str]] = None,
        ph_delta: float = 0.15,
        ph_lambda: float = 15.0,
        ks_window_size: int = 50,
        ks_min_samples: int = 15,
        ks_alpha: float = 0.01,
        ks_min_effect_size: float = 0.25,
        min_drifted_features_for_global_drift: int = 2,
    ) -> None:
        self.monitored_features = monitored_features or list(CANONICAL_FEATURE_NAMES)
        self.min_drifted_features_for_global_drift = max(1, min_drifted_features_for_global_drift)

        self.ph_detector = PageHinkleyDetector(
            delta=ph_delta,
            threshold_lambda=ph_lambda,
        )
        self.ks_tracker = KolmogorovSmirnovDriftTracker(
            feature_names=self.monitored_features,
            recent_window_size=ks_window_size,
            min_recent_samples=ks_min_samples,
            alpha=ks_alpha,
            min_effect_size=ks_min_effect_size,
        )
        self.windows_observed: int = 0
        self.last_report: Optional[DriftReport] = None

    def fit_reference(self, reference_windows: Sequence[WindowAggregate]) -> "ConceptDriftMonitor":
        """Calibrate both KS reference distributions and Page-Hinkley feature scales."""
        self.ks_tracker.fit_reference(reference_windows)

        rows = [
            [float(w.to_feature_vector().get(col, 0.0)) for col in self.monitored_features]
            for w in reference_windows
        ]
        mat = np.array(rows, dtype=np.float64)
        for idx, feat in enumerate(self.monitored_features):
            col = mat[:, idx]
            self.ph_detector.set_reference_stats(
                metric_name=feat,
                mean=float(np.mean(col)),
                std=float(np.std(col)),
            )
            self.ph_detector.reset_metric(feat, keep_reference=True)
        return self

    def observe_window(self, window: WindowAggregate) -> DriftReport:
        """Record one production window, update Page-Hinkley & KS buffers, and emit DriftReport."""
        self.windows_observed += 1
        fmap = window.to_feature_vector()

        ph_results: Dict[str, PageHinkleyResult] = {}
        drifted_ph: List[str] = []
        warning_ph: List[str] = []

        for feat in self.monitored_features:
            res = self.ph_detector.update(feat, fmap.get(feat, 0.0))
            ph_results[feat] = res
            if res.status == DriftStatus.DRIFT_DETECTED:
                drifted_ph.append(feat)
            elif res.status == DriftStatus.WARNING:
                warning_ph.append(feat)

        self.ks_tracker.observe(window)
        ks_results = self.ks_tracker.evaluate()
        drifted_ks = [feat for feat, res in ks_results.items() if res.drifted]

        return self._compile_report(
            ph_results=ph_results,
            drifted_ph=drifted_ph,
            warning_ph=warning_ph,
            ks_results=ks_results,
            drifted_ks=drifted_ks,
        )

    def evaluate_batch(self, windows: Sequence[WindowAggregate]) -> DriftReport:
        """Evaluate an entire batch of production windows sequentially and summarize drift."""
        report: Optional[DriftReport] = None
        for w in windows:
            report = self.observe_window(w)
        if report is None:
            return DriftReport(
                overall_status=DriftStatus.STABLE,
                windows_observed=self.windows_observed,
                drift_score=0.0,
                recommendation="No windows observed yet.",
            )
        return report

    def _compile_report(
        self,
        ph_results: Dict[str, PageHinkleyResult],
        drifted_ph: List[str],
        warning_ph: List[str],
        ks_results: Dict[str, FeatureKSResult],
        drifted_ks: List[str],
    ) -> DriftReport:
        n_features = max(1, len(self.monitored_features))
        ks_frac = len(drifted_ks) / n_features
        ph_frac = len(drifted_ph) / n_features
        max_ks = max((r.ks_statistic for r in ks_results.values()), default=0.0)
        drift_score = round(min(1.0, (0.5 * ks_frac) + (0.3 * ph_frac) + (0.2 * max_ks)), 3)

        if (
            len(drifted_ks) >= self.min_drifted_features_for_global_drift
            or len(drifted_ph) >= self.min_drifted_features_for_global_drift
            or (drifted_ks and drifted_ph)
        ):
            status = DriftStatus.DRIFT_DETECTED
            affected = sorted(set(drifted_ks) | set(drifted_ph))
            recommendation = (
                f"Confirmed distribution shift across {len(affected)} feature(s) ({', '.join(affected[:4])}). "
                "Trigger adaptive baseline update and Isolation Forest threshold recalibration."
            )
        elif drifted_ks or drifted_ph or warning_ph:
            status = DriftStatus.WARNING
            affected = sorted(set(drifted_ks) | set(drifted_ph) | set(warning_ph))
            recommendation = (
                f"Incipient statistical shift observed in {', '.join(affected[:4])}. "
                "Continue monitoring before recalibrating baseline."
            )
        else:
            status = DriftStatus.STABLE
            recommendation = "Telemetry distribution aligns with calibrated reference baseline."

        report = DriftReport(
            overall_status=status,
            windows_observed=self.windows_observed,
            drift_score=drift_score,
            drifted_metrics_ph=drifted_ph,
            drifted_features_ks=drifted_ks,
            ph_results=ph_results,
            ks_results=ks_results,
            recommendation=recommendation,
        )
        self.last_report = report
        return report

    def reset_monitoring(self) -> None:
        """Reset sequential accumulators while keeping calibrated reference baseline."""
        self.ph_detector.reset_all(keep_reference=True)
        self.ks_tracker._recent_buffer.clear()
        self.windows_observed = 0
        self.last_report = None
