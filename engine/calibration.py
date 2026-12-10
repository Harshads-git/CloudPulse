"""Dynamic Online Threshold Recalibration & Adaptive Baseline Updater (MLOps).

Closes the autonomous MLOps feedback loop with `ConceptDriftMonitor`:
1. Observes live production windows through the drift monitor.
2. Enforces anti-poisoning security guardrails so active attacks (auth floods,
   bot bursts, 5xx crashes, multi-MB exfiltration) cannot corrupt baseline updates.
3. Dynamically adapts contamination/sensitivity bounds during incipient drift
   and atomically hot-swaps the Isolation Forest, Tier-1 MAD/EWMA buffers, and
   SHAP TreeExplainer background without restarting services.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
import threading
from typing import Any, Deque, Dict, List, Optional, Sequence
import uuid

import numpy as np
from pydantic import BaseModel, Field

from api.schemas import WindowAggregate
from engine.drift import ConceptDriftMonitor, DriftReport, DriftStatus
from engine.explainability import ShapExplainerEngine
from engine.isolation_forest import HybridThreatEnsemble, IsolationForestDetector
from engine.zscore_filter import StatisticalFilterEngine


class CalibrationPolicy(BaseModel):
    """Configuration and safety guardrails for online model recalibration."""

    target_fpr: float = Field(default=0.02, ge=0.001, le=0.25)
    min_candidate_windows: int = Field(default=15, ge=10, le=500)
    candidate_buffer_size: int = Field(default=120, ge=20, le=2000)
    cooldown_seconds: float = Field(default=60.0, ge=0.0)
    auto_recalibrate_on_drift: bool = True

    # Anti-poisoning security ceilings (reject obvious attack windows from baseline)
    max_auth_failures_for_baseline: int = 10
    max_error_rate_5xx_for_baseline: float = 0.08
    max_bot_ratio_for_baseline: float = 0.45
    max_response_bytes_for_baseline: int = 5_000_000


class CalibrationEvent(BaseModel):
    """Immutable audit record capturing one online calibration or threshold shift."""

    calibration_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    trigger_reason: str
    drift_status: DriftStatus
    drift_score: float
    samples_used: int
    poison_filtered_count: int = 0
    old_empirical_threshold: float
    new_empirical_threshold: float
    old_sensitivity_multiplier: float
    new_sensitivity_multiplier: float
    old_baseline_request_mean: float
    new_baseline_request_mean: float
    rebuilt_model: bool = True


class AdaptiveCalibrationManager:
    """Thread-safe zero-downtime MLOps recalibrator for CloudPulse detectors."""

    def __init__(
        self,
        detector: IsolationForestDetector,
        stat_engine: StatisticalFilterEngine,
        drift_monitor: ConceptDriftMonitor,
        explainer: Optional[ShapExplainerEngine] = None,
        ensemble: Optional[HybridThreatEnsemble] = None,
        policy: Optional[CalibrationPolicy] = None,
    ) -> None:
        self.detector = detector
        self.stat_engine = stat_engine
        self.drift_monitor = drift_monitor
        self.explainer = explainer
        self.ensemble = ensemble
        self.policy = policy or CalibrationPolicy()

        self._lock = threading.RLock()
        self._candidate_buffer: Deque[WindowAggregate] = deque(maxlen=self.policy.candidate_buffer_size)
        self._calibration_history: List[CalibrationEvent] = []
        self._last_calibration_at: Optional[datetime] = None
        self.poison_filtered_total: int = 0

    def is_safe_baseline_candidate(self, window: WindowAggregate) -> bool:
        """Anti-poisoning filter ensuring attack spikes never enter training baselines."""
        p = self.policy
        if window.auth_failure_count >= p.max_auth_failures_for_baseline:
            return False
        if window.error_rate_5xx >= p.max_error_rate_5xx_for_baseline:
            return False
        if window.bot_agent_ratio >= p.max_bot_ratio_for_baseline:
            return False
        if window.total_response_bytes >= p.max_response_bytes_for_baseline:
            return False
        return True

    def observe_and_adapt(self, window: WindowAggregate) -> Dict[str, Any]:
        """Observe a production window, track drift, and adapt thresholds/baseline online."""
        with self._lock:
            is_safe = self.is_safe_baseline_candidate(window)
            if is_safe:
                self._candidate_buffer.append(window)
            else:
                self.poison_filtered_total += 1
                # Do not feed clear attack spikes into drift baseline tracking
                return {
                    "drift_report": self.drift_monitor.last_report,
                    "candidate_accepted": False,
                    "calibration_triggered": False,
                    "calibration_event": None,
                }

            drift_report = self.drift_monitor.observe_window(window)

            # Soft dynamic sensitivity adjustment on incipient WARNING drift
            if drift_report.overall_status == DriftStatus.WARNING:
                self.stat_engine.zscore_filter.sensitivity_multiplier = round(
                    max(0.75, 1.0 - (0.25 * drift_report.drift_score)), 3
                )
                return {
                    "drift_report": drift_report,
                    "candidate_accepted": True,
                    "calibration_triggered": False,
                    "calibration_event": None,
                }

            # Full atomic model & baseline recalibration when confirmed DRIFT_DETECTED
            now = datetime.now(timezone.utc)
            cooldown_ok = (
                self._last_calibration_at is None
                or (now - self._last_calibration_at) >= timedelta(seconds=self.policy.cooldown_seconds)
            )
            enough_samples = len(self._candidate_buffer) >= self.policy.min_candidate_windows

            if (
                self.policy.auto_recalibrate_on_drift
                and drift_report.overall_status == DriftStatus.DRIFT_DETECTED
                and enough_samples
                and cooldown_ok
            ):
                event = self.recalibrate_from_windows(
                    list(self._candidate_buffer),
                    trigger_reason=f"Auto-recalibrated on {drift_report.overall_status.value}",
                    drift_report=drift_report,
                )
                return {
                    "drift_report": drift_report,
                    "candidate_accepted": True,
                    "calibration_triggered": True,
                    "calibration_event": event,
                }

            return {
                "drift_report": drift_report,
                "candidate_accepted": True,
                "calibration_triggered": False,
                "calibration_event": None,
            }

    def recalibrate_from_windows(
        self,
        new_baseline_windows: Sequence[WindowAggregate],
        trigger_reason: str = "Manual operator recalibration",
        drift_report: Optional[DriftReport] = None,
        bypass_poison_filter: bool = False,
    ) -> CalibrationEvent:
        """Atomically re-fit Isolation Forest, Tier-1 MAD/EWMA, SHAP, and drift reference."""
        with self._lock:
            if bypass_poison_filter:
                clean_windows = list(new_baseline_windows)
                filtered_out = 0
            else:
                clean_windows = [w for w in new_baseline_windows if self.is_safe_baseline_candidate(w)]
                filtered_out = len(new_baseline_windows) - len(clean_windows)
                self.poison_filtered_total += filtered_out

            if len(clean_windows) < 10:
                raise ValueError(
                    f"Insufficient clean baseline windows for recalibration: need >= 10, got {len(clean_windows)} "
                    f"(filtered {filtered_out} unsafe windows)."
                )

            old_thresh = float(self.detector.empirical_threshold)
            old_sens = float(self.stat_engine.zscore_filter.sensitivity_multiplier)
            req_idx = (
                self.detector.feature_names.index("request_count")
                if "request_count" in self.detector.feature_names
                else 0
            )
            old_req_mean = (
                float(self.detector.baseline_means[req_idx])
                if self.detector.baseline_means is not None
                else 0.0
            )

            # 1. Fit shadow IsolationForestDetector off to the side before atomic swap
            shadow_iforest = IsolationForestDetector(
                n_estimators=self.detector.n_estimators,
                contamination=self.detector.contamination,
                random_state=self.detector.random_state,
                feature_names=list(self.detector.feature_names),
            )
            shadow_iforest.fit(clean_windows)
            new_thresh = shadow_iforest.calibrate_threshold(
                clean_windows,
                target_fpr=self.policy.target_fpr,
            )

            # 2. Hot-swap trained model, scaler, and baseline parameters atomically
            self.detector.model = shadow_iforest.model
            self.detector.scaler = shadow_iforest.scaler
            self.detector.baseline_means = shadow_iforest.baseline_means
            self.detector.baseline_stds = shadow_iforest.baseline_stds
            self.detector.empirical_threshold = new_thresh
            self.detector.is_fitted = True

            # 3. Reset & re-warm Tier-1 StatisticalFilterEngine rolling MAD + EWMA buffers
            self.stat_engine.zscore_filter._buffers.clear()
            self.stat_engine.zscore_filter.sensitivity_multiplier = 1.0
            self.stat_engine.ewma_tracker.reset()
            for w in clean_windows:
                fmap = w.to_feature_vector()
                for metric in self.stat_engine.MONITORED_METRICS:
                    val = fmap.get(metric, 0.0)
                    self.stat_engine.zscore_filter.update_history(metric, val, is_confirmed_anomaly=False)
                    self.stat_engine.ewma_tracker.update_and_evaluate(metric, val)

            # 4. Refresh SHAP TreeExplainer background distribution cleanly
            if self.explainer is not None:
                raw_bg = np.array(
                    [
                        [w.to_feature_vector().get(col, 0.0) for col in self.detector.feature_names]
                        for w in clean_windows
                    ],
                    dtype=np.float64,
                )
                refreshed = ShapExplainerEngine(
                    model=self.detector.model,
                    scaler=self.detector.scaler,
                    background_data=raw_bg,
                    feature_names=self.detector.feature_names,
                )
                self.explainer.model = refreshed.model
                self.explainer.scaler = refreshed.scaler
                self.explainer.background_scaled = refreshed.background_scaled
                self.explainer.baseline_unscaled_means = refreshed.baseline_unscaled_means
                self.explainer.explainer = refreshed.explainer
                self.explainer.expected_value = refreshed.expected_value

            # 5. Update Drift Monitor reference baseline & reset CUSUM accumulators
            self.drift_monitor.fit_reference(clean_windows)
            self.drift_monitor.reset_monitoring()
            self._last_calibration_at = datetime.now(timezone.utc)

            new_req_mean = (
                float(self.detector.baseline_means[req_idx])
                if self.detector.baseline_means is not None
                else 0.0
            )
            active_report = drift_report or self.drift_monitor.last_report
            event = CalibrationEvent(
                trigger_reason=trigger_reason,
                drift_status=active_report.overall_status if active_report else DriftStatus.STABLE,
                drift_score=active_report.drift_score if active_report else 0.0,
                samples_used=len(clean_windows),
                poison_filtered_count=filtered_out,
                old_empirical_threshold=round(old_thresh, 4),
                new_empirical_threshold=round(new_thresh, 4),
                old_sensitivity_multiplier=round(old_sens, 3),
                new_sensitivity_multiplier=1.0,
                old_baseline_request_mean=round(old_req_mean, 2),
                new_baseline_request_mean=round(new_req_mean, 2),
                rebuilt_model=True,
            )
            self._calibration_history.append(event)
            return event

    def get_history(self, limit: int = 20) -> List[CalibrationEvent]:
        """Return recent calibration audit events in reverse chronological order."""
        with self._lock:
            return list(reversed(self._calibration_history))[:limit]

    def get_status(self) -> Dict[str, Any]:
        """Return summary of adaptive MLOps calibration state."""
        with self._lock:
            req_idx = (
                self.detector.feature_names.index("request_count")
                if "request_count" in self.detector.feature_names
                else 0
            )
            cur_req_mean = (
                round(float(self.detector.baseline_means[req_idx]), 2)
                if self.detector.baseline_means is not None
                else 0.0
            )
            return {
                "auto_recalibrate_enabled": self.policy.auto_recalibrate_on_drift,
                "target_fpr": self.policy.target_fpr,
                "empirical_threshold": round(float(self.detector.empirical_threshold), 4),
                "sensitivity_multiplier": round(float(self.stat_engine.zscore_filter.sensitivity_multiplier), 3),
                "baseline_request_mean": cur_req_mean,
                "candidate_buffer_count": len(self._candidate_buffer),
                "min_candidate_windows": self.policy.min_candidate_windows,
                "total_calibrations": len(self._calibration_history),
                "poison_filtered_total": self.poison_filtered_total,
                "last_calibration_at": self._last_calibration_at.isoformat() if self._last_calibration_at else None,
            }
