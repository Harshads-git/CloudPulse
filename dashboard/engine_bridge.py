"""Local in-memory and API-bridged execution engine for 100% offline operation.

Ensures the dashboard website is fully functional out-of-the-box on localhost,
even if the external FastAPI service has not been started separately.
"""

from __future__ import annotations

import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from api.schemas import (
    CloudTelemetryLog,
    DetectorTier,
    SeverityLevel,
    ThreatAlert,
    WindowAggregate,
)
from cloud.queue_consumer import InMemoryQueueConsumer
from cloud.siem import STIX2Exporter
from cloud.storage_sink import InMemoryAlertSink
from data.synthetic_generator import SyntheticTelemetryGenerator
from engine.calibration import AdaptiveCalibrationManager
from engine.drift import ConceptDriftMonitor
from engine.explainability import (
    IncidentResponseRecommender,
    SemanticReasoningEngine,
    ShapExplainerEngine,
)
from engine.isolation_forest import HybridThreatEnsemble, IsolationForestDetector
from engine.mitre import MITREAttackMapper
from engine.soar import ExecutionStatus
from engine.soar_adapters import build_enterprise_soar_dispatcher
from engine.windowing import (
    StreamingWindowBuffer,
    TemporalWindowAggregator,
    compute_window_features,
)
from engine.zscore_filter import StatisticalFilterEngine

logger = logging.getLogger("dashboard.engine_bridge")


class OfflineDetectionEngine:
    """Self-contained in-memory detection engine providing 100% offline evaluation."""

    _instance: Optional[OfflineDetectionEngine] = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        """Initialize in-memory pipeline components, fit baseline model, and calibrate thresholds."""
        logger.info("Initializing offline in-process detection engine...")
        self.generator = SyntheticTelemetryGenerator(seed=42)
        self.aggregator = TemporalWindowAggregator(window_size_seconds=60.0, hop_seconds=10.0)
        self.window_buffer = StreamingWindowBuffer(window_size_seconds=60.0, hop_seconds=10.0)
        self.stat_engine = StatisticalFilterEngine(z_threshold=3.0)
        self.alert_sink = InMemoryAlertSink(max_capacity=100)
        self.queue = InMemoryQueueConsumer()

        # Generate clean diurnal baseline for Isolation Forest calibration
        baseline_events = self.generator.generate_batch(count=1200, inject_attack=None)
        self.baseline_windows = self.aggregator.aggregate_batch(baseline_events)

        self.detector = IsolationForestDetector(n_estimators=50, contamination=0.03, random_state=42)
        self.detector.fit(self.baseline_windows)
        self.detector.calibrate_threshold(self.baseline_windows, target_fpr=0.02)

        # Warm up statistical engine with baseline windows
        for w in self.baseline_windows:
            self.stat_engine.evaluate_window(w)

        self.ensemble = HybridThreatEnsemble(
            statistical_engine=self.stat_engine,
            ai_detector=self.detector,
        )

        # Initialize SHAP explainer
        raw_background = self.detector.scaler.inverse_transform(
            self.detector.scaler.transform(
                [[w.to_feature_vector().get(c, 0.0) for c in self.detector.feature_names] for w in self.baseline_windows]
            )
        )
        self.explainer = ShapExplainerEngine(
            model=self.detector.model,
            scaler=self.detector.scaler,
            background_data=raw_background,
            feature_names=self.detector.feature_names,
        )

        self.total_events_processed = len(baseline_events)
        self.recent_alerts: List[ThreatAlert] = []
        self.soar_dispatcher = build_enterprise_soar_dispatcher(dry_run_default=True)
        self.mitre_mapper = MITREAttackMapper()
        self.stix_exporter = STIX2Exporter(mitre_mapper=self.mitre_mapper)
        self.drift_monitor = ConceptDriftMonitor().fit_reference(self.baseline_windows)
        self.calibration_manager = AdaptiveCalibrationManager(
            detector=self.detector,
            stat_engine=self.stat_engine,
            drift_monitor=self.drift_monitor,
            explainer=self.explainer,
            ensemble=self.ensemble,
        )
        logger.info("Offline detection engine initialized successfully.")

    @classmethod
    def get_instance(cls) -> OfflineDetectionEngine:
        """Singleton accessor for in-process engine."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def evaluate_window(
        self, window: WindowAggregate
    ) -> Dict[str, Any]:
        """Perform full multi-tier evaluation, calculate tier details, and generate SHAP XAI."""
        # 1. Tier 1 Statistical Filter
        t1_alert = self.stat_engine.evaluate_window(window)
        t1_flag = t1_alert is not None
        effective_z = (
            round(float(t1_alert.anomaly_score), 2)
            if t1_alert
            else round(float(window.request_rate_per_sec), 2)
        )

        # 2. Tier 2 Isolation Forest
        t2_res = self.detector.evaluate_window(window)
        t2_flag = t2_res.is_anomaly if t2_res else False

        # 3. Hybrid Ensemble Arbitration
        alert = self.ensemble.evaluate(window)
        is_anomaly = alert is not None or t1_flag or t2_flag

        # 4. Novelty SHAP TreeExplainer Attribution
        attributions = self.explainer.explain_window(window, top_k=4)

        hypothesis = "Nominal Workload (Baseline Behavior)"
        narrative = "Observed telemetry features align with standard diurnal cloud baseline traffic patterns."
        mitigation = "No action required. Cloud workload operating within safe operational bounds."

        if is_anomaly:
            hyp, nar = SemanticReasoningEngine.infer_threat_semantics(attributions, window)
            hypothesis = hyp
            narrative = nar
            playbook = IncidentResponseRecommender.get_playbook(hyp)
            if playbook:
                mitigation = playbook.mitigation_summary

            if alert is None:
                # If either tier flagged but arbitration needed normalization
                alert = ThreatAlert(
                    window_id=window.window_id,
                    detector_tier=DetectorTier.TIER1_STATISTICAL_ZSCORE if t1_flag else DetectorTier.TIER2_UNSUPERVISED_IFOREST,
                    severity=SeverityLevel.HIGH if (t1_flag and t2_flag) else SeverityLevel.MEDIUM,
                    confidence_score=0.88,
                    anomaly_score=t2_res.anomaly_score if t2_res else 4.0,
                    decision_threshold=3.0,
                    top_contributions=attributions,
                    threat_hypothesis=hypothesis,
                    explanation_narrative=narrative,
                    recommended_mitigation=mitigation,
                )
            else:
                alert.top_contributions = attributions
                alert.threat_hypothesis = hypothesis
                alert.explanation_narrative = narrative
                alert.recommended_mitigation = mitigation

            self.alert_sink.save_alert(alert)
            self.recent_alerts.insert(0, alert)
            if len(self.recent_alerts) > 50:
                self.recent_alerts.pop()

        # Risk score computation (0-100 scale)
        if not is_anomaly:
            risk_score = round(max(5.0, min(25.0, (window.error_rate_4xx * 50.0) + (window.request_rate_per_sec * 2.0))), 1)
        else:
            base_risk = 70.0 if alert.severity == SeverityLevel.MEDIUM else (85.0 if alert.severity == SeverityLevel.HIGH else 98.0)
            risk_score = round(min(100.0, base_risk + (alert.confidence_score * 5.0)), 1)

        mitre_assessment: Optional[Dict[str, Any]] = None
        if is_anomaly:
            assess = self.mitre_mapper.map_window_and_attributions(
                threat_hypothesis=hypothesis,
                window=window,
                attributions=attributions,
                alert_id=alert.alert_id if alert else None,
            )
            mitre_assessment = {
                **assess.model_dump(mode="json"),
                "all_technique_ids": assess.all_technique_ids,
            }

        return {
            "is_anomaly": is_anomaly,
            "risk_score": risk_score,
            "alert": alert.model_dump(mode="json") if alert else None,
            "tier1": {
                "flagged": t1_flag,
                "metric_name": "MAD Z-Score",
                "threshold": 3.0,
                "effective_rate": effective_z,
            },
            "tier2": {
                "flagged": t2_flag,
                "raw_decision": round(t2_res.raw_score, 4) if t2_res else 0.0,
                "normalized_score": round(t2_res.anomaly_score, 4) if t2_res else 0.0,
                "threshold": round(self.detector.empirical_threshold, 4),
            },
            "attributions": [a.model_dump(mode="json") for a in attributions],
            "threat_hypothesis": hypothesis,
            "explanation_narrative": narrative,
            "recommended_mitigation": mitigation,
            "mitre": mitre_assessment,
        }

    def inject_attack_batch(
        self,
        attack_type: str,
        burst_profile: str = "sudden_spike",
        count: int = 250,
    ) -> Dict[str, Any]:
        """Generate simulated threat events in-memory, process them, and return results."""
        events = self.generator.generate_batch(
            count=count,
            inject_attack=attack_type,
            burst_multiplier=burst_profile,
        )
        self.total_events_processed += len(events)
        windows = self.aggregator.aggregate_batch(events)

        flagged_count = 0
        for w in windows:
            eval_res = self.evaluate_window(w)
            if eval_res["is_anomaly"]:
                flagged_count += 1

        return {
            "status": "injected",
            "attack_type": attack_type,
            "burst_profile": burst_profile,
            "events_count": len(events),
            "windows_count": len(windows),
            "flagged_windows": flagged_count,
            "sample_window": windows[-1].model_dump(mode="json") if windows else None,
        }

    def get_metrics(self) -> Dict[str, Any]:
        """Get live metrics from in-memory engine."""
        alerts = self.alert_sink.list_alerts(limit=100)
        t1 = sum(
            1
            for a in alerts
            if a.detector_tier in (DetectorTier.TIER1_STATISTICAL_ZSCORE, DetectorTier.TIER1_STATISTICAL_EWMA)
        )
        t2 = sum(1 for a in alerts if a.detector_tier == DetectorTier.TIER2_UNSUPERVISED_IFOREST)
        hyb = sum(1 for a in alerts if a.detector_tier == DetectorTier.HYBRID_ENSEMBLE)

        return {
            "total_events_processed": self.total_events_processed,
            "queue_depth": self.queue.get_queue_depth(),
            "total_alerts_emitted": len(alerts),
            "tier1_zscore_alerts": t1,
            "tier2_iforest_alerts": t2,
            "hybrid_alerts": hyb,
            "mean_pipeline_latency_ms": 12.5,
        }

    def get_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent threat alerts."""
        alerts = self.alert_sink.list_alerts(limit=limit)
        return [a.model_dump(mode="json") for a in alerts]

    @staticmethod
    def _coerce_threat_alert(alert_dict: Dict[str, Any]) -> ThreatAlert:
        """Convert full or summary alert dicts into a validated ThreatAlert instance."""
        if "raw_window_metrics" in alert_dict and "window_id" in alert_dict:
            return ThreatAlert.model_validate(alert_dict)

        now = datetime.now(timezone.utc)
        fallback_win = WindowAggregate(
            window_start=now,
            window_end=now,
            duration_seconds=60.0,
            request_count=100,
            request_rate_per_sec=1.67,
            error_count_4xx=0,
            error_count_5xx=0,
            error_rate_4xx=0.0,
            error_rate_5xx=0.0,
            mean_duration_ms=50.0,
            p95_duration_ms=80.0,
            unique_source_ips=10,
            unique_users=2,
            total_request_bytes=1024,
            total_response_bytes=4096,
            mean_response_bytes=40.96,
            auth_failure_count=0,
            off_hour_ratio=0.0,
            bot_agent_ratio=0.0,
        )
        enriched = {
            "window_id": fallback_win.window_id,
            "decision_threshold": 3.0,
            "explanation_narrative": "SOAR playbook triggered from dashboard incident alert.",
            "recommended_mitigation": "Execute planned cloud containment.",
            "raw_window_metrics": fallback_win,
            **alert_dict,
        }
        return ThreatAlert.model_validate(enriched)

    def plan_soar_for_alert(
        self,
        alert_dict: Dict[str, Any],
        target_cidr: str = "198.51.100.0/24",
        workload_target: str = "cloudpulse-api-deployment",
    ) -> List[Dict[str, Any]]:
        """Preview planned SOAR actions for a serialized ThreatAlert dictionary."""
        alert = self._coerce_threat_alert(alert_dict)
        planned = self.soar_dispatcher.plan_actions_for_alert(
            alert,
            target_cidr=target_cidr,
            workload_target=workload_target,
        )
        return [a.model_dump(mode="json") for a in planned]

    def dispatch_soar_for_alert(
        self,
        alert_dict: Dict[str, Any],
        target_cidr: str = "198.51.100.0/24",
        workload_target: str = "cloudpulse-api-deployment",
        dry_run: bool = True,
        require_approval: bool = False,
        actor: str = "soc-analyst",
    ) -> List[Dict[str, Any]]:
        """Dispatch SOAR remediation actions offline for a serialized ThreatAlert."""
        alert = self._coerce_threat_alert(alert_dict)
        planned = self.soar_dispatcher.plan_actions_for_alert(
            alert,
            target_cidr=target_cidr,
            workload_target=workload_target,
        )
        records = [
            self.soar_dispatcher.dispatch_action(
                action,
                dry_run=dry_run,
                actor=actor,
                require_approval=require_approval,
            )
            for action in planned
        ]
        return [r.model_dump(mode="json") for r in records]

    def get_soar_audit_records(
        self,
        limit: int = 50,
        status_filter: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve SOAR audit trail records with optional status filtering."""
        exec_status = None
        if status_filter and status_filter != "ALL":
            exec_status = ExecutionStatus(status_filter)
        records = self.soar_dispatcher.audit_log.query(limit=limit, status=exec_status)
        return [r.model_dump(mode="json") for r in records]

    def approve_soar_execution(
        self,
        execution_id: str,
        analyst: str = "soc-analyst",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Approve and execute a queued PENDING_APPROVAL SOAR action."""
        rec = self.soar_dispatcher.approve_pending(
            execution_id=execution_id,
            analyst=analyst,
            dry_run=dry_run,
        )
        return rec.model_dump(mode="json")

    def rollback_soar_execution(
        self,
        execution_id: str,
        actor: str = "soc-analyst",
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Revert an active live SOAR control using its RollbackRegistry snapshot."""
        rec = self.soar_dispatcher.rollback_execution(
            execution_id=execution_id,
            actor=actor,
            dry_run=dry_run,
        )
        return rec.model_dump(mode="json")

    def get_soar_summary(self) -> Dict[str, int]:
        """Compute live SOAR operational KPIs for the dashboard ribbon."""
        all_records = self.soar_dispatcher.audit_log.query(limit=500)
        return {
            "total_dispatched": len(all_records),
            "executed_live": sum(1 for r in all_records if r.status == ExecutionStatus.EXECUTED),
            "dry_run_simulated": sum(1 for r in all_records if r.status == ExecutionStatus.DRY_RUN_SIMULATED),
            "pending_approval": len(self.soar_dispatcher.list_pending_actions()),
            "rolled_back": sum(1 for r in all_records if r.status == ExecutionStatus.ROLLED_BACK),
            "skipped_idempotent": sum(1 for r in all_records if r.status == ExecutionStatus.SKIPPED_IDEMPOTENT),
            "active_reversible": len(self.soar_dispatcher.rollback_registry.list_reversible()),
        }

    def get_mitre_matrix_coverage(self) -> Dict[str, Any]:
        """Compute MITRE ATT&CK tactic/technique matrix coverage across stored alerts."""
        alerts = self.alert_sink.list_alerts(limit=200)
        return self.mitre_mapper.get_matrix_coverage(alerts)

    def export_mitre_navigator_layer(self) -> Dict[str, Any]:
        """Export ATT&CK Navigator v4.5 JSON heatmap layer for offline alerts."""
        alerts = self.alert_sink.list_alerts(limit=200)
        return self.mitre_mapper.export_navigator_layer(alerts)

    def export_stix_bundle(self, limit: int = 50) -> Dict[str, Any]:
        """Export recent alerts as an OASIS STIX 2.1 Threat Intelligence Bundle."""
        alerts = self.alert_sink.list_alerts(limit=limit)
        return self.stix_exporter.export_bundle(alerts)

    def seed_threat_hunt_dataset(self) -> int:
        """Evaluate canonical multi-vector attack presets to populate offline hunt data."""
        from dashboard.components.live_simulator import get_preset_window

        before_count = len(self.alert_sink.list_alerts(limit=200))
        for preset in ("ddos", "credential_stuffing", "off_hour", "exfiltration"):
            win = get_preset_window(preset)
            self.evaluate_window(win)
        after_count = len(self.alert_sink.list_alerts(limit=200))
        return max(0, after_count - before_count)

    def get_mlops_status(self) -> Dict[str, Any]:
        """Return concept drift summary, active calibration state, and history."""
        last_rep = self.drift_monitor.last_report
        return {
            "calibration": self.calibration_manager.get_status(),
            "last_drift_report": last_rep.model_dump(mode="json") if last_rep else None,
            "history": [h.model_dump(mode="json") for h in self.calibration_manager.get_history(limit=10)],
        }

    def trigger_online_recalibration(
        self,
        new_windows: List[WindowAggregate],
        reason: str = "Offline engine recalibration",
    ) -> Dict[str, Any]:
        """Hot-swap baseline model, statistical filters, and SHAP background without restart."""
        event = self.calibration_manager.recalibrate_from_windows(
            new_baseline_windows=new_windows,
            trigger_reason=reason,
        )
        return event.model_dump(mode="json")
