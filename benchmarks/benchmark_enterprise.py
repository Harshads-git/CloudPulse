"""Enterprise v2.0 End-to-End Throughput & Latency Benchmark Runner.

Profiles the complete CloudPulse enterprise pipeline with all Day 16–28 modules active:
1. Universal Multi-Cloud Log Parsing (VPC Flow + ALB + CloudTrail)
2. Temporal Window Aggregation + Dual-Tier Ensemble + SHAP XAI
3. Concept Drift & Adaptive Calibration (`observe_and_adapt`)
4. MITRE ATT&CK Threat Intelligence Mapping
5. Active SOAR Planning, Dispatch & Rollback (WAFv2, iptables, K8s NetworkPolicy)
6. OASIS STIX 2.1 Bundle Export & SIEM HMAC Payload Formatting
7. Prometheus Exposition & OpenTelemetry Span Instrumentation
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, Dict, List

from api.schemas import DetectorTier, SeverityLevel, ThreatAlert
from benchmarks.benchmark_pipeline import LatencyMetrics, PipelineLatencyProfiler
from cloud.siem import SIEMFormat, SIEMWebhookDispatcher, STIX2Exporter
from data.synthetic_generator import SyntheticTelemetryGenerator
from engine.calibration import AdaptiveCalibrationManager, CalibrationPolicy
from engine.drift import ConceptDriftMonitor
from engine.explainability import ShapExplainerEngine
from engine.isolation_forest import HybridThreatEnsemble, IsolationForestDetector
from engine.mitre import MITREAttackMapper
from engine.soar_adapters import build_enterprise_soar_dispatcher
from engine.windowing import TemporalWindowAggregator
from engine.zscore_filter import StatisticalFilterEngine
from ingest.parsers import UniversalLogIngestor
from observability.telemetry import ObservabilityManager


@dataclass
class EnterpriseBenchmarkReport:
    """Comprehensive v2.0 platform latency and throughput report."""

    timestamp: str
    raw_logs_parsed: int
    windows_evaluated: int
    parse_throughput_logs_per_sec: float
    pipeline_throughput_events_per_sec: float
    stage_latencies: Dict[str, LatencyMetrics]
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "raw_logs_parsed": self.raw_logs_parsed,
            "windows_evaluated": self.windows_evaluated,
            "parse_throughput_logs_per_sec": self.parse_throughput_logs_per_sec,
            "pipeline_throughput_events_per_sec": self.pipeline_throughput_events_per_sec,
            "stage_latencies": {k: asdict(v) for k, v in self.stage_latencies.items()},
            "metadata": self.metadata,
        }

    def to_markdown(self) -> str:
        lines = [
            "### CloudPulse Enterprise v2.0 Pipeline Benchmark",
            f"- **Raw Logs Parsed:** `{self.raw_logs_parsed}` @ `{self.parse_throughput_logs_per_sec:,.1f} logs/sec`",
            f"- **End-to-End Throughput:** `{self.pipeline_throughput_events_per_sec:,.1f} events/sec`",
            f"- **Windows Evaluated:** `{self.windows_evaluated}`",
            "",
            "| Enterprise Stage | Mean (ms) | P50 (ms) | P95 (ms) | P99 (ms) | Samples |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
        for stage, m in self.stage_latencies.items():
            lines.append(
                f"| `{stage}` | {m.mean_ms:.3f} | {m.p50_ms:.3f} | {m.p95_ms:.3f} | {m.p99_ms:.3f} | {m.sample_count} |"
            )
        return "\n".join(lines)


def _generate_mixed_raw_cloud_logs(count: int = 300) -> List[str]:
    """Generate realistic mixed AWS VPC Flow, ALB, and CloudTrail log lines."""
    base_epoch = int(datetime(2026, 12, 18, 14, 0, 0, tzinfo=timezone.utc).timestamp())
    logs: List[str] = []
    for i in range(count):
        mod = i % 3
        sec = i % 60
        if mod == 0:
            logs.append(
                f"2 123456789012 eni-bench01 198.51.100.{(i % 200) + 1} 10.0.1.15 "
                f"{40000 + i} 443 6 12 4096 {base_epoch + sec} {base_epoch + sec + 2} ACCEPT OK"
            )
        elif mod == 1:
            logs.append(
                f'https 2026-12-18T14:00:{sec:02d}.000000Z app/cloudpulse-prod/bench '
                f"198.51.100.{(i % 200) + 1}:54321 10.0.1.12:8080 0.002 0.038 0.001 200 200 512 2048 "
                f'"GET https://api.cloudpulse.io:443/api/v1/orders HTTP/2.0" '
                f'"Mozilla/5.0 Chrome/124.0" - TLSv1.2 - "Root=1-{i}" "api.cloudpulse.io" "-" '
                f'0 2026-12-18T14:00:{sec:02d}.000000Z "forward" "-" "-"'
            )
        else:
            logs.append(
                json.dumps(
                    {
                        "eventID": f"ct-bench-{i}",
                        "eventTime": f"2026-12-18T14:00:{sec:02d}Z",
                        "eventSource": "ec2.amazonaws.com",
                        "eventName": "DescribeInstances",
                        "readOnly": True,
                        "sourceIPAddress": f"10.0.1.{(i % 50) + 1}",
                        "userAgent": "aws-cli/2.15.0 Python/3.11",
                        "userIdentity": {"arn": f"arn:aws:iam::123456789012:user/svc-{i % 5}"},
                    }
                )
            )
    return logs


class EnterpriseBenchmarkRunner:
    """Benchmarks all Day 16–28 CloudPulse modules end-to-end."""

    def __init__(self) -> None:
        self.ingestor = UniversalLogIngestor()
        self.aggregator = TemporalWindowAggregator(window_size_seconds=60.0, hop_seconds=20.0)
        self.stat_engine = StatisticalFilterEngine(z_threshold=3.0)

        gen = SyntheticTelemetryGenerator(seed=42)
        baseline_events = gen.generate_batch(count=600, inject_attack=None)
        baseline_windows = self.aggregator.aggregate_batch(baseline_events)

        self.detector = IsolationForestDetector(n_estimators=50, contamination=0.03, random_state=42)
        self.detector.fit(baseline_windows)
        self.detector.calibrate_threshold(baseline_windows, target_fpr=0.02)
        for w in baseline_windows:
            self.stat_engine.evaluate_window(w)

        self.ensemble = HybridThreatEnsemble(self.stat_engine, self.detector)

        import numpy as np

        raw_bg = np.array(
            [[w.to_feature_vector().get(c, 0.0) for c in self.detector.feature_names] for w in baseline_windows],
            dtype=np.float64,
        )
        self.explainer = ShapExplainerEngine(
            model=self.detector.model,
            scaler=self.detector.scaler,
            background_data=raw_bg,
            feature_names=self.detector.feature_names,
        )
        self.drift_monitor = ConceptDriftMonitor().fit_reference(baseline_windows)
        self.calibration_mgr = AdaptiveCalibrationManager(
            detector=self.detector,
            stat_engine=self.stat_engine,
            drift_monitor=self.drift_monitor,
            explainer=self.explainer,
            ensemble=self.ensemble,
            policy=CalibrationPolicy(auto_recalibrate_on_drift=False),
        )
        self.mitre_mapper = MITREAttackMapper()
        self.soar = build_enterprise_soar_dispatcher(dry_run_default=False)
        self.stix_exporter = STIX2Exporter(mitre_mapper=self.mitre_mapper)
        self.siem_dispatcher = SIEMWebhookDispatcher(stix_exporter=self.stix_exporter)
        self.obs = ObservabilityManager(service_name="cloudpulse-bench")

    def run_benchmark(self, log_count: int = 300, iterations: int = 5) -> EnterpriseBenchmarkReport:
        """Execute multi-iteration enterprise benchmark with all modules enabled."""
        profiler = PipelineLatencyProfiler()
        profiler.timings.clear()

        raw_logs = _generate_mixed_raw_cloud_logs(count=log_count)
        total_raw_parsed = 0
        total_parse_sec = 0.0
        total_windows_eval = 0
        overall_start = time.perf_counter()

        for it in range(iterations):
            with self.obs.trace_stage("benchmark_iteration", attributes={"iteration": it}):
                # 1. Universal Multi-Cloud Log Parsing
                t0 = time.perf_counter()
                parse_res = self.ingestor.ingest_payload(raw_logs)
                t1 = time.perf_counter()
                profiler.record("universal_ingest_parse", t1 - t0)
                total_raw_parsed += parse_res.parsed_count
                total_parse_sec += t1 - t0

                # 2. Temporal Window Aggregation
                t0 = time.perf_counter()
                windows = self.aggregator.aggregate_batch(
                    sorted(parse_res.events, key=lambda e: e.timestamp)
                )
                t1 = time.perf_counter()
                profiler.record("window_aggregation", t1 - t0)

                for idx, w in enumerate(windows):
                    total_windows_eval += 1

                    # 3. Dual-Tier Ensemble + SHAP XAI
                    t0 = time.perf_counter()
                    alert = self.ensemble.evaluate(w)
                    attributions = self.explainer.explain_window(w, top_k=4)
                    t1 = time.perf_counter()
                    profiler.record("ensemble_plus_shap", t1 - t0)

                    # 4. Concept Drift & Adaptive MLOps Check
                    t0 = time.perf_counter()
                    self.calibration_mgr.observe_and_adapt(w)
                    t1 = time.perf_counter()
                    profiler.record("concept_drift_observe", t1 - t0)

                    # Build alert object for MITRE / SOAR / STIX profiling
                    eval_alert = alert or ThreatAlert(
                        window_id=w.window_id,
                        detector_tier=DetectorTier.HYBRID_ENSEMBLE,
                        severity=SeverityLevel.HIGH,
                        confidence_score=0.95,
                        anomaly_score=11.2,
                        decision_threshold=3.0,
                        top_contributions=attributions,
                        threat_hypothesis="High Volumetric HTTP Flood (DDoS)",
                        explanation_narrative="Benchmark synthetic alert.",
                        recommended_mitigation="Deploy AWS WAF rate limiting.",
                        raw_window_metrics=w,
                    )

                    # 5. MITRE ATT&CK Mapping
                    t0 = time.perf_counter()
                    self.mitre_mapper.map_alert(eval_alert)
                    t1 = time.perf_counter()
                    profiler.record("mitre_mapping", t1 - t0)

                    # 6. SOAR Plan + Dispatch + Rollback (use distinct CIDR per iteration/window)
                    t0 = time.perf_counter()
                    planned = self.soar.plan_actions_for_alert(
                        eval_alert,
                        target_cidr=f"198.51.{it + 10}.{idx + 1}/32",
                    )
                    recs = [self.soar.dispatch_action(a, dry_run=False) for a in planned]
                    for r in recs:
                        if r.rollback_available:
                            self.soar.rollback_execution(r.execution_id, actor="bench", dry_run=False)
                    t1 = time.perf_counter()
                    profiler.record("soar_dispatch_and_rollback", t1 - t0)

                    # 7. STIX 2.1 Bundle Export & SIEM ECS Formatting
                    t0 = time.perf_counter()
                    self.stix_exporter.export_alert_bundle(eval_alert)
                    self.siem_dispatcher.format_payload(eval_alert, SIEMFormat.ELASTIC_ECS)
                    t1 = time.perf_counter()
                    profiler.record("stix_and_siem_export", t1 - t0)

                # 8. Prometheus Text Exposition Render
                t0 = time.perf_counter()
                self.obs.registry.render_prometheus_text()
                t1 = time.perf_counter()
                profiler.record("prometheus_render", t1 - t0)

        overall_sec = max(1e-4, time.perf_counter() - overall_start)
        return EnterpriseBenchmarkReport(
            timestamp=datetime.now(timezone.utc).isoformat(),
            raw_logs_parsed=total_raw_parsed,
            windows_evaluated=total_windows_eval,
            parse_throughput_logs_per_sec=round(total_raw_parsed / max(1e-4, total_parse_sec), 2),
            pipeline_throughput_events_per_sec=round(total_raw_parsed / overall_sec, 2),
            stage_latencies=profiler.get_summary(),
            metadata={"log_count": log_count, "iterations": iterations},
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="CloudPulse Enterprise v2.0 Benchmark Runner")
    parser.add_argument("--log-count", type=int, default=300, help="Raw cloud logs per iteration")
    parser.add_argument("--iterations", type=int, default=5, help="Benchmark iterations")
    parser.add_argument("--output", default=None, help="Optional JSON output path")
    args = parser.parse_args()

    report = EnterpriseBenchmarkRunner().run_benchmark(
        log_count=args.log_count,
        iterations=args.iterations,
    )
    print("\n" + report.to_markdown() + "\n")
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
