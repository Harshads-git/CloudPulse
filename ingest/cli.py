"""Offline Cloud Log Forensics & Replay CLI (`cloudpulse-ingest`).

Parses real-world AWS VPC Flow Logs (v2/v5), ALB Access Logs, and CloudTrail
JSON/JSONL/Gzip archives, aggregates events into rolling temporal windows,
evaluates them through CloudPulse's dual-tier ensemble + SHAP TreeExplainer,
and emits rich forensic summaries or machine-readable JSON reports.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    _HAS_RICH = True
except ImportError:  # pragma: no cover - clean stdlib fallback when rich is not installed
    Console = None  # type: ignore[assignment]
    Panel = None  # type: ignore[assignment]
    Table = None  # type: ignore[assignment]
    _HAS_RICH = False

from api.schemas import CloudTelemetryLog, ThreatAlert, WindowAggregate
from data.synthetic_generator import SyntheticTelemetryGenerator
from engine.explainability import (
    IncidentResponseRecommender,
    SemanticReasoningEngine,
    ShapExplainerEngine,
)
from engine.isolation_forest import HybridThreatEnsemble, IsolationForestDetector
from engine.windowing import TemporalWindowAggregator
from engine.zscore_filter import StatisticalFilterEngine
from ingest.parsers import LogFormat, ParseResult, UniversalLogIngestor


@dataclass
class ForensicReplayReport:
    """Structured result from offline forensic ingestion and threat replay."""

    files_processed: List[str]
    parse_summary: Dict[str, Any]
    windows_evaluated: int
    alerts: List[ThreatAlert] = field(default_factory=list)
    window_summaries: List[Dict[str, Any]] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Serialize forensic report into a JSON-compatible dictionary."""
        return {
            "generated_at": self.generated_at,
            "files_processed": self.files_processed,
            "parse_summary": self.parse_summary,
            "windows_evaluated": self.windows_evaluated,
            "alerts_detected": len(self.alerts),
            "alerts": [a.model_dump(mode="json") for a in self.alerts],
            "window_summaries": self.window_summaries,
        }


def read_log_file_text(path: Path) -> str:
    """Read plain-text or gzip-compressed log file into UTF-8 text."""
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as gz_file:
            return gz_file.read()
    return path.read_text(encoding="utf-8", errors="replace")


def collect_input_files(inputs: Sequence[str], recursive: bool = False) -> List[Path]:
    """Resolve input file and directory paths into a sorted list of log files."""
    resolved: List[Path] = []
    for item in inputs:
        p = Path(item)
        if not p.exists():
            raise FileNotFoundError(f"Input path does not exist: {item}")
        if p.is_file():
            resolved.append(p)
        elif p.is_dir():
            iterator = p.rglob("*") if recursive else p.iterdir()
            for child in sorted(iterator):
                if child.is_file():
                    resolved.append(child)
    # Preserve order while deduplicating paths
    seen = set()
    unique_files: List[Path] = []
    for f in resolved:
        key = str(f.resolve())
        if key not in seen:
            seen.add(key)
            unique_files.append(f)
    return unique_files


class ForensicReplayEngine:
    """Offline pipeline orchestrator replaying parsed cloud logs into temporal windows."""

    def __init__(
        self,
        window_size_seconds: float = 60.0,
        hop_seconds: float = 10.0,
        z_threshold: float = 3.0,
        contamination: float = 0.03,
        baseline_windows: Optional[List[WindowAggregate]] = None,
    ) -> None:
        self.aggregator = TemporalWindowAggregator(
            window_size_seconds=window_size_seconds,
            hop_seconds=hop_seconds,
        )
        self.stat_engine = StatisticalFilterEngine(z_threshold=z_threshold)

        if baseline_windows is not None and len(baseline_windows) >= 10:
            calibration_windows = baseline_windows
        else:
            generator = SyntheticTelemetryGenerator(seed=42)
            baseline_events = generator.generate_batch(count=600, inject_attack=None)
            calibration_windows = self.aggregator.aggregate_batch(baseline_events)

        self.detector = IsolationForestDetector(
            n_estimators=50,
            contamination=contamination,
            random_state=42,
        )
        self.detector.fit(calibration_windows)
        self.detector.calibrate_threshold(calibration_windows, target_fpr=0.02)

        for w in calibration_windows:
            self.stat_engine.evaluate_window(w)

        self.ensemble = HybridThreatEnsemble(
            statistical_engine=self.stat_engine,
            ai_detector=self.detector,
        )

        raw_bg = [
            [w.to_feature_vector().get(col, 0.0) for col in self.detector.feature_names]
            for w in calibration_windows
        ]
        import numpy as np

        self.explainer = ShapExplainerEngine(
            model=self.detector.model,
            scaler=self.detector.scaler,
            background_data=np.array(raw_bg, dtype=np.float64),
            feature_names=self.detector.feature_names,
        )

    def replay_events(
        self,
        events: List[CloudTelemetryLog],
        parse_summary: Optional[Dict[str, Any]] = None,
        files_processed: Optional[List[str]] = None,
    ) -> ForensicReplayReport:
        """Aggregate events into temporal windows, evaluate threats, and generate SHAP XAI."""
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        windows = self.aggregator.aggregate_batch(sorted_events) if sorted_events else []

        alerts: List[ThreatAlert] = []
        window_summaries: List[Dict[str, Any]] = []

        for window in windows:
            alert = self.ensemble.evaluate(window)
            is_threat = alert is not None

            if alert is not None:
                attributions = self.explainer.explain_window(window, top_k=4)
                hyp, nar = SemanticReasoningEngine.infer_threat_semantics(attributions, window)
                alert.top_contributions = attributions
                alert.threat_hypothesis = hyp
                alert.explanation_narrative = nar
                playbook = IncidentResponseRecommender.get_playbook(hyp)
                if playbook:
                    alert.recommended_mitigation = playbook.mitigation_summary
                alerts.append(alert)

            window_summaries.append(
                {
                    "window_id": window.window_id,
                    "window_start": window.window_start.isoformat(),
                    "window_end": window.window_end.isoformat(),
                    "request_count": window.request_count,
                    "unique_source_ips": window.unique_source_ips,
                    "error_rate_4xx": window.error_rate_4xx,
                    "error_rate_5xx": window.error_rate_5xx,
                    "p95_duration_ms": window.p95_duration_ms,
                    "is_anomaly": is_threat,
                    "threat_hypothesis": alert.threat_hypothesis if alert else None,
                    "severity": str(alert.severity.value) if alert else "NORMAL",
                }
            )

        return ForensicReplayReport(
            files_processed=files_processed or [],
            parse_summary=parse_summary or {},
            windows_evaluated=len(windows),
            alerts=alerts,
            window_summaries=window_summaries,
        )


def ingest_and_replay_files(
    input_paths: Sequence[str],
    log_format: LogFormat = LogFormat.AUTO,
    recursive: bool = False,
    window_size_seconds: float = 60.0,
    hop_seconds: float = 10.0,
    z_threshold: float = 3.0,
    baseline_paths: Optional[Sequence[str]] = None,
) -> ForensicReplayReport:
    """Load, parse, and replay log files through the offline detection pipeline."""
    files = collect_input_files(input_paths, recursive=recursive)
    if not files:
        raise ValueError("No input log files found to process.")

    ingestor = UniversalLogIngestor()
    all_events: List[CloudTelemetryLog] = []
    combined_breakdown: Dict[str, int] = {}
    all_errors: List[str] = []
    total_records_seen = 0
    skipped_count = 0
    error_count = 0

    for file_path in files:
        text = read_log_file_text(file_path)
        res: ParseResult = ingestor.ingest_payload(text, log_format=log_format)
        all_events.extend(res.events)
        total_records_seen += res.total_records_seen
        skipped_count += res.skipped_count
        error_count += res.error_count
        for fmt_key, count in res.format_breakdown.items():
            combined_breakdown[fmt_key] = combined_breakdown.get(fmt_key, 0) + count
        for err_msg in res.errors:
            if len(all_errors) < 25:
                all_errors.append(f"{file_path.name}: {err_msg}")

    baseline_windows: Optional[List[WindowAggregate]] = None
    if baseline_paths:
        base_files = collect_input_files(baseline_paths, recursive=recursive)
        base_events: List[CloudTelemetryLog] = []
        base_ingestor = UniversalLogIngestor()
        for bf in base_files:
            base_res = base_ingestor.ingest_payload(read_log_file_text(bf), log_format=log_format)
            base_events.extend(base_res.events)
        if not base_events:
            raise ValueError("No valid telemetry events parsed from --baseline log files.")
        sorted_base = sorted(base_events, key=lambda e: e.timestamp)
        base_hop = min(hop_seconds, 10.0)
        baseline_windows = TemporalWindowAggregator(
            window_size_seconds=window_size_seconds,
            hop_seconds=base_hop,
        ).aggregate_batch(sorted_base)
        if len(baseline_windows) < 10:
            baseline_windows = TemporalWindowAggregator(
                window_size_seconds=window_size_seconds,
                hop_seconds=5.0,
            ).aggregate_batch(sorted_base)
        if len(baseline_windows) < 10:
            raise ValueError(
                f"Baseline logs produced only {len(baseline_windows)} temporal windows; "
                "need at least 10 windows (spanning >= 60s) to calibrate Isolation Forest."
            )

    engine = ForensicReplayEngine(
        window_size_seconds=window_size_seconds,
        hop_seconds=hop_seconds,
        z_threshold=z_threshold,
        baseline_windows=baseline_windows,
    )

    parse_summary = {
        "total_records_seen": total_records_seen,
        "parsed_count": len(all_events),
        "skipped_count": skipped_count,
        "error_count": error_count,
        "format_breakdown": combined_breakdown,
        "sample_errors": all_errors,
    }
    return engine.replay_events(
        events=all_events,
        parse_summary=parse_summary,
        files_processed=[str(p) for p in files],
    )


def render_plain_report(report: ForensicReplayReport, stream: Any = None) -> None:
    """Render a clean plain-text summary when `rich` is unavailable."""
    out = stream or sys.stdout
    ps = report.parse_summary
    fmt_text = ", ".join(f"{k}: {v}" for k, v in ps.get("format_breakdown", {}).items()) or "none"

    print("=== CloudPulse Offline Log Forensics Summary ===", file=out)
    print(f"Files Processed         : {len(report.files_processed)}", file=out)
    print(
        f"Records Parsed          : {ps.get('parsed_count', 0)} "
        f"(Skipped: {ps.get('skipped_count', 0)}, Errors: {ps.get('error_count', 0)})",
        file=out,
    )
    print(f"Detected Formats        : {fmt_text}", file=out)
    print(f"Temporal Windows        : {report.windows_evaluated}", file=out)
    print(f"Threats Detected        : {len(report.alerts)}", file=out)

    if not report.alerts:
        print("No anomalous temporal windows detected. All traffic within baseline bounds.", file=out)
        return

    print("\n--- Detected Threat Alerts & SHAP Root Causes ---", file=out)
    for alert in report.alerts:
        top_driver = "n/a"
        if alert.top_contributions:
            top = alert.top_contributions[0]
            top_driver = f"{top.feature_name} ({top.observed_value:g} vs {top.baseline_expected:g})"
        print(
            f"[{alert.severity.value}] {alert.alert_id[:8]} | {alert.detector_tier.value} | "
            f"{alert.threat_hypothesis} | Driver: {top_driver} | Action: {alert.recommended_mitigation}",
            file=out,
        )


def render_rich_report(report: ForensicReplayReport, console: Any = None) -> None:
    """Render an operator-friendly terminal summary of the forensic replay."""
    if not _HAS_RICH or console is None:
        render_plain_report(report)
        return

    ps = report.parse_summary
    fmt_text = ", ".join(f"{k}: {v}" for k, v in ps.get("format_breakdown", {}).items()) or "none"

    summary_lines = [
        f"[bold cyan]Files Processed:[/bold cyan] {len(report.files_processed)}",
        f"[bold cyan]Records Parsed:[/bold cyan] {ps.get('parsed_count', 0)} "
        f"(Skipped: {ps.get('skipped_count', 0)}, Errors: {ps.get('error_count', 0)})",
        f"[bold cyan]Detected Formats:[/bold cyan] {fmt_text}",
        f"[bold cyan]Temporal Windows Evaluated:[/bold cyan] {report.windows_evaluated}",
        f"[bold {'red' if report.alerts else 'green'}]Threats Detected:[/bold {'red' if report.alerts else 'green'}] {len(report.alerts)}",
    ]
    console.print(Panel("\n".join(summary_lines), title="CloudPulse Offline Log Forensics Summary", expand=False))

    if not report.alerts:
        console.print("[bold green]No anomalous temporal windows detected. All traffic within baseline bounds.[/bold green]")
        return

    table = Table(title="Detected Threat Alerts & SHAP Root Causes", show_lines=True)
    table.add_column("Alert ID", style="cyan", no_wrap=True)
    table.add_column("Severity", style="bold")
    table.add_column("Tier", style="magenta")
    table.add_column("Threat Hypothesis", style="yellow")
    table.add_column("Top SHAP Driver", style="white")
    table.add_column("Recommended Mitigation", style="green")

    for alert in report.alerts:
        top_driver = "n/a"
        if alert.top_contributions:
            top = alert.top_contributions[0]
            top_driver = f"{top.feature_name} ({top.observed_value:g} vs {top.baseline_expected:g})"
        sev_str = str(alert.severity.value)
        sev_style = "red" if sev_str in ("CRITICAL", "HIGH") else "yellow"
        table.add_row(
            alert.alert_id[:8],
            f"[{sev_style}]{sev_str}[/{sev_style}]",
            alert.detector_tier.value,
            alert.threat_hypothesis,
            top_driver,
            alert.recommended_mitigation,
        )

    console.print(table)


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for `cloudpulse-ingest`."""
    parser = argparse.ArgumentParser(
        prog="cloudpulse-ingest",
        description="CloudPulse Offline Forensic Log Ingestion & Temporal Threat Replay CLI",
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        help="Path(s) to raw cloud log files (.log, .json, .jsonl, .gz) or directories",
    )
    parser.add_argument(
        "-f",
        "--format",
        default="auto",
        choices=[fmt.value for fmt in LogFormat],
        help="Input log format (default: auto-detect)",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively scan directories for log files",
    )
    parser.add_argument(
        "--window-size",
        type=float,
        default=60.0,
        help="Sliding temporal window size in seconds (default: 60.0)",
    )
    parser.add_argument(
        "--hop",
        type=float,
        default=10.0,
        help="Window hop interval in seconds (default: 10.0)",
    )
    parser.add_argument(
        "--z-threshold",
        type=float,
        default=3.0,
        help="Tier 1 robust MAD Z-score threshold (default: 3.0)",
    )
    parser.add_argument(
        "--baseline",
        nargs="+",
        default=None,
        help="Optional clean baseline log file(s) to calibrate Isolation Forest thresholds",
    )
    parser.add_argument(
        "-o",
        "--output-json",
        type=str,
        default=None,
        help="Write complete forensic replay report to a JSON file",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON output to stdout instead of formatted tables",
    )
    parser.add_argument(
        "--fail-on-threat",
        action="store_true",
        help="Exit with code 2 if one or more threat alerts are detected (useful for CI/CD gates)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for `cloudpulse-ingest`."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    console = Console(stderr=args.json) if _HAS_RICH and Console is not None else None

    try:
        report = ingest_and_replay_files(
            input_paths=args.inputs,
            log_format=LogFormat(args.format),
            recursive=args.recursive,
            window_size_seconds=args.window_size,
            hop_seconds=args.hop,
            z_threshold=args.z_threshold,
            baseline_paths=args.baseline,
        )
    except Exception as err:
        if console is not None:
            console.print(f"[bold red]Error:[/bold red] {err}")
        else:
            print(f"Error: {err}", file=sys.stderr)
        return 1

    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        render_rich_report(report, console)

    if args.fail_on_threat and report.alerts:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
