"""Zero-Dependency Prometheus Exposition Format v0.0.4 & W3C OpenTelemetry Tracing.

Provides:
1. MetricsRegistry: Thread-safe Counters, Gauges, and cumulative Histograms
   rendering Prometheus text exposition format (`text/plain; version=0.0.4`).
2. TelemetryTracer: W3C Trace Context (`traceparent`) compatible distributed span
   tracer using `contextvars` for nested parent-child pipeline instrumentation
   and OTLP-style JSON span export.
3. ObservabilityManager: Unified facade coordinating metrics + tracing across
   CloudPulse ingestion, windowing, ML/XAI detection, SOAR, and MLOps drift hops.
"""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
import secrets
import threading
import time
from typing import Any, Deque, Dict, Iterator, List, Optional, Sequence, Tuple

from pydantic import BaseModel, Field


PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
DEFAULT_LATENCY_BUCKETS: Tuple[float, ...] = (
    0.001,
    0.0025,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
)

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_ACTIVE_TRACE_CTX: ContextVar[Optional[Tuple[str, str]]] = ContextVar("cloudpulse_trace_ctx", default=None)


def _escape_label_val(val: Any) -> str:
    return str(val).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: Optional[Dict[str, Any]], extra: Optional[Dict[str, Any]] = None) -> str:
    merged: Dict[str, Any] = {}
    if labels:
        merged.update(labels)
    if extra:
        merged.update(extra)
    if not merged:
        return ""
    parts = [f'{k}="{_escape_label_val(v)}"' for k, v in sorted(merged.items())]
    return "{" + ",".join(parts) + "}"


def parse_traceparent(header: Optional[str]) -> Optional[Tuple[str, str]]:
    """Parse an incoming W3C `traceparent` header into (trace_id, parent_span_id)."""
    if not header:
        return None
    m = _TRACEPARENT_RE.match(header.strip().lower())
    if not m:
        return None
    trace_id, span_id, _flags = m.group(1), m.group(2), m.group(3)
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return trace_id, span_id


@dataclass
class _HistogramSeries:
    buckets: Tuple[float, ...]
    counts: List[int] = field(default_factory=list)
    total_sum: float = 0.0
    total_count: int = 0

    def __post_init__(self) -> None:
        if not self.counts:
            self.counts = [0 for _ in self.buckets]

    def observe(self, value: float) -> None:
        val = max(0.0, float(value))
        self.total_sum += val
        self.total_count += 1
        for idx, bound in enumerate(self.buckets):
            if val <= bound:
                self.counts[idx] += 1


class HistogramMetric:
    """Thread-safe Prometheus cumulative histogram."""

    def __init__(
        self,
        name: str,
        help_text: str,
        buckets: Sequence[float] = DEFAULT_LATENCY_BUCKETS,
    ) -> None:
        self.name = name
        self.help_text = help_text
        self.buckets = tuple(sorted(float(b) for b in buckets))
        self._series: Dict[Tuple[Tuple[str, str], ...], _HistogramSeries] = {}
        self._lock = threading.RLock()

    def observe(self, value: float, labels: Optional[Dict[str, Any]] = None) -> None:
        key = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            series = self._series.get(key)
            if series is None:
                series = _HistogramSeries(buckets=self.buckets)
                self._series[key] = series
            series.observe(value)

    def render_lines(self) -> List[str]:
        lines = [
            f"# HELP {self.name} {self.help_text}",
            f"# TYPE {self.name} histogram",
        ]
        with self._lock:
            items = list(self._series.items())

        for key_tuple, series in items:
            base_labels = dict(key_tuple)
            for idx, bound in enumerate(series.buckets):
                lbl = _format_labels(base_labels, extra={"le": str(bound)})
                lines.append(f"{self.name}_bucket{lbl} {series.counts[idx]}")
            inf_lbl = _format_labels(base_labels, extra={"le": "+Inf"})
            lines.append(f"{self.name}_bucket{inf_lbl} {series.total_count}")
            plain_lbl = _format_labels(base_labels)
            lines.append(f"{self.name}_sum{plain_lbl} {series.total_sum:.6f}")
            lines.append(f"{self.name}_count{plain_lbl} {series.total_count}")
        return lines


class MetricsRegistry:
    """Thread-safe Prometheus registry supporting Counters, Gauges, and Histograms."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: Dict[str, Tuple[str, Dict[Tuple[Tuple[str, str], ...], float]]] = {}
        self._gauges: Dict[str, Tuple[str, Dict[Tuple[Tuple[str, str], ...], float]]] = {}
        self._histograms: Dict[str, HistogramMetric] = {}

    def register_counter(self, name: str, help_text: str) -> None:
        with self._lock:
            if name not in self._counters:
                self._counters[name] = (help_text, {})

    def register_gauge(self, name: str, help_text: str) -> None:
        with self._lock:
            if name not in self._gauges:
                self._gauges[name] = (help_text, {})

    def register_histogram(
        self,
        name: str,
        help_text: str,
        buckets: Sequence[float] = DEFAULT_LATENCY_BUCKETS,
    ) -> HistogramMetric:
        with self._lock:
            if name not in self._histograms:
                self._histograms[name] = HistogramMetric(name=name, help_text=help_text, buckets=buckets)
            return self._histograms[name]

    def inc_counter(self, name: str, amount: float = 1.0, labels: Optional[Dict[str, Any]] = None) -> None:
        key = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            if name not in self._counters:
                self._counters[name] = (name, {})
            series = self._counters[name][1]
            series[key] = series.get(key, 0.0) + float(amount)

    def set_gauge(self, name: str, value: float, labels: Optional[Dict[str, Any]] = None) -> None:
        key = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            if name not in self._gauges:
                self._gauges[name] = (name, {})
            self._gauges[name][1][key] = float(value)

    def observe_histogram(self, name: str, value: float, labels: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            hist = self._histograms.get(name)
            if hist is None:
                hist = self.register_histogram(name, name)
        hist.observe(value, labels=labels)

    def render_prometheus_text(self) -> str:
        """Render all registered metrics in Prometheus Text Exposition Format v0.0.4."""
        lines: List[str] = []
        with self._lock:
            counters_snap = [(k, v[0], dict(v[1])) for k, v in sorted(self._counters.items())]
            gauges_snap = [(k, v[0], dict(v[1])) for k, v in sorted(self._gauges.items())]
            hists_snap = [v for _, v in sorted(self._histograms.items())]

        for name, help_text, series in counters_snap:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} counter")
            for lbl_tuple, val in sorted(series.items()):
                lines.append(f"{name}{_format_labels(dict(lbl_tuple))} {int(val) if val.is_integer() else val}")

        for name, help_text, series in gauges_snap:
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} gauge")
            for lbl_tuple, val in sorted(series.items()):
                lines.append(f"{name}{_format_labels(dict(lbl_tuple))} {val}")

        for hist in hists_snap:
            lines.extend(hist.render_lines())

        return "\n".join(lines) + ("\n" if lines else "")


class Span(BaseModel):
    """OTLP-compatible distributed trace span record."""

    trace_id: str
    span_id: str
    parent_span_id: Optional[str] = None
    name: str
    service_name: str = "cloudpulse-api"
    start_time_ns: int
    end_time_ns: int = 0
    duration_ms: float = 0.0
    status_code: str = "OK"
    attributes: Dict[str, Any] = Field(default_factory=dict)
    events: List[Dict[str, Any]] = Field(default_factory=list)

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-01"


class ActiveSpanHandle:
    """Mutable handle passed inside `with tracer.start_as_current_span(...)` blocks."""

    def __init__(self, span: Span) -> None:
        self.span = span

    def set_attribute(self, key: str, value: Any) -> None:
        self.span.attributes[key] = value

    def add_event(self, name: str, attributes: Optional[Dict[str, Any]] = None) -> None:
        self.span.events.append(
            {
                "name": name,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "attributes": attributes or {},
            }
        )

    def record_exception(self, err: BaseException) -> None:
        self.span.status_code = "ERROR"
        self.add_event(
            "exception",
            {"exception.type": type(err).__name__, "exception.message": str(err)},
        )


class TelemetryTracer:
    """W3C Trace Context distributed span tracer with ring-buffered OTLP span export."""

    def __init__(self, service_name: str = "cloudpulse-api", max_spans: int = 500) -> None:
        self.service_name = service_name
        self._spans: Deque[Span] = deque(maxlen=max(50, max_spans))
        self._lock = threading.RLock()

    @contextmanager
    def start_as_current_span(
        self,
        name: str,
        attributes: Optional[Dict[str, Any]] = None,
        external_traceparent: Optional[str] = None,
    ) -> Iterator[ActiveSpanHandle]:
        """Start a nested trace span, propagating trace_id and parent_span_id via ContextVar."""
        parent_ctx = _ACTIVE_TRACE_CTX.get()
        if parent_ctx is not None:
            trace_id, parent_span_id = parent_ctx
        else:
            parsed = parse_traceparent(external_traceparent)
            if parsed is not None:
                trace_id, parent_span_id = parsed
            else:
                trace_id = secrets.token_hex(16)
                parent_span_id = None

        span_id = secrets.token_hex(8)
        start_ns = time.time_ns()
        start_perf = time.perf_counter()

        span = Span(
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
            name=name,
            service_name=self.service_name,
            start_time_ns=start_ns,
            attributes=dict(attributes or {}),
        )
        handle = ActiveSpanHandle(span)
        token = _ACTIVE_TRACE_CTX.set((trace_id, span_id))
        try:
            yield handle
        except BaseException as exc:
            handle.record_exception(exc)
            raise
        finally:
            elapsed_ms = (time.perf_counter() - start_perf) * 1000.0
            span.end_time_ns = time.time_ns()
            span.duration_ms = round(elapsed_ms, 3)
            _ACTIVE_TRACE_CTX.reset(token)
            with self._lock:
                self._spans.append(span)

    def get_spans(self, limit: int = 100, trace_id: Optional[str] = None) -> List[Span]:
        """Return recent completed spans in reverse chronological order."""
        with self._lock:
            items = list(reversed(self._spans))
        if trace_id:
            items = [s for s in items if s.trace_id == trace_id]
        return items[:limit]

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()


class ObservabilityManager:
    """Coordinates CloudPulse Prometheus metrics and OpenTelemetry span tracing."""

    def __init__(self, service_name: str = "cloudpulse-api") -> None:
        self.registry = MetricsRegistry()
        self.tracer = TelemetryTracer(service_name=service_name)
        self._init_standard_metrics()

    def _init_standard_metrics(self) -> None:
        r = self.registry
        r.register_counter("cloudpulse_http_requests_total", "Total HTTP API requests handled")
        r.register_counter("cloudpulse_events_ingested_total", "Total telemetry events ingested")
        r.register_counter("cloudpulse_alerts_emitted_total", "Total ThreatAlerts emitted by severity and tier")
        r.register_counter("cloudpulse_soar_actions_total", "Total SOAR remediation actions dispatched")
        r.register_counter("cloudpulse_mlops_calibrations_total", "Total adaptive online recalibrations")
        r.register_gauge("cloudpulse_queue_depth", "Current telemetry ingestion queue depth")
        r.register_gauge("cloudpulse_dlq_depth", "Current dead-letter queue depth")
        r.register_gauge("cloudpulse_detector_ready", "Whether Isolation Forest model is fitted (1/0)")
        r.register_gauge("cloudpulse_model_drift_score", "Latest concept drift score (0.0-1.0)")
        r.register_gauge("cloudpulse_baseline_request_mean", "Current calibrated request_count baseline mean")
        r.register_histogram(
            "cloudpulse_pipeline_duration_seconds",
            "Execution latency across CloudPulse pipeline stages in seconds",
        )
        r.register_histogram(
            "cloudpulse_http_request_duration_seconds",
            "HTTP request latency in seconds",
        )

    @contextmanager
    def trace_stage(
        self,
        stage_name: str,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> Iterator[ActiveSpanHandle]:
        """Trace a pipeline stage with OpenTelemetry span AND record its Prometheus latency."""
        start_perf = time.perf_counter()
        with self.tracer.start_as_current_span(f"pipeline.{stage_name}", attributes=attributes) as span:
            try:
                yield span
            finally:
                elapsed_sec = time.perf_counter() - start_perf
                self.registry.observe_histogram(
                    "cloudpulse_pipeline_duration_seconds",
                    elapsed_sec,
                    labels={"stage": stage_name},
                )
