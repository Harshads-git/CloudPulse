"""Unit and integration tests for Day 26 Prometheus Metrics & OpenTelemetry Tracing."""

from __future__ import annotations

from fastapi.testclient import TestClient
import pytest

from api.main import app
from dashboard.components.live_simulator import get_preset_window
from observability.telemetry import (
    PROMETHEUS_CONTENT_TYPE,
    MetricsRegistry,
    ObservabilityManager,
    TelemetryTracer,
    parse_traceparent,
)


def test_prometheus_registry_format_and_cumulative_buckets() -> None:
    """Verify Prometheus text exposition v0.0.4 rendering, label escaping, and histogram monotonicity."""
    reg = MetricsRegistry()
    reg.register_counter("test_requests_total", "Total test requests")
    reg.register_gauge("test_queue_depth", "Queue depth")
    reg.register_histogram("test_latency_seconds", "Latency histogram", buckets=(0.01, 0.05, 0.25))

    reg.inc_counter("test_requests_total", amount=3, labels={"path": '/api/v1/"detect"'})
    reg.set_gauge("test_queue_depth", 12)
    reg.observe_histogram("test_latency_seconds", 0.004, labels={"stage": "tier1"})
    reg.observe_histogram("test_latency_seconds", 0.03, labels={"stage": "tier1"})
    reg.observe_histogram("test_latency_seconds", 0.5, labels={"stage": "tier1"})

    text = reg.render_prometheus_text()
    assert "# HELP test_requests_total Total test requests" in text
    assert "# TYPE test_requests_total counter" in text
    assert r'test_requests_total{path="/api/v1/\"detect\""} 3' in text
    assert "test_queue_depth 12.0" in text
    assert "# TYPE test_latency_seconds histogram" in text
    # Cumulative bucket checks for 0.004, 0.03, 0.5:
    assert 'test_latency_seconds_bucket{le="0.01",stage="tier1"} 1' in text
    assert 'test_latency_seconds_bucket{le="0.05",stage="tier1"} 2' in text
    assert 'test_latency_seconds_bucket{le="0.25",stage="tier1"} 2' in text
    assert 'test_latency_seconds_bucket{le="+Inf",stage="tier1"} 3' in text
    assert 'test_latency_seconds_count{stage="tier1"} 3' in text


def test_otel_tracer_w3c_context_propagation_and_errors() -> None:
    """Verify W3C traceparent parsing, ContextVar parent-child nesting, and exception capture."""
    assert parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") == (
        "4bf92f3577b34da6a3ce929d0e0e4736",
        "00f067aa0ba902b7",
    )
    assert parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01") is None
    assert parse_traceparent("invalid-header") is None

    tracer = TelemetryTracer(service_name="test-svc")
    ext_tp = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"

    with tracer.start_as_current_span("root.op", external_traceparent=ext_tp) as root:
        with tracer.start_as_current_span("child.op", attributes={"stage": "ml"}) as child:
            child.add_event("checkpoint")

    spans = tracer.get_spans(limit=10)
    assert len(spans) == 2
    by_name = {s.name: s for s in spans}
    assert by_name["root.op"].trace_id == "a" * 32
    assert by_name["root.op"].parent_span_id == "b" * 16
    assert by_name["child.op"].trace_id == "a" * 32
    assert by_name["child.op"].parent_span_id == root.span.span_id
    assert by_name["child.op"].events[0]["name"] == "checkpoint"

    with pytest.raises(RuntimeError):
        with tracer.start_as_current_span("failing.op"):
            raise RuntimeError("boom")
    err_span = tracer.get_spans(limit=1)[0]
    assert err_span.status_code == "ERROR"
    assert err_span.events[0]["name"] == "exception"


def test_api_prometheus_and_otel_pipeline_end_to_end() -> None:
    """Verify HTTP tracing propagation, pipeline child spans, and /prometheus/metrics scraping."""
    with TestClient(app) as client:
        ext_trace_id = "1234567890abcdef1234567890abcdef"
        ext_tp = f"00-{ext_trace_id}-1111222233334444-01"

        # 1. Execute /detect on DDoS window with incoming W3C traceparent
        ddos_win = get_preset_window("ddos").model_dump(mode="json")
        det_resp = client.post(
            "/detect",
            json={"window": ddos_win},
            headers={"traceparent": ext_tp},
        )
        assert det_resp.status_code == 200
        assert det_resp.headers.get("X-Trace-Id") == ext_trace_id
        assert det_resp.headers.get("traceparent", "").startswith(f"00-{ext_trace_id}-")

        # 2. Query /observability/traces filtered by external trace_id
        tr_resp = client.get("/observability/traces", params={"trace_id": ext_trace_id})
        assert tr_resp.status_code == 200
        span_names = {s["name"] for s in tr_resp.json()["spans"]}
        assert "http.POST /detect" in span_names
        assert "pipeline.ensemble_eval" in span_names
        assert "pipeline.shap_xai" in span_names

        # 3. Scrape /prometheus/metrics even under strict auth enforcement
        orig_enforce = app.state.security_manager.enforce_auth
        app.state.security_manager.enforce_auth = True
        try:
            prom_resp = client.get("/prometheus/metrics")
            assert prom_resp.status_code == 200
            assert "text/plain" in prom_resp.headers["content-type"]
            body = prom_resp.text
            assert "cloudpulse_http_requests_total" in body
            assert "cloudpulse_alerts_emitted_total" in body
            assert "cloudpulse_detector_ready 1.0" in body
            assert 'cloudpulse_pipeline_duration_seconds_count{stage="ensemble_eval"}' in body
            assert 'cloudpulse_pipeline_duration_seconds_count{stage="shap_xai"}' in body
        finally:
            app.state.security_manager.enforce_auth = orig_enforce
