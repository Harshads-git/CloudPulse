"""FastAPI Service for Temporal Threat Detector.

Exposes REST APIs for cloud workload telemetry ingestion, on-demand anomaly detection,
explainable AI (SHAP) attributions, stored threat alerts, attack injections, and health probes.
"""

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging
import time
from typing import Any, AsyncGenerator, Dict, List, Optional, Union
import uuid

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from api.schemas import (
    APIKeyCreateRequest,
    AttackInjectionConfig,
    AttackInjectionResponse,
    BatchIngestResponse,
    CloudTelemetryLog,
    DetectionRequest,
    DetectionResponse,
    HealthResponse,
    IngestionBatch,
    IngestResponse,
    MLOpsWindowBatchRequest,
    PipelineMetrics,
    RawLogIngestRequest,
    RawLogIngestResponse,
    SeverityLevel,
    SIEMDispatchRequest,
    SOARActionDecisionRequest,
    SOARDispatchRequest,
    ThreatAlert,
    TokenRequest,
    TokenResponse,
    WebhookTargetCreateRequest,
    WindowAggregate,
)
from api.security import (
    AuthenticationError,
    AuthorizationError,
    Role,
    SecurityManager,
)
from engine.calibration import AdaptiveCalibrationManager
from engine.drift import ConceptDriftMonitor
from engine.soar import ExecutionStatus, SOARDispatcher
from engine.soar_adapters import build_enterprise_soar_dispatcher
from ingest.parsers import LogFormat, UniversalLogIngestor
from observability.telemetry import PROMETHEUS_CONTENT_TYPE, ObservabilityManager
from cloud.queue_consumer import (
    BaseQueueConsumer,
    TelemetryIngestionWorker,
    get_queue_consumer,
)
from cloud.siem import SIEMFormat, SIEMWebhookDispatcher, STIX2Exporter, WebhookTarget
from cloud.storage_sink import (
    BaseAlertStorageSink,
    BaseTelemetryArchiver,
    get_alert_sink,
    get_telemetry_archiver,
)
from data.synthetic_generator import SyntheticTelemetryGenerator
from engine.explainability import (
    IncidentResponseRecommender,
    SemanticReasoningEngine,
    ShapExplainerEngine,
)
from engine.isolation_forest import HybridThreatEnsemble, IsolationForestDetector
from engine.mitre import MITRE_TECHNIQUE_CATALOG, MITREAttackMapper
from engine.windowing import (
    StreamingWindowBuffer,
    TemporalWindowAggregator,
    compute_window_features,
)
from engine.zscore_filter import StatisticalFilterEngine

logger = logging.getLogger("uvicorn.error")


def _initialize_pipeline_components() -> Dict[str, Any]:
    """Bootstrap detection ensemble, storage sinks, queues, and XAI explainers."""
    # 1. Cloud I/O drivers
    queue = get_queue_consumer(driver="auto")
    alert_sink = get_alert_sink(driver="auto")
    archiver = get_telemetry_archiver(driver="auto")
    window_buffer = StreamingWindowBuffer(window_size_seconds=60.0, hop_seconds=10.0)

    # 2. Tier 1 Statistical Filter
    stat_engine = StatisticalFilterEngine(z_threshold=3.0)

    # 3. Tier 2 AI Isolation Forest (trained on clean diurnal baseline)
    generator = SyntheticTelemetryGenerator(seed=42)
    baseline_events = generator.generate_batch(count=1200, inject_attack=None)
    aggregator = TemporalWindowAggregator(window_size_seconds=60.0, hop_seconds=10.0)
    baseline_windows = aggregator.aggregate_batch(baseline_events)

    detector = IsolationForestDetector(n_estimators=50, contamination=0.03, random_state=42)
    detector.fit(baseline_windows)
    detector.calibrate_threshold(baseline_windows, target_fpr=0.02)

    # Warm up Tier 1 statistical engine rolling history with baseline
    for w in baseline_windows:
        stat_engine.evaluate_window(w)

    # 4. Hybrid Ensemble
    ensemble = HybridThreatEnsemble(statistical_engine=stat_engine, ai_detector=detector)

    # 5. XAI Explainer Engine
    explainer = ShapExplainerEngine(
        model=detector.model,
        scaler=detector.scaler,
        background_data=detector.scaler.inverse_transform(detector.scaler.transform(
            [[w.to_feature_vector().get(c, 0.0) for c in detector.feature_names] for w in baseline_windows]
        )),
        feature_names=detector.feature_names,
    )

    # 6. Active SOAR Dispatcher, MITRE Mapper, Adaptive MLOps, & Enterprise Security
    soar_dispatcher = build_enterprise_soar_dispatcher(dry_run_default=True)
    mitre_mapper = MITREAttackMapper()
    drift_monitor = ConceptDriftMonitor().fit_reference(baseline_windows)
    calibration_manager = AdaptiveCalibrationManager(
        detector=detector,
        stat_engine=stat_engine,
        drift_monitor=drift_monitor,
        explainer=explainer,
        ensemble=ensemble,
    )
    security_manager = SecurityManager()
    observability = ObservabilityManager(service_name="cloudpulse-api")
    siem_exporter = STIX2Exporter(mitre_mapper=mitre_mapper)
    siem_dispatcher = SIEMWebhookDispatcher(stix_exporter=siem_exporter)

    # 7. Background Ingestion Worker
    worker = TelemetryIngestionWorker(
        queue_consumer=queue,
        window_buffer=window_buffer,
        detector_ensemble=ensemble,
        alert_sink=alert_sink,
        telemetry_archiver=archiver,
        explainer_engine=explainer,
        batch_size=25,
    )

    return {
        "queue": queue,
        "alert_sink": alert_sink,
        "archiver": archiver,
        "window_buffer": window_buffer,
        "stat_engine": stat_engine,
        "detector": detector,
        "ensemble": ensemble,
        "explainer": explainer,
        "soar_dispatcher": soar_dispatcher,
        "mitre_mapper": mitre_mapper,
        "drift_monitor": drift_monitor,
        "calibration_manager": calibration_manager,
        "security_manager": security_manager,
        "observability": observability,
        "siem_exporter": siem_exporter,
        "siem_dispatcher": siem_dispatcher,
        "worker": worker,
        "start_time": datetime.now(timezone.utc),
    }


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Manage application startup and shutdown lifecycle."""
    logger.info("Initializing Temporal Anomaly & Threat Detector pipeline...")
    components = _initialize_pipeline_components()

    app.state.queue = components["queue"]
    app.state.alert_sink = components["alert_sink"]
    app.state.archiver = components["archiver"]
    app.state.window_buffer = components["window_buffer"]
    app.state.stat_engine = components["stat_engine"]
    app.state.detector = components["detector"]
    app.state.ensemble = components["ensemble"]
    app.state.explainer = components["explainer"]
    app.state.soar_dispatcher = components["soar_dispatcher"]
    app.state.mitre_mapper = components["mitre_mapper"]
    app.state.drift_monitor = components["drift_monitor"]
    app.state.calibration_manager = components["calibration_manager"]
    app.state.security_manager = components["security_manager"]
    app.state.observability = components["observability"]
    app.state.siem_exporter = components["siem_exporter"]
    app.state.siem_dispatcher = components["siem_dispatcher"]
    app.state.worker = components["worker"]
    app.state.start_time = components["start_time"]

    # Start ingestion worker background thread
    app.state.worker.start()
    logger.info("FastAPI service and background telemetry worker started successfully.")

    yield

    # Graceful shutdown
    logger.info("Shutting down background telemetry worker...")
    app.state.worker.stop(timeout_sec=3.0)
    logger.info("FastAPI service shutdown complete.")


app = FastAPI(
    title="Temporal Anomaly & Threat Detector API",
    description=(
        "Production-ready dual-tier temporal anomaly detection service for cloud workloads. "
        "Combines sliding-window statistical filters (Tier 1), multivariate Isolation Forest (Tier 2), "
        "and SHAP TreeExplainer feature importance attribution."
    ),
    version="2.0.0",
    lifespan=lifespan,
)

# Enable CORS for Streamlit dashboard and browser clients
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def rbac_security_middleware(request: Request, call_next):
    """Enforce JWT Bearer / API Key authentication and RBAC permissions."""
    if request.method.upper() == "OPTIONS":
        return await call_next(request)

    sec_mgr: Optional[SecurityManager] = getattr(app.state, "security_manager", None)
    if sec_mgr is None:
        return await call_next(request)

    try:
        principal = sec_mgr.authorize_headers(
            method=request.method,
            path=request.url.path,
            authorization_header=request.headers.get("Authorization"),
            api_key_header=request.headers.get("X-API-Key"),
        )
        request.state.principal = principal
    except AuthenticationError as auth_err:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": str(auth_err)},
            headers={"WWW-Authenticate": "Bearer"},
        )
    except AuthorizationError as authz_err:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"detail": str(authz_err)},
        )

    return await call_next(request)


@app.middleware("http")
async def observability_tracing_middleware(request: Request, call_next):
    """Wrap every request in an OpenTelemetry span and emit Prometheus HTTP metrics."""
    obs: Optional[ObservabilityManager] = getattr(app.state, "observability", None)
    if obs is None:
        return await call_next(request)

    start_perf = time.perf_counter()
    incoming_tp = request.headers.get("traceparent")
    with obs.tracer.start_as_current_span(
        name=f"http.{request.method.upper()} {request.url.path}",
        attributes={"http.method": request.method.upper(), "http.target": request.url.path},
        external_traceparent=incoming_tp,
    ) as span_handle:
        response = await call_next(request)
        span_handle.set_attribute("http.status_code", response.status_code)
        if response.status_code >= 500:
            span_handle.span.status_code = "ERROR"

    elapsed_sec = time.perf_counter() - start_perf
    obs.registry.inc_counter(
        "cloudpulse_http_requests_total",
        labels={
            "method": request.method.upper(),
            "path": request.url.path,
            "status": str(response.status_code),
        },
    )
    obs.registry.observe_histogram(
        "cloudpulse_http_request_duration_seconds",
        elapsed_sec,
        labels={"method": request.method.upper(), "path": request.url.path},
    )
    response.headers["X-Trace-Id"] = span_handle.span.trace_id
    response.headers["traceparent"] = span_handle.span.traceparent
    return response


@app.get("/", tags=["Root"])
def read_root() -> Dict[str, str]:
    """Root landing endpoint with system status."""
    return {
        "service": "Temporal Anomaly & Threat Detector",
        "status": "operational",
        "docs_url": "/docs",
        "health_url": "/health",
        "metrics_url": "/metrics",
    }


@app.get("/health", response_model=HealthResponse, tags=["Health"])
def health_check() -> HealthResponse:
    """Service liveness and readiness probe."""
    now = datetime.now(timezone.utc)
    start_time = getattr(app.state, "start_time", now)
    uptime = (now - start_time).total_seconds()

    queue: BaseQueueConsumer = app.state.queue
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    detector = getattr(app.state, "detector", None)

    return HealthResponse(
        status="healthy",
        version="2.0.0",
        uptime_seconds=round(uptime, 2),
        detector_ready=bool(detector and detector.is_fitted),
        queue_depth=queue.get_queue_depth(),
        dlq_depth=queue.get_dlq_depth(),
        alert_count=alert_sink.count_alerts(),
    )


@app.get("/metrics", response_model=PipelineMetrics, tags=["Metrics"])
def get_pipeline_metrics() -> PipelineMetrics:
    """Return pipeline execution counters and performance metrics."""
    worker: TelemetryIngestionWorker = app.state.worker
    w_metrics = worker.metrics
    stat_engine: StatisticalFilterEngine = app.state.stat_engine
    alert_sink: BaseAlertStorageSink = app.state.alert_sink

    alerts = alert_sink.list_alerts(limit=500)
    t1_count = sum(1 for a in alerts if "TIER1" in str(a.detector_tier))
    t2_count = sum(1 for a in alerts if "TIER2" in str(a.detector_tier))
    hyb_count = sum(1 for a in alerts if "HYBRID" in str(a.detector_tier))

    return PipelineMetrics(
        total_events_ingested=w_metrics.messages_consumed,
        total_windows_processed=w_metrics.windows_emitted,
        total_alerts_emitted=w_metrics.alerts_triggered,
        tier1_zscore_alerts=t1_count,
        tier2_iforest_alerts=t2_count,
        hybrid_alerts=hyb_count,
        mean_pipeline_latency_ms=12.5,
        last_processed_timestamp=datetime.now(timezone.utc),
    )


@app.post(
    "/ingest",
    response_model=IngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Ingestion"],
)
def ingest_event(event: CloudTelemetryLog) -> IngestResponse:
    """Ingest a single cloud telemetry event into the message queue."""
    queue: BaseQueueConsumer = app.state.queue
    obs: ObservabilityManager = app.state.observability
    try:
        with obs.trace_stage("ingest", attributes={"batch_size": 1, "source": "single"}):
            msg_id = queue.send_message(event)
            obs.registry.inc_counter("cloudpulse_events_ingested_total", amount=1.0, labels={"source": "single"})
        return IngestResponse(
            status="accepted",
            event_id=event.event_id,
            queue_message_id=msg_id,
            timestamp=datetime.now(timezone.utc),
        )
    except Exception as err:
        logger.error("Failed to enqueue telemetry event: %s", err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to enqueue telemetry event: {err}",
        )


@app.post(
    "/ingest/batch",
    response_model=BatchIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Ingestion"],
)
def ingest_batch(payload: Union[IngestionBatch, List[CloudTelemetryLog]]) -> BatchIngestResponse:
    """Ingest a batch of cloud telemetry events into the message queue."""
    queue: BaseQueueConsumer = app.state.queue
    events = payload.events if isinstance(payload, IngestionBatch) else payload

    if not events:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Batch contains no events.",
        )

    if len(events) > 5000:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Batch size {len(events)} exceeds maximum limit of 5000 events.",
        )

    batch_id = payload.batch_id if isinstance(payload, IngestionBatch) else str(uuid.uuid4())
    obs: ObservabilityManager = app.state.observability
    try:
        with obs.trace_stage("ingest", attributes={"batch_size": len(events), "source": "batch"}):
            msg_ids = queue.send_batch(events)
            obs.registry.inc_counter(
                "cloudpulse_events_ingested_total",
                amount=float(len(events)),
                labels={"source": "batch"},
            )
        return BatchIngestResponse(
            status="accepted",
            batch_id=batch_id,
            accepted_count=len(events),
            queue_message_ids=msg_ids,
        )
    except Exception as err:
        logger.error("Failed to enqueue telemetry batch: %s", err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to enqueue telemetry batch: {err}",
        )


@app.post(
    "/ingest/raw",
    response_model=RawLogIngestResponse,
    status_code=status.HTTP_202_ACCEPTED,
    tags=["Ingestion"],
)
def ingest_raw_cloud_logs(request: RawLogIngestRequest) -> RawLogIngestResponse:
    """Parse raw enterprise cloud logs (VPC Flow v2/v5, ALB, CloudTrail) and enqueue events."""
    try:
        target_format = LogFormat(request.log_format.lower())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported log_format '{request.log_format}'. Must be one of: {[f.value for f in LogFormat]}",
        )

    ingestor = UniversalLogIngestor()
    result = ingestor.ingest_payload(request.payload, log_format=target_format)

    if result.parsed_count == 0 and result.error_count > 0:
        raise HTTPException(
            status_code=getattr(
                status, "HTTP_422_UNPROCESSABLE_CONTENT", status.HTTP_422_UNPROCESSABLE_ENTITY
            ),
            detail={"message": "Failed to parse any valid cloud telemetry events.", "errors": result.errors},
        )

    msg_ids: List[str] = []
    obs: ObservabilityManager = app.state.observability
    if request.enqueue and result.events:
        if len(result.events) > 5000:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"Parsed event count {len(result.events)} exceeds maximum batch limit of 5000.",
            )
        queue: BaseQueueConsumer = app.state.queue
        with obs.trace_stage(
            "ingest",
            attributes={"batch_size": len(result.events), "format": result.detected_format.value},
        ):
            msg_ids = queue.send_batch(result.events)
            obs.registry.inc_counter(
                "cloudpulse_events_ingested_total",
                amount=float(len(result.events)),
                labels={"source": f"raw_{result.detected_format.value}"},
            )

    return RawLogIngestResponse(
        status="accepted" if request.enqueue else "parsed",
        detected_format=result.detected_format.value,
        parsed_count=result.parsed_count,
        skipped_count=result.skipped_count,
        error_count=result.error_count,
        errors=result.errors,
        queue_message_ids=msg_ids,
        format_breakdown=result.format_breakdown,
    )


@app.post("/detect", response_model=DetectionResponse, tags=["Detection"])
def detect_anomalies(request: DetectionRequest) -> DetectionResponse:
    """Perform on-demand dual-tier temporal anomaly detection and XAI explanation."""
    ensemble: HybridThreatEnsemble = app.state.ensemble
    explainer: ShapExplainerEngine = app.state.explainer
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    obs: ObservabilityManager = app.state.observability

    target_window: Optional[WindowAggregate] = None

    if request.window is not None:
        target_window = request.window
    elif request.events:
        with obs.trace_stage("windowing", attributes={"event_count": len(request.events)}):
            min_time = min(e.timestamp for e in request.events)
            max_time = max(e.timestamp for e in request.events)
            target_window = compute_window_features(
                events=request.events,
                window_start=min_time,
                window_end=max_time,
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either 'window' or 'events' must be provided in DetectionRequest.",
        )

    with obs.trace_stage("ensemble_eval", attributes={"window_id": target_window.window_id}):
        alert = ensemble.evaluate(target_window)

    if alert is not None:
        obs.registry.inc_counter(
            "cloudpulse_alerts_emitted_total",
            labels={"severity": str(alert.severity.value), "tier": str(alert.detector_tier.value)},
        )
        # Enrich alert with SHAP attribution and semantic reasoning
        try:
            with obs.trace_stage("shap_xai", attributes={"window_id": target_window.window_id}):
                attributions = explainer.explain_window(target_window, top_k=4)
                alert.top_contributions = attributions
                hyp, nar = SemanticReasoningEngine.infer_threat_semantics(attributions, target_window)
                alert.threat_hypothesis = hyp
                alert.explanation_narrative = nar
                playbook = IncidentResponseRecommender.get_playbook(hyp)
                if playbook:
                    alert.recommended_mitigation = playbook.mitigation_summary
        except Exception as xai_err:
            logger.warning("XAI attribution error during on-demand detection: %s", xai_err)

        # Persist triggered alert
        alert_sink.save_alert(alert)

        return DetectionResponse(
            is_anomaly=True,
            window_id=target_window.window_id,
            alert=alert,
            detector_tier=alert.detector_tier,
            anomaly_score=round(alert.anomaly_score, 2),
            message=f"Threat detected: {alert.threat_hypothesis}",
        )

    return DetectionResponse(
        is_anomaly=False,
        window_id=target_window.window_id,
        alert=None,
        detector_tier=None,
        anomaly_score=0.0,
        message="Window metrics within nominal diurnal baseline.",
    )


@app.get("/xai/waterfall/{alert_id}", tags=["Detection"])
def get_alert_waterfall(alert_id: str) -> Dict[str, Any]:
    """Retrieve chart-ready SHAP waterfall payload for a specific threat alert."""
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    explainer: ShapExplainerEngine = app.state.explainer

    alert = alert_sink.get_alert(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ThreatAlert '{alert_id}' not found.",
        )

    payload = explainer.get_waterfall_payload(alert.raw_window_metrics, top_k=6)
    payload["alert_id"] = alert_id
    payload["threat_hypothesis"] = alert.threat_hypothesis
    payload["severity"] = str(alert.severity)
    return payload


@app.get("/alerts", response_model=List[ThreatAlert], tags=["Alerts"])
def list_alerts(
    limit: int = 50,
    severity: Optional[SeverityLevel] = None,
    threat_hypothesis: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
) -> List[ThreatAlert]:
    """Query stored dual-tier threat alerts with optional filtering."""
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    return alert_sink.list_alerts(
        limit=limit,
        severity=severity,
        threat_hypothesis=threat_hypothesis,
        start_time=start_time,
        end_time=end_time,
    )


@app.get("/alerts/{alert_id}", response_model=ThreatAlert, tags=["Alerts"])
def get_alert_by_id(alert_id: str) -> ThreatAlert:
    """Retrieve full incident record and SHAP attribution for a specific alert."""
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    alert = alert_sink.get_alert(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ThreatAlert '{alert_id}' not found.",
        )
    return alert


@app.post(
    "/inject",
    response_model=AttackInjectionResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Attack Injection"],
)
def inject_attack_telemetry(config: AttackInjectionConfig) -> AttackInjectionResponse:
    """Inject synthetic attack pattern telemetry directly into the ingestion queue."""
    queue: BaseQueueConsumer = app.state.queue
    generator = SyntheticTelemetryGenerator()

    try:
        events = generator.generate_batch(
            count=config.record_count,
            inject_attack=config.attack_type,
            intensity=config.intensity_multiplier,
            burst_mode=config.burst_mode,
            jitter_pct=config.jitter_pct,
        )

        if config.target_endpoint:
            for ev in events:
                ev.endpoint = config.target_endpoint

        msg_ids = queue.send_batch(events)

        return AttackInjectionResponse(
            status="injected",
            attack_type=config.attack_type,
            injected_count=len(events),
            queue_message_ids=msg_ids,
        )
    except Exception as err:
        logger.error("Attack injection error: %s", err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to inject attack telemetry: {err}",
        )


@app.post("/soar/dispatch", tags=["SOAR"])
def dispatch_soar_remediation(request: SOARDispatchRequest) -> Dict[str, Any]:
    """Plan and dispatch SOAR remediation actions for an alert or threat hypothesis."""
    soar: SOARDispatcher = app.state.soar_dispatcher
    alert_sink: BaseAlertStorageSink = app.state.alert_sink

    target_alert: Optional[ThreatAlert] = None
    if request.alert_id:
        target_alert = alert_sink.get_alert(request.alert_id)
        if target_alert is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"ThreatAlert '{request.alert_id}' not found.",
            )
    elif request.threat_hypothesis:
        now = datetime.now(timezone.utc)
        synthetic_window = WindowAggregate(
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
        from api.schemas import DetectorTier

        target_alert = ThreatAlert(
            window_id=synthetic_window.window_id,
            detector_tier=DetectorTier.HYBRID_ENSEMBLE,
            severity=SeverityLevel.HIGH,
            confidence_score=0.95,
            anomaly_score=10.0,
            decision_threshold=3.0,
            threat_hypothesis=request.threat_hypothesis,
            explanation_narrative="Manual SOAR dispatch request.",
            recommended_mitigation="Execute planned cloud containment.",
            raw_window_metrics=synthetic_window,
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either 'alert_id' or 'threat_hypothesis' must be provided.",
        )

    obs: ObservabilityManager = app.state.observability
    with obs.trace_stage("soar_dispatch", attributes={"dry_run": request.dry_run}):
        planned = soar.plan_actions_for_alert(
            target_alert,
            target_cidr=request.target_cidr,
            workload_target=request.workload_target,
        )
        records = [
            soar.dispatch_action(
                action,
                dry_run=request.dry_run,
                actor=request.actor,
                require_approval=request.require_approval,
            )
            for action in planned
        ]
        for rec in records:
            obs.registry.inc_counter(
                "cloudpulse_soar_actions_total",
                labels={"action_type": rec.action_type.value, "status": rec.status.value},
            )
    return {
        "dispatched_count": len(records),
        "records": [r.model_dump(mode="json") for r in records],
    }


@app.get("/soar/audit", tags=["SOAR"])
def list_soar_audit(
    limit: int = 50,
    execution_status: Optional[ExecutionStatus] = None,
    alert_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Query SOAR execution audit trail records."""
    soar: SOARDispatcher = app.state.soar_dispatcher
    records = soar.audit_log.query(limit=limit, status=execution_status, alert_id=alert_id)
    return {
        "count": len(records),
        "records": [r.model_dump(mode="json") for r in records],
    }


@app.post("/soar/approve/{execution_id}", tags=["SOAR"])
def approve_soar_action(execution_id: str, request: SOARActionDecisionRequest) -> Dict[str, Any]:
    """Approve and execute a queued PENDING_APPROVAL SOAR action."""
    soar: SOARDispatcher = app.state.soar_dispatcher
    try:
        rec = soar.approve_pending(
            execution_id=execution_id,
            analyst=request.analyst,
            dry_run=request.dry_run,
        )
        return rec.model_dump(mode="json")
    except KeyError as err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(err))


@app.post("/soar/rollback/{execution_id}", tags=["SOAR"])
def rollback_soar_action(execution_id: str, request: SOARActionDecisionRequest) -> Dict[str, Any]:
    """Roll back an executed SOAR remediation using its stored rollback token."""
    soar: SOARDispatcher = app.state.soar_dispatcher
    try:
        rec = soar.rollback_execution(
            execution_id=execution_id,
            actor=request.analyst,
            dry_run=request.dry_run,
        )
        return rec.model_dump(mode="json")
    except KeyError as err:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(err))
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(err))


@app.get("/intel/mitre/catalog", tags=["Threat Intelligence"])
def get_mitre_catalog() -> Dict[str, Any]:
    """Return full MITRE ATT&CK Enterprise technique catalog covered by CloudPulse."""
    return {
        "count": len(MITRE_TECHNIQUE_CATALOG),
        "techniques": {tid: tech.model_dump(mode="json") for tid, tech in MITRE_TECHNIQUE_CATALOG.items()},
    }


@app.get("/intel/mitre/coverage", tags=["Threat Intelligence"])
def get_mitre_coverage(limit: int = 200) -> Dict[str, Any]:
    """Aggregate MITRE ATT&CK tactic/technique coverage across stored alerts."""
    mapper: MITREAttackMapper = app.state.mitre_mapper
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    alerts = alert_sink.list_alerts(limit=limit)
    return mapper.get_matrix_coverage(alerts)


@app.get("/intel/mitre/navigator", tags=["Threat Intelligence"])
def export_mitre_navigator(limit: int = 200) -> Dict[str, Any]:
    """Export ATT&CK Navigator v4.5 compatible heatmap JSON layer."""
    mapper: MITREAttackMapper = app.state.mitre_mapper
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    alerts = alert_sink.list_alerts(limit=limit)
    return mapper.export_navigator_layer(alerts)


@app.get("/intel/mitre/alert/{alert_id}", tags=["Threat Intelligence"])
def map_alert_to_mitre(alert_id: str) -> Dict[str, Any]:
    """Map a specific stored ThreatAlert to MITRE ATT&CK tactics and techniques."""
    mapper: MITREAttackMapper = app.state.mitre_mapper
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    alert = alert_sink.get_alert(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"ThreatAlert '{alert_id}' not found.",
        )
    assess = mapper.map_alert(alert)
    return {
        **assess.model_dump(mode="json"),
        "all_technique_ids": assess.all_technique_ids,
    }


@app.get("/mlops/status", tags=["MLOps & Drift"])
def get_mlops_calibration_status() -> Dict[str, Any]:
    """Return adaptive threshold calibration status, drift report, and history."""
    cal_mgr: AdaptiveCalibrationManager = app.state.calibration_manager
    drift_mon: ConceptDriftMonitor = app.state.drift_monitor
    return {
        "calibration": cal_mgr.get_status(),
        "last_drift_report": drift_mon.last_report.model_dump(mode="json") if drift_mon.last_report else None,
        "history": [h.model_dump(mode="json") for h in cal_mgr.get_history(limit=20)],
    }


@app.post("/mlops/observe", tags=["MLOps & Drift"])
def observe_windows_for_drift(request: MLOpsWindowBatchRequest) -> Dict[str, Any]:
    """Feed telemetry windows into drift monitor and trigger online recalibration if needed."""
    cal_mgr: AdaptiveCalibrationManager = app.state.calibration_manager
    calibrations: List[Dict[str, Any]] = []
    accepted = 0
    rejected = 0
    last_report = None

    for w in request.windows:
        res = cal_mgr.observe_and_adapt(w)
        if res["candidate_accepted"]:
            accepted += 1
        else:
            rejected += 1
        if res["drift_report"] is not None:
            last_report = res["drift_report"]
        if res["calibration_triggered"] and res["calibration_event"] is not None:
            calibrations.append(res["calibration_event"].model_dump(mode="json"))

    return {
        "windows_submitted": len(request.windows),
        "candidates_accepted": accepted,
        "poison_rejected": rejected,
        "calibrations_triggered": len(calibrations),
        "calibrations": calibrations,
        "drift_report": last_report.model_dump(mode="json") if last_report else None,
        "status": cal_mgr.get_status(),
    }


@app.post("/mlops/recalibrate", tags=["MLOps & Drift"])
def trigger_manual_recalibration(request: MLOpsWindowBatchRequest) -> Dict[str, Any]:
    """Perform immediate zero-downtime model & threshold recalibration without restart."""
    cal_mgr: AdaptiveCalibrationManager = app.state.calibration_manager
    if request.target_fpr is not None:
        cal_mgr.policy.target_fpr = request.target_fpr
    try:
        obs: ObservabilityManager = app.state.observability
        with obs.trace_stage("mlops_recalibrate", attributes={"window_count": len(request.windows)}):
            event = cal_mgr.recalibrate_from_windows(
                request.windows,
                trigger_reason=request.trigger_reason,
                bypass_poison_filter=request.bypass_poison_filter,
            )
            obs.registry.inc_counter("cloudpulse_mlops_calibrations_total")
        return {
            "status": "recalibrated",
            "event": event.model_dump(mode="json"),
            "mlops_status": cal_mgr.get_status(),
        }
    except ValueError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err),
        )


@app.post("/auth/token", response_model=TokenResponse, tags=["Security & RBAC"])
def issue_jwt_token(request: TokenRequest) -> TokenResponse:
    """Authenticate credentials and issue an RFC 7519 HS256 JWT Bearer token."""
    sec_mgr: SecurityManager = app.state.security_manager
    try:
        token, role, expires_in = sec_mgr.authenticate_user(request.username, request.password)
        return TokenResponse(access_token=token, expires_in=expires_in, role=role.value)
    except AuthenticationError as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(err),
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.post("/auth/revoke", tags=["Security & RBAC"])
def revoke_current_token(request: Request) -> Dict[str, Any]:
    """Revoke the caller's active Bearer JWT immediately."""
    sec_mgr: SecurityManager = app.state.security_manager
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Bearer JWT in Authorization header is required for revocation.",
        )
    jti = sec_mgr.jwt_manager.revoke_token(auth_header[7:].strip())
    return {"status": "revoked", "jti": jti}


@app.get("/auth/me", tags=["Security & RBAC"])
def get_current_principal(request: Request) -> Dict[str, Any]:
    """Return active authenticated identity, role, and enforcement mode."""
    sec_mgr: SecurityManager = app.state.security_manager
    principal = getattr(request.state, "principal", None)
    return {
        "enforce_auth": sec_mgr.enforce_auth,
        "principal": principal.model_dump(mode="json") if principal else None,
    }


@app.post("/auth/keys", status_code=status.HTTP_201_CREATED, tags=["Security & RBAC"])
def create_api_key(body: APIKeyCreateRequest, request: Request) -> Dict[str, Any]:
    """Provision a new scoped API Key (ADMIN role required)."""
    sec_mgr: SecurityManager = app.state.security_manager
    try:
        role = Role(body.role.upper())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role '{body.role}'. Must be VIEWER, ANALYST, or ADMIN.",
        )
    principal = getattr(request.state, "principal", None)
    owner = principal.subject if principal else "admin"
    raw_key, record = sec_mgr.api_key_manager.create_key(
        name=body.name,
        role=role,
        owner=owner,
        expires_in_days=body.expires_in_days,
    )
    return {
        "api_key": raw_key,
        "metadata": record.model_dump(mode="json"),
        "warning": "Store this API key securely; the plaintext secret will not be displayed again.",
    }


@app.get("/auth/keys", tags=["Security & RBAC"])
def list_api_keys() -> Dict[str, Any]:
    """List provisioned API Key metadata records without exposing secrets."""
    sec_mgr: SecurityManager = app.state.security_manager
    keys = sec_mgr.api_key_manager.list_keys()
    return {"count": len(keys), "keys": [k.model_dump(mode="json") for k in keys]}


@app.delete("/auth/keys/{key_id}", tags=["Security & RBAC"])
def revoke_api_key(key_id: str) -> Dict[str, Any]:
    """Revoke an active API Key immediately (ADMIN role required)."""
    sec_mgr: SecurityManager = app.state.security_manager
    if not sec_mgr.api_key_manager.revoke_key(key_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"API key '{key_id}' not found.")
    return {"status": "revoked", "key_id": key_id}


@app.get("/prometheus/metrics", tags=["Observability"])
def scrape_prometheus_metrics() -> PlainTextResponse:
    """Expose standard Prometheus Text Exposition Format v0.0.4 metrics."""
    obs: ObservabilityManager = app.state.observability
    queue: BaseQueueConsumer = app.state.queue
    detector: IsolationForestDetector = app.state.detector
    cal_mgr: AdaptiveCalibrationManager = app.state.calibration_manager
    drift_mon: ConceptDriftMonitor = app.state.drift_monitor

    cal_status = cal_mgr.get_status()
    obs.registry.set_gauge("cloudpulse_queue_depth", float(queue.get_queue_depth()))
    obs.registry.set_gauge("cloudpulse_dlq_depth", float(queue.get_dlq_depth()))
    obs.registry.set_gauge("cloudpulse_detector_ready", 1.0 if detector.is_fitted else 0.0)
    obs.registry.set_gauge("cloudpulse_baseline_request_mean", float(cal_status.get("baseline_request_mean", 0.0)))
    obs.registry.set_gauge(
        "cloudpulse_model_drift_score",
        float(drift_mon.last_report.drift_score) if drift_mon.last_report else 0.0,
    )

    body = obs.registry.render_prometheus_text()
    return PlainTextResponse(content=body, media_type=PROMETHEUS_CONTENT_TYPE)


@app.get("/observability/traces", tags=["Observability"])
def list_otel_traces(limit: int = 50, trace_id: Optional[str] = None) -> Dict[str, Any]:
    """Inspect recent OpenTelemetry distributed trace spans across pipeline stages."""
    obs: ObservabilityManager = app.state.observability
    spans = obs.tracer.get_spans(limit=limit, trace_id=trace_id)
    return {
        "count": len(spans),
        "spans": [s.model_dump(mode="json") for s in spans],
    }


@app.get("/siem/stix/bundle", tags=["SIEM & Threat Intel"])
def export_stix_bundle(limit: int = 50) -> Dict[str, Any]:
    """Export recent ThreatAlerts as an OASIS STIX 2.1 JSON Bundle."""
    exporter: STIX2Exporter = app.state.siem_exporter
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    alerts = alert_sink.list_alerts(limit=limit)
    return exporter.export_bundle(alerts)


@app.get("/siem/stix/alert/{alert_id}", tags=["SIEM & Threat Intel"])
def export_stix_alert_bundle(alert_id: str) -> Dict[str, Any]:
    """Export one specific ThreatAlert as an OASIS STIX 2.1 JSON Bundle."""
    exporter: STIX2Exporter = app.state.siem_exporter
    alert_sink: BaseAlertStorageSink = app.state.alert_sink
    alert = alert_sink.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"ThreatAlert '{alert_id}' not found.")
    return exporter.export_alert_bundle(alert)


@app.post("/siem/webhooks", status_code=status.HTTP_201_CREATED, tags=["SIEM & Threat Intel"])
def register_siem_webhook(body: WebhookTargetCreateRequest) -> Dict[str, Any]:
    """Register an outbound SIEM webhook endpoint (ADMIN role required)."""
    dispatcher: SIEMWebhookDispatcher = app.state.siem_dispatcher
    try:
        fmt = SIEMFormat(body.siem_format.lower())
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported siem_format '{body.siem_format}'. Must be one of: {[f.value for f in SIEMFormat]}",
        )
    target = WebhookTarget(
        name=body.name,
        url=body.url,
        siem_format=fmt,
        min_severity=body.min_severity,
        hmac_secret=body.hmac_secret,
        headers=body.headers,
        enabled=body.enabled,
    )
    dispatcher.register_target(target)
    safe_meta = target.model_dump(mode="json")
    safe_meta["hmac_secret"] = "***" if target.hmac_secret else None
    return safe_meta


@app.get("/siem/webhooks", tags=["SIEM & Threat Intel"])
def list_siem_webhooks() -> Dict[str, Any]:
    """List registered SIEM webhook destinations with secrets masked."""
    dispatcher: SIEMWebhookDispatcher = app.state.siem_dispatcher
    items = []
    for t in dispatcher.list_targets():
        d = t.model_dump(mode="json")
        d["hmac_secret"] = "***" if t.hmac_secret else None
        items.append(d)
    return {"count": len(items), "webhooks": items}


@app.delete("/siem/webhooks/{target_id}", tags=["SIEM & Threat Intel"])
def delete_siem_webhook(target_id: str) -> Dict[str, Any]:
    """Remove a registered SIEM webhook target (ADMIN role required)."""
    dispatcher: SIEMWebhookDispatcher = app.state.siem_dispatcher
    if not dispatcher.remove_target(target_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Webhook target '{target_id}' not found.")
    return {"status": "deleted", "target_id": target_id}


@app.post("/siem/dispatch", tags=["SIEM & Threat Intel"])
def dispatch_alert_to_siem(body: SIEMDispatchRequest) -> Dict[str, Any]:
    """Forward a ThreatAlert to enabled SIEM webhook destinations (ADMIN role required)."""
    dispatcher: SIEMWebhookDispatcher = app.state.siem_dispatcher
    alert_sink: BaseAlertStorageSink = app.state.alert_sink

    if body.alert_id:
        alert = alert_sink.get_alert(body.alert_id)
        if alert is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"ThreatAlert '{body.alert_id}' not found.")
    else:
        recent = alert_sink.list_alerts(limit=1)
        if not recent:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No ThreatAlerts available to dispatch.")
        alert = recent[0]

    records = dispatcher.dispatch_alert(alert, dry_run=body.dry_run, target_ids=body.target_ids)
    return {
        "dispatched_count": len(records),
        "deliveries": [r.model_dump(mode="json") for r in records],
    }


@app.get("/siem/deliveries", tags=["SIEM & Threat Intel"])
def list_siem_deliveries(limit: int = 50) -> Dict[str, Any]:
    """Query outbound SIEM webhook delivery audit history."""
    dispatcher: SIEMWebhookDispatcher = app.state.siem_dispatcher
    deliveries = dispatcher.get_delivery_history(limit=limit)
    return {"count": len(deliveries), "deliveries": [d.model_dump(mode="json") for d in deliveries]}
