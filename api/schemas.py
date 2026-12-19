"""Pydantic schemas for the Temporal Anomaly & Threat Detector pipeline.

Defines standardized contracts for:
- Raw cloud telemetry events (CloudTrail / ALB / VPC Flow inspired)
- Temporal rolling window aggregated features
- Threat detection alerts with Explainable AI (SHAP) attributions
- Attack injection commands and ingestion batches
"""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field, field_validator
import uuid


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class UserAgentCategory(str, Enum):
    BROWSER = "BROWSER"
    CLI_SDK = "CLI_SDK"
    AUTOMATED_BOT = "AUTOMATED_BOT"
    MOBILE_APP = "MOBILE_APP"
    UNKNOWN = "UNKNOWN"


class AttackType(str, Enum):
    BASELINE_NORMAL = "BASELINE_NORMAL"
    DDOS_HTTP_FLOOD = "DDOS_HTTP_FLOOD"
    CREDENTIAL_STUFFING = "CREDENTIAL_STUFFING"
    OFF_HOUR_PROBING = "OFF_HOUR_PROBING"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"


class BurstMode(str, Enum):
    CONSTANT = "CONSTANT"
    SUDDEN_SPIKE = "SUDDEN_SPIKE"
    GRADUAL_RAMP = "GRADUAL_RAMP"
    PERIODIC_PULSES = "PERIODIC_PULSES"


class DetectorTier(str, Enum):
    TIER1_STATISTICAL_ZSCORE = "TIER1_STATISTICAL_ZSCORE"
    TIER1_STATISTICAL_EWMA = "TIER1_STATISTICAL_EWMA"
    TIER2_UNSUPERVISED_IFOREST = "TIER2_UNSUPERVISED_IFOREST"
    HYBRID_ENSEMBLE = "HYBRID_ENSEMBLE"


class SeverityLevel(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class CloudTelemetryLog(BaseModel):
    """Normalized cloud workload access & telemetry event record."""

    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Globally unique identifier for the event",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the event occurred",
    )
    source_ip: str = Field(
        ...,
        examples=["198.51.100.45", "10.0.4.12"],
        description="Originating IP address of the request",
    )
    user_identity: str = Field(
        ...,
        examples=["arn:aws:iam::123456789012:user/alice", "service-role/worker-svc"],
        description="IAM identity, API client, or token subject",
    )
    service_name: str = Field(
        default="cloud-ingress-api",
        description="Target microservice or cloud resource name",
    )
    endpoint: str = Field(
        ...,
        examples=["/api/v1/auth/login", "/api/v1/data/export", "/admin/debug"],
        description="API path or resource method accessed",
    )
    http_method: HttpMethod = Field(
        default=HttpMethod.GET,
        description="HTTP method used in the request",
    )
    status_code: int = Field(
        default=200,
        ge=100,
        le=599,
        description="HTTP response status code",
    )
    request_bytes: int = Field(
        default=512,
        ge=0,
        description="Size of incoming payload in bytes",
    )
    response_bytes: int = Field(
        default=2048,
        ge=0,
        description="Size of response payload in bytes",
    )
    duration_ms: float = Field(
        default=45.0,
        ge=0.0,
        description="Server processing latency in milliseconds",
    )
    geo_country: str = Field(
        default="US",
        description="ISO 2-letter country code resolved from IP",
    )
    user_agent_category: UserAgentCategory = Field(
        default=UserAgentCategory.BROWSER,
        description="Categorized client user agent",
    )
    error_code: Optional[str] = Field(
        default=None,
        description="Cloud or application error code (e.g. AccessDenied, RateLimited)",
    )
    is_synthetic_attack: bool = Field(
        default=False,
        description="Flag indicating if record was synthetically injected (for ground-truth eval)",
    )
    attack_label: Optional[AttackType] = Field(
        default=None,
        description="Specific injected attack type for verification benchmarks",
    )

    @field_validator("timestamp", mode="before")
    @classmethod
    def parse_timestamp(cls, value):
        if isinstance(value, str):
            # Parse ISO string
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value


class WindowAggregate(BaseModel):
    """Aggregated temporal feature vector across a discrete rolling/tumbling window."""

    window_id: str = Field(
        default_factory=lambda: str(uuid.uuid4())[:8],
        description="Short identifier for the temporal window",
    )
    window_start: datetime = Field(..., description="UTC start time of the window")
    window_end: datetime = Field(..., description="UTC end time of the window")
    duration_seconds: float = Field(..., description="Window duration in seconds")

    # Volumetric and rate metrics
    request_count: int = Field(..., ge=0, description="Total requests within window")
    request_rate_per_sec: float = Field(..., ge=0.0, description="Requests per second")
    error_count_4xx: int = Field(..., ge=0, description="Count of 4xx client errors")
    error_count_5xx: int = Field(..., ge=0, description="Count of 5xx server errors")
    error_rate_4xx: float = Field(..., ge=0.0, le=1.0, description="Ratio of 4xx responses")
    error_rate_5xx: float = Field(..., ge=0.0, le=1.0, description="Ratio of 5xx responses")

    # Latency metrics
    mean_duration_ms: float = Field(..., ge=0.0, description="Mean response latency (ms)")
    p95_duration_ms: float = Field(..., ge=0.0, description="95th percentile latency (ms)")

    # Cardinality & Identity metrics
    unique_source_ips: int = Field(..., ge=0, description="Distinct source IP addresses")
    unique_users: int = Field(..., ge=0, description="Distinct authenticated users")

    # Byte throughput
    total_request_bytes: int = Field(..., ge=0, description="Sum of request payload bytes")
    total_response_bytes: int = Field(..., ge=0, description="Sum of response payload bytes")
    mean_response_bytes: float = Field(..., ge=0.0, description="Mean bytes per response")

    # Contextual behavioral signals
    auth_failure_count: int = Field(
        ..., ge=0, description="Count of 401/403 authorization failures"
    )
    off_hour_ratio: float = Field(
        ..., ge=0.0, le=1.0, description="Proportion of events during off-hours (00:00-06:00)"
    )
    bot_agent_ratio: float = Field(
        ..., ge=0.0, le=1.0, description="Ratio of automated bot user-agents"
    )

    def to_feature_vector(self) -> Dict[str, float]:
        """Convert into canonical numeric feature map for ML / Statistical engines."""
        return {
            "request_count": float(self.request_count),
            "request_rate_per_sec": float(self.request_rate_per_sec),
            "error_rate_4xx": float(self.error_rate_4xx),
            "error_rate_5xx": float(self.error_rate_5xx),
            "mean_duration_ms": float(self.mean_duration_ms),
            "p95_duration_ms": float(self.p95_duration_ms),
            "unique_source_ips": float(self.unique_source_ips),
            "unique_users": float(self.unique_users),
            "total_response_bytes": float(self.total_response_bytes),
            "mean_response_bytes": float(self.mean_response_bytes),
            "auth_failure_count": float(self.auth_failure_count),
            "off_hour_ratio": float(self.off_hour_ratio),
            "bot_agent_ratio": float(self.bot_agent_ratio),
        }


class FeatureAttribution(BaseModel):
    """Explainable AI (SHAP) feature contribution breakdown."""

    feature_name: str = Field(..., description="Name of the evaluated metric")
    observed_value: float = Field(..., description="Actual observed metric value in this window")
    baseline_expected: float = Field(..., description="Baseline expected value from historical distribution")
    shap_value: float = Field(
        ...,
        description="Signed SHAP attribution (positive values push towards anomaly classification)",
    )
    importance_rank: int = Field(..., ge=1, description="Rank ordered by absolute importance")


class ThreatAlert(BaseModel):
    """Dual-tier detection alert record accompanied by explainable AI reasoning."""

    alert_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique alert identifier",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC time alert was triggered",
    )
    window_id: str = Field(..., description="Correlated temporal window ID")
    detector_tier: DetectorTier = Field(
        ..., description="Which detection tier or ensemble flagged the incident"
    )
    severity: SeverityLevel = Field(..., description="Computed incident triage severity")
    confidence_score: float = Field(
        ..., ge=0.0, le=1.0, description="Confidence in anomaly assessment"
    )
    anomaly_score: float = Field(
        ..., description="Raw algorithmic anomaly score (Z-score deviation or negative IF score)"
    )
    decision_threshold: float = Field(
        ..., description="Threshold exceeded to trigger detection"
    )

    # Explainability & Semantic Reasoning
    top_contributions: List[FeatureAttribution] = Field(
        default_factory=list,
        description="Rank-ordered SHAP feature importance attributions",
    )
    threat_hypothesis: str = Field(
        ...,
        examples=[
            "High Volumetric HTTP Flood (DDoS)",
            "Distributed Credential Stuffing Campaign",
            "Off-Hours Reconnaissance Probing",
            "Privileged Exfiltration Surge",
        ],
        description="Inferred attack category based on feature attribution dominance",
    )
    explanation_narrative: str = Field(
        ...,
        description="Human-readable plain English justification for faculty & SOC analysts",
    )
    recommended_mitigation: str = Field(
        ...,
        description="Actionable cloud incident response playbook suggestion",
    )
    raw_window_metrics: WindowAggregate = Field(
        ...,
        description="Underlying raw window metric snapshot for drill-down investigation",
    )


class AttackInjectionConfig(BaseModel):
    """Payload to instruct synthetic telemetry generator to inject attack patterns."""

    attack_type: AttackType = Field(
        default=AttackType.DDOS_HTTP_FLOOD,
        description="Type of threat pattern to inject",
    )
    record_count: int = Field(
        default=200, ge=1, le=5000, description="Number of synthetic attack events to inject"
    )
    intensity_multiplier: float = Field(
        default=3.5,
        ge=1.0,
        le=50.0,
        description="Volume/anomaly magnitude amplification factor",
    )
    burst_mode: BurstMode = Field(
        default=BurstMode.CONSTANT,
        description="Temporal shape profile of the injected volume (CONSTANT, SUDDEN_SPIKE, GRADUAL_RAMP, PERIODIC_PULSES)",
    )
    jitter_pct: float = Field(
        default=0.15,
        ge=0.0,
        le=0.9,
        description="Random stochastic noise jitter percentage applied to intervals",
    )
    target_endpoint: Optional[str] = Field(
        default=None,
        description="Specific target API endpoint override (e.g. /api/v1/auth/login)",
    )


class IngestionBatch(BaseModel):
    """Batch container for bulk telemetry transmission."""

    batch_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: str = Field(default="synthetic-telemetry-engine")
    events: List[CloudTelemetryLog] = Field(..., min_length=1)


class PipelineMetrics(BaseModel):
    """Real-time pipeline monitoring statistics."""

    total_events_ingested: int
    total_windows_processed: int
    total_alerts_emitted: int
    tier1_zscore_alerts: int
    tier2_iforest_alerts: int
    hybrid_alerts: int
    mean_pipeline_latency_ms: float
    last_processed_timestamp: Optional[datetime] = None


class IngestResponse(BaseModel):
    """Response returned upon ingesting a single telemetry event."""

    status: str = Field(default="accepted")
    event_id: str
    queue_message_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class BatchIngestResponse(BaseModel):
    """Response returned upon ingesting a telemetry batch."""

    status: str = Field(default="accepted")
    batch_id: str
    accepted_count: int
    queue_message_ids: List[str] = Field(default_factory=list)


class DetectionRequest(BaseModel):
    """Request payload for on-demand temporal anomaly detection."""

    window: Optional[WindowAggregate] = None
    events: Optional[List[CloudTelemetryLog]] = None


class DetectionResponse(BaseModel):
    """Response returned by on-demand detection endpoint."""

    is_anomaly: bool
    window_id: str
    alert: Optional[ThreatAlert] = None
    detector_tier: Optional[DetectorTier] = None
    anomaly_score: float = 0.0
    message: str


class HealthResponse(BaseModel):
    """Liveness and readiness probe response."""

    status: str = Field(default="healthy")
    version: str = Field(default="2.0.0")
    uptime_seconds: float
    detector_ready: bool
    queue_depth: int
    dlq_depth: int
    alert_count: int


class AttackInjectionResponse(BaseModel):
    """Response returned after injecting synthetic attack events."""

    status: str = Field(default="injected")
    attack_type: AttackType
    injected_count: int
    queue_message_ids: List[str] = Field(default_factory=list)


class RawLogIngestRequest(BaseModel):
    """Request payload for ingesting raw enterprise cloud logs (VPC Flow, ALB, CloudTrail)."""

    payload: Union[str, Dict[str, Any], List[Union[str, Dict[str, Any]]]] = Field(
        ...,
        description="Raw log text, JSON/JSONL string, CloudTrail Records object, or list of raw log records",
    )
    log_format: str = Field(
        default="auto",
        description="Target parser format: 'auto', 'vpc_flow_v2', 'vpc_flow_v5', 'alb_access', 'cloudtrail', or 'cloudpulse_json'",
    )
    enqueue: bool = Field(
        default=True,
        description="Whether to dispatch normalized events into the active ingestion queue",
    )


class RawLogIngestResponse(BaseModel):
    """Response summarizing normalized records parsed from raw cloud logs."""

    status: str = Field(default="accepted")
    detected_format: str
    parsed_count: int
    skipped_count: int
    error_count: int
    errors: List[str] = Field(default_factory=list)
    queue_message_ids: List[str] = Field(default_factory=list)
    format_breakdown: Dict[str, int] = Field(default_factory=dict)


class SOARDispatchRequest(BaseModel):
    """Request payload to plan and dispatch SOAR remediation actions."""

    alert_id: Optional[str] = Field(
        default=None,
        description="Existing ThreatAlert ID to remediate; if omitted, uses threat_hypothesis",
    )
    threat_hypothesis: Optional[str] = Field(
        default=None,
        description="Explicit threat hypothesis when dispatching without an existing alert_id",
    )
    target_cidr: str = Field(
        default="198.51.100.0/24",
        description="Target IP or CIDR block for WAF/firewall containment",
    )
    workload_target: str = Field(
        default="cloudpulse-api-deployment",
        description="Target Kubernetes deployment/workload name",
    )
    dry_run: bool = Field(
        default=True,
        description="Simulate controls without mutating cloud/firewall state",
    )
    require_approval: bool = Field(
        default=False,
        description="Queue actions for analyst approval before execution",
    )
    actor: str = Field(default="soc-analyst")


class SOARActionDecisionRequest(BaseModel):
    """Payload for approving or rolling back a SOAR execution record."""

    analyst: str = Field(default="soc-analyst")
    dry_run: bool = Field(default=False)


class MLOpsWindowBatchRequest(BaseModel):
    """Batch of temporal windows submitted for drift observation or online recalibration."""

    windows: List[WindowAggregate] = Field(..., min_length=1)
    trigger_reason: str = Field(default="Manual API recalibration")
    target_fpr: Optional[float] = Field(default=None, ge=0.001, le=0.25)
    bypass_poison_filter: bool = Field(default=False)


class TokenRequest(BaseModel):
    """Login credentials payload for JWT Bearer issuance."""

    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class TokenResponse(BaseModel):
    """OAuth2-style Bearer JWT issuance response."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    role: str


class APIKeyCreateRequest(BaseModel):
    """Payload to mint a new role-scoped API key."""

    name: str = Field(..., min_length=1, max_length=64)
    role: str = Field(default="ANALYST")
    expires_in_days: Optional[int] = Field(default=90, ge=1, le=365)


class WebhookTargetCreateRequest(BaseModel):
    """Payload to register an outbound SIEM webhook endpoint."""

    name: str = Field(..., min_length=1, max_length=80)
    url: str = Field(..., min_length=8)
    siem_format: str = Field(default="generic_json")
    min_severity: SeverityLevel = Field(default=SeverityLevel.MEDIUM)
    hmac_secret: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    enabled: bool = True


class SIEMDispatchRequest(BaseModel):
    """Payload to dispatch an alert to registered SIEM webhook destinations."""

    alert_id: Optional[str] = None
    dry_run: bool = False
    target_ids: Optional[List[str]] = None
