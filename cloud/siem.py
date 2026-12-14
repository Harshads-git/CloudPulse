"""OASIS STIX 2.1 Threat Intelligence Exporter & Enterprise SIEM Webhook Dispatcher.

Provides:
1. STIX2Exporter: Converts CloudPulse ThreatAlerts, SHAP feature attributions, and
   MITRE ATT&CK assessments into OASIS STIX 2.1 JSON Bundles (`identity`,
   `attack-pattern`, `indicator`, `incident`, and `relationship` SDO/SRO objects).
2. SIEMWebhookDispatcher: Configurable, HMAC-SHA256-signed webhook forwarder
   formatting alerts into Generic JSON, Splunk HEC, Elastic ECS v8, or STIX 2.1
   with severity gating, retries, dry-run mode, and delivery audit logs.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from enum import Enum
import hashlib
import hmac
import json
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Sequence
import uuid

from pydantic import BaseModel, Field
import requests

from api.schemas import SeverityLevel, ThreatAlert
from engine.mitre import MITREAssessment, MITREAttackMapper, MITRETechnique


STIX_SPEC_VERSION = "2.1"
_CLOUDPULSE_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

_SEVERITY_RANK: Dict[SeverityLevel, int] = {
    SeverityLevel.INFO: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


def _deterministic_stix_id(stix_type: str, seed_key: str) -> str:
    """Generate a reproducible STIX 2.1 identifier `<type>--<uuidv5>`."""
    uid = uuid.uuid5(_CLOUDPULSE_NAMESPACE, f"{stix_type}:{seed_key}")
    return f"{stix_type}--{uid}"


def _stix_timestamp(dt: Optional[datetime] = None) -> str:
    target = dt or datetime.now(timezone.utc)
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    return target.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class STIX2Exporter:
    """Exports CloudPulse ThreatAlerts + MITRE mappings as OASIS STIX 2.1 Bundles."""

    def __init__(self, mitre_mapper: Optional[MITREAttackMapper] = None) -> None:
        self.mitre_mapper = mitre_mapper or MITREAttackMapper()
        self.producer_identity_id = _deterministic_stix_id("identity", "cloudpulse-threat-detector")

    def _build_producer_identity(self, created: str) -> Dict[str, Any]:
        return {
            "type": "identity",
            "spec_version": STIX_SPEC_VERSION,
            "id": self.producer_identity_id,
            "created": created,
            "modified": created,
            "name": "CloudPulse Threat Detector",
            "description": "Dual-tier temporal anomaly detector with SHAP XAI & MITRE ATT&CK attribution.",
            "identity_class": "system",
            "sectors": ["technology"],
        }

    def _build_attack_pattern(self, tech: MITRETechnique, created: str) -> Dict[str, Any]:
        return {
            "type": "attack-pattern",
            "spec_version": STIX_SPEC_VERSION,
            "id": _deterministic_stix_id("attack-pattern", tech.technique_id),
            "created": created,
            "modified": created,
            "name": f"{tech.technique_id}: {tech.name}",
            "description": tech.description,
            "kill_chain_phases": [
                {
                    "kill_chain_name": "mitre-attack",
                    "phase_name": tech.tactic_name.lower().replace(" ", "-"),
                }
            ],
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": tech.technique_id,
                    "url": tech.reference_url,
                }
            ],
        }

    @staticmethod
    def _build_stix_pattern(alert: ThreatAlert) -> str:
        """Compile a STIX 2.1 observation pattern from SHAP drivers and window metrics."""
        clauses: List[str] = []
        win = alert.raw_window_metrics
        for attr in alert.top_contributions[:2]:
            clauses.append(f"x-cloudpulse-telemetry:{attr.feature_name} >= {round(attr.observed_value, 2)}")
        if not clauses:
            clauses.append(f"x-cloudpulse-telemetry:request_count >= {win.request_count}")
        return "[" + " AND ".join(clauses) + "]"

    def _build_indicator(self, alert: ThreatAlert, created: str) -> Dict[str, Any]:
        top_shap = [a.model_dump(mode="json") for a in alert.top_contributions]
        return {
            "type": "indicator",
            "spec_version": STIX_SPEC_VERSION,
            "id": _deterministic_stix_id("indicator", alert.alert_id),
            "created_by_ref": self.producer_identity_id,
            "created": created,
            "modified": created,
            "name": f"CloudPulse Anomaly Indicator: {alert.threat_hypothesis}",
            "description": alert.explanation_narrative,
            "indicator_types": ["anomalous-activity", "malicious-activity"],
            "pattern": self._build_stix_pattern(alert),
            "pattern_type": "stix",
            "pattern_version": STIX_SPEC_VERSION,
            "valid_from": created,
            "confidence": int(round(alert.confidence_score * 100)),
            "labels": [f"severity:{alert.severity.value}", f"tier:{alert.detector_tier.value}"],
            "x_cloudpulse_shap_attributions": top_shap,
        }

    def _build_incident(self, alert: ThreatAlert, assessment: MITREAssessment, created: str) -> Dict[str, Any]:
        return {
            "type": "incident",
            "spec_version": STIX_SPEC_VERSION,
            "id": _deterministic_stix_id("incident", alert.alert_id),
            "created_by_ref": self.producer_identity_id,
            "created": created,
            "modified": created,
            "name": f"[{alert.severity.value}] {alert.threat_hypothesis}",
            "description": (
                f"{alert.explanation_narrative} "
                f"Recommended Mitigation: {alert.recommended_mitigation}"
            ),
            "labels": [f"mitre:{tid}" for tid in assessment.all_technique_ids],
            "x_cloudpulse_alert_id": alert.alert_id,
            "x_cloudpulse_severity": alert.severity.value,
            "x_cloudpulse_anomaly_score": alert.anomaly_score,
            "x_cloudpulse_mitigation": alert.recommended_mitigation,
        }

    @staticmethod
    def _build_relationship(
        source_ref: str,
        relationship_type: str,
        target_ref: str,
        created: str,
    ) -> Dict[str, Any]:
        return {
            "type": "relationship",
            "spec_version": STIX_SPEC_VERSION,
            "id": _deterministic_stix_id("relationship", f"{source_ref}:{relationship_type}:{target_ref}"),
            "created": created,
            "modified": created,
            "relationship_type": relationship_type,
            "source_ref": source_ref,
            "target_ref": target_ref,
        }

    def export_alert_bundle(self, alert: ThreatAlert) -> Dict[str, Any]:
        """Export one ThreatAlert as a self-contained OASIS STIX 2.1 Bundle."""
        return self.export_bundle([alert])

    def export_bundle(self, alerts: Sequence[ThreatAlert]) -> Dict[str, Any]:
        """Export a sequence of ThreatAlerts into a deduplicated OASIS STIX 2.1 Bundle."""
        now_ts = _stix_timestamp()
        objects_by_id: Dict[str, Dict[str, Any]] = {}

        identity_obj = self._build_producer_identity(created=now_ts)
        objects_by_id[identity_obj["id"]] = identity_obj

        for alert in alerts:
            created = _stix_timestamp(alert.timestamp)
            assessment = self.mitre_mapper.map_alert(alert)

            indicator_obj = self._build_indicator(alert, created=created)
            incident_obj = self._build_incident(alert, assessment=assessment, created=created)
            objects_by_id[indicator_obj["id"]] = indicator_obj
            objects_by_id[incident_obj["id"]] = incident_obj

            rel_inc_ind = self._build_relationship(
                incident_obj["id"], "based-on", indicator_obj["id"], created=created
            )
            objects_by_id[rel_inc_ind["id"]] = rel_inc_ind

            matches = [assessment.primary_technique] + assessment.secondary_techniques
            for match in matches:
                ap_obj = self._build_attack_pattern(match.technique, created=created)
                objects_by_id[ap_obj["id"]] = ap_obj

                rel_ind_ap = self._build_relationship(
                    indicator_obj["id"], "indicates", ap_obj["id"], created=created
                )
                rel_inc_ap = self._build_relationship(
                    incident_obj["id"], "uses", ap_obj["id"], created=created
                )
                objects_by_id[rel_ind_ap["id"]] = rel_ind_ap
                objects_by_id[rel_inc_ap["id"]] = rel_inc_ap

        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "spec_version": STIX_SPEC_VERSION,
            "objects": list(objects_by_id.values()),
        }


class SIEMFormat(str, Enum):
    """Supported outbound SIEM payload formats."""

    GENERIC_JSON = "generic_json"
    SPLUNK_HEC = "splunk_hec"
    ELASTIC_ECS = "elastic_ecs"
    STIX_BUNDLE = "stix_bundle"


class WebhookTarget(BaseModel):
    """Registered SIEM webhook integration destination."""

    target_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    name: str
    url: str
    siem_format: SIEMFormat = SIEMFormat.GENERIC_JSON
    min_severity: SeverityLevel = SeverityLevel.MEDIUM
    hmac_secret: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class WebhookDeliveryRecord(BaseModel):
    """Audit record capturing outbound SIEM webhook dispatch outcome."""

    delivery_id: str = Field(default_factory=lambda: str(uuid.uuid4())[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    target_id: str
    target_name: str
    alert_id: str
    siem_format: SIEMFormat
    status: str  # "delivered", "dry_run", "skipped_severity", "failed"
    http_status: Optional[int] = None
    attempts: int = 0
    signature_header: Optional[str] = None
    message: str = ""


class SIEMWebhookDispatcher:
    """Configurable, HMAC-signed SIEM webhook dispatcher with retry and audit trail."""

    def __init__(
        self,
        stix_exporter: Optional[STIX2Exporter] = None,
        timeout_sec: float = 3.0,
        max_retries: int = 2,
    ) -> None:
        self.stix_exporter = stix_exporter or STIX2Exporter()
        self.mitre_mapper = self.stix_exporter.mitre_mapper
        self.timeout_sec = max(0.5, float(timeout_sec))
        self.max_retries = max(0, int(max_retries))

        self._targets: Dict[str, WebhookTarget] = {}
        self._deliveries: Deque[WebhookDeliveryRecord] = deque(maxlen=500)
        self._lock = threading.RLock()

    def register_target(self, target: WebhookTarget) -> WebhookTarget:
        """Register or update an outbound SIEM webhook target."""
        with self._lock:
            self._targets[target.target_id] = target
        return target

    def remove_target(self, target_id: str) -> bool:
        with self._lock:
            return self._targets.pop(target_id, None) is not None

    def list_targets(self) -> List[WebhookTarget]:
        with self._lock:
            return [t.model_copy() for t in self._targets.values()]

    def get_delivery_history(self, limit: int = 50) -> List[WebhookDeliveryRecord]:
        with self._lock:
            return list(reversed(self._deliveries))[:limit]

    def format_payload(self, alert: ThreatAlert, siem_format: SIEMFormat) -> Dict[str, Any]:
        """Transform a ThreatAlert into the target SIEM's native ingestion schema."""
        assessment = self.mitre_mapper.map_alert(alert)
        if siem_format == SIEMFormat.STIX_BUNDLE:
            return self.stix_exporter.export_alert_bundle(alert)

        if siem_format == SIEMFormat.SPLUNK_HEC:
            return {
                "time": round(alert.timestamp.timestamp(), 3),
                "host": "cloudpulse-detector",
                "source": "cloudpulse:xai",
                "sourcetype": "cloudpulse:threat_alert",
                "event": {
                    **alert.model_dump(mode="json"),
                    "mitre_techniques": assessment.all_technique_ids,
                    "mitre_tactics": assessment.tactics_involved,
                },
            }

        if siem_format == SIEMFormat.ELASTIC_ECS:
            primary_tech = assessment.primary_technique.technique
            return {
                "@timestamp": _stix_timestamp(alert.timestamp),
                "ecs": {"version": "8.11.0"},
                "event": {
                    "kind": "alert",
                    "category": ["intrusion_detection", "network"],
                    "severity": _SEVERITY_RANK[alert.severity],
                    "id": alert.alert_id,
                    "reason": alert.threat_hypothesis,
                },
                "threat": {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": primary_tech.tactic_id, "name": primary_tech.tactic_name},
                    "technique": {"id": primary_tech.technique_id, "name": primary_tech.name},
                },
                "cloudpulse": {
                    "detector_tier": alert.detector_tier.value,
                    "confidence_score": alert.confidence_score,
                    "anomaly_score": alert.anomaly_score,
                    "explanation_narrative": alert.explanation_narrative,
                    "recommended_mitigation": alert.recommended_mitigation,
                    "top_contributions": [a.model_dump(mode="json") for a in alert.top_contributions],
                },
            }

        # Default: GENERIC_JSON
        return {
            "source": "cloudpulse",
            "alert": alert.model_dump(mode="json"),
            "mitre": {
                "primary_technique": assessment.primary_technique.technique.technique_id,
                "all_techniques": assessment.all_technique_ids,
                "tactics": assessment.tactics_involved,
            },
        }

    @staticmethod
    def compute_hmac_signature(body_bytes: bytes, secret: str) -> str:
        """Sign webhook payload bytes with `sha256=<hex>` for receiving SIEM verification."""
        digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
        return f"sha256={digest}"

    def dispatch_alert(
        self,
        alert: ThreatAlert,
        dry_run: bool = False,
        target_ids: Optional[Sequence[str]] = None,
    ) -> List[WebhookDeliveryRecord]:
        """Send formatted alert payload to enabled matching SIEM webhook targets."""
        with self._lock:
            targets = [t for t in self._targets.values() if t.enabled]
            if target_ids is not None:
                id_set = set(target_ids)
                targets = [t for t in targets if t.target_id in id_set]

        records: List[WebhookDeliveryRecord] = []
        alert_rank = _SEVERITY_RANK[alert.severity]

        for target in targets:
            if alert_rank < _SEVERITY_RANK[target.min_severity]:
                rec = WebhookDeliveryRecord(
                    target_id=target.target_id,
                    target_name=target.name,
                    alert_id=alert.alert_id,
                    siem_format=target.siem_format,
                    status="skipped_severity",
                    message=f"Alert severity {alert.severity.value} below threshold {target.min_severity.value}.",
                )
                with self._lock:
                    self._deliveries.append(rec)
                records.append(rec)
                continue

            payload = self.format_payload(alert, target.siem_format)
            body_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
            sig_header = (
                self.compute_hmac_signature(body_bytes, target.hmac_secret)
                if target.hmac_secret
                else None
            )

            if dry_run:
                rec = WebhookDeliveryRecord(
                    target_id=target.target_id,
                    target_name=target.name,
                    alert_id=alert.alert_id,
                    siem_format=target.siem_format,
                    status="dry_run",
                    signature_header=sig_header,
                    message=f"[DRY-RUN] Formatted {target.siem_format.value} payload ({len(body_bytes)} bytes) for '{target.url}'.",
                )
                with self._lock:
                    self._deliveries.append(rec)
                records.append(rec)
                continue

            headers = {
                "Content-Type": "application/json",
                "User-Agent": "CloudPulse-SIEM-Dispatcher/2.0",
                "X-CloudPulse-Event": "threat_alert",
                **target.headers,
            }
            if sig_header:
                headers["X-CloudPulse-Signature"] = sig_header

            rec = self._deliver_with_retries(target, alert, body_bytes, headers, sig_header)
            with self._lock:
                self._deliveries.append(rec)
            records.append(rec)

        return records

    def _deliver_with_retries(
        self,
        target: WebhookTarget,
        alert: ThreatAlert,
        body_bytes: bytes,
        headers: Dict[str, str],
        sig_header: Optional[str],
    ) -> WebhookDeliveryRecord:
        last_err = ""
        last_status: Optional[int] = None
        attempts = 0

        for attempt in range(self.max_retries + 1):
            attempts += 1
            try:
                resp = requests.post(
                    target.url,
                    data=body_bytes,
                    headers=headers,
                    timeout=self.timeout_sec,
                )
                last_status = resp.status_code
                if 200 <= resp.status_code < 300:
                    return WebhookDeliveryRecord(
                        target_id=target.target_id,
                        target_name=target.name,
                        alert_id=alert.alert_id,
                        siem_format=target.siem_format,
                        status="delivered",
                        http_status=resp.status_code,
                        attempts=attempts,
                        signature_header=sig_header,
                        message=f"Delivered to '{target.name}' (HTTP {resp.status_code}).",
                    )
                last_err = f"HTTP {resp.status_code}: {resp.text[:160]}"
            except Exception as err:
                last_err = str(err)

            if attempt < self.max_retries:
                time.sleep(0.05 * (2**attempt))

        return WebhookDeliveryRecord(
            target_id=target.target_id,
            target_name=target.name,
            alert_id=alert.alert_id,
            siem_format=target.siem_format,
            status="failed",
            http_status=last_status,
            attempts=attempts,
            signature_header=sig_header,
            message=f"Delivery failed after {attempts} attempts: {last_err}",
        )
