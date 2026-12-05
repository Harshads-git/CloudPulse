"""Active Security Orchestration, Automation, and Response (SOAR) Core Engine.

Provides production-grade autonomous and human-in-the-loop incident response:
1. RemediationAction & SOARAuditRecord contracts (Pydantic v2).
2. IdempotencyRegistry preventing duplicate/conflicting remediations within TTL.
3. RollbackRegistry storing reversible state snapshots with 1-click undo.
4. Thread-safe Audit Trail (in-memory + optional durable JSONL persistence).
5. SOARDispatcher translating ThreatAlerts + SHAP playbooks into dispatched actions.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional, Tuple
import uuid

from pydantic import BaseModel, Field

from api.schemas import SeverityLevel, ThreatAlert
from engine.explainability import IncidentResponseRecommender


class RemediationActionType(str, Enum):
    """Supported automated cloud & infrastructure remediation operations."""

    BLOCK_IP_WAF = "BLOCK_IP_WAF"
    RATE_LIMIT_WAF = "RATE_LIMIT_WAF"
    BLOCK_IP_IPTABLES = "BLOCK_IP_IPTABLES"
    ISOLATE_K8S_POD = "ISOLATE_K8S_POD"
    QUARANTINE_IAM_ROLE = "QUARANTINE_IAM_ROLE"
    SCALE_WORKLOAD = "SCALE_WORKLOAD"


class ExecutionStatus(str, Enum):
    """Lifecycle status of a dispatched SOAR remediation action."""

    PENDING_APPROVAL = "PENDING_APPROVAL"
    DRY_RUN_SIMULATED = "DRY_RUN_SIMULATED"
    EXECUTED = "EXECUTED"
    SKIPPED_IDEMPOTENT = "SKIPPED_IDEMPOTENT"
    ROLLED_BACK = "ROLLED_BACK"
    FAILED = "FAILED"


class RemediationAction(BaseModel):
    """Normalized remediation instruction derived from a ThreatAlert & playbook."""

    action_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    alert_id: str
    playbook_id: str
    action_type: RemediationActionType
    target_resource: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    reason: str
    severity: SeverityLevel = SeverityLevel.HIGH
    idempotency_key: str = ""

    def model_post_init(self, __context: Any) -> None:
        if not self.idempotency_key:
            self.idempotency_key = compute_idempotency_key(
                action_type=self.action_type,
                target_resource=self.target_resource,
                parameters=self.parameters,
            )


class AdapterExecutionResult(BaseModel):
    """Outcome returned by a pluggable SOAR remediation adapter."""

    success: bool
    message: str
    rollback_token: Optional[str] = None
    rollback_payload: Dict[str, Any] = Field(default_factory=dict)
    artifacts: Dict[str, Any] = Field(default_factory=dict)


class SOARAuditRecord(BaseModel):
    """Immutable audit log record capturing SOAR dispatch and rollback history."""

    execution_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    action_id: str
    alert_id: str
    playbook_id: str
    action_type: RemediationActionType
    target_resource: str
    idempotency_key: str
    status: ExecutionStatus
    dry_run: bool
    actor: str = "autonomous-soar"
    message: str
    rollback_available: bool = False
    rollback_token: Optional[str] = None
    rolled_back_at: Optional[datetime] = None
    artifacts: Dict[str, Any] = Field(default_factory=dict)


def compute_idempotency_key(
    action_type: RemediationActionType,
    target_resource: str,
    parameters: Optional[Dict[str, Any]] = None,
) -> str:
    """Compute a deterministic SHA-256 idempotency key for an action and target."""
    canonical = json.dumps(
        {
            "action_type": action_type.value,
            "target_resource": target_resource.strip(),
            "parameters": parameters or {},
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


class BaseRemediationAdapter(ABC):
    """Abstract adapter interface for executing and rolling back cloud defenses."""

    adapter_name: str
    supported_actions: Tuple[RemediationActionType, ...]

    @abstractmethod
    def execute(self, action: RemediationAction, dry_run: bool = True) -> AdapterExecutionResult:
        """Execute (or dry-run simulate) the remediation action."""

    @abstractmethod
    def rollback(
        self,
        action: RemediationAction,
        rollback_token: str,
        rollback_payload: Dict[str, Any],
        dry_run: bool = True,
    ) -> AdapterExecutionResult:
        """Revert a previously executed remediation using stored rollback state."""


class InMemorySimulationAdapter(BaseRemediationAdapter):
    """Default zero-dependency adapter simulating all SOAR actions and rollbacks in-memory."""

    adapter_name = "in-memory-soar-simulator"
    supported_actions = tuple(RemediationActionType)

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.active_controls: Dict[str, Dict[str, Any]] = {}

    def execute(self, action: RemediationAction, dry_run: bool = True) -> AdapterExecutionResult:
        token = f"sim-rb-{action.action_id[:8]}"
        control_record = {
            "action_type": action.action_type.value,
            "target": action.target_resource,
            "parameters": action.parameters,
            "applied_at": datetime.now(timezone.utc).isoformat(),
        }
        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Would apply {action.action_type.value} on '{action.target_resource}'.",
                rollback_token=None,
                rollback_payload={},
                artifacts={"mode": "dry_run", "planned_control": control_record},
            )

        with self._lock:
            self.active_controls[token] = control_record

        return AdapterExecutionResult(
            success=True,
            message=f"Applied {action.action_type.value} on '{action.target_resource}'.",
            rollback_token=token,
            rollback_payload={"target": action.target_resource, "action_type": action.action_type.value},
            artifacts={"mode": "live", "control_token": token, "control": control_record},
        )

    def rollback(
        self,
        action: RemediationAction,
        rollback_token: str,
        rollback_payload: Dict[str, Any],
        dry_run: bool = True,
    ) -> AdapterExecutionResult:
        if dry_run:
            return AdapterExecutionResult(
                success=True,
                message=f"[DRY-RUN] Would rollback {action.action_type.value} ({rollback_token}) on '{action.target_resource}'.",
            )

        with self._lock:
            removed = self.active_controls.pop(rollback_token, None)
        return AdapterExecutionResult(
            success=True,
            message=f"Rolled back {action.action_type.value} on '{action.target_resource}' (token={rollback_token}).",
            artifacts={"removed_control": removed},
        )


@dataclass
class _IdempotencyEntry:
    """Internal TTL tracking entry for idempotency locks."""

    key: str
    execution_id: str
    expires_at: datetime


class IdempotencyRegistry:
    """Thread-safe TTL guard preventing duplicate live remediations on identical targets."""

    def __init__(self, default_ttl_seconds: float = 300.0) -> None:
        self.default_ttl_seconds = max(1.0, float(default_ttl_seconds))
        self._entries: Dict[str, _IdempotencyEntry] = {}
        self._lock = threading.RLock()

    def _prune_expired(self, now: datetime) -> None:
        expired = [k for k, v in self._entries.items() if v.expires_at <= now]
        for k in expired:
            del self._entries[k]

    def check_and_acquire(
        self,
        key: str,
        execution_id: str,
        ttl_seconds: Optional[float] = None,
    ) -> Optional[str]:
        """Acquire an idempotency lock.

        Returns None if lock acquired, or existing `execution_id` if already locked.
        """
        now = datetime.now(timezone.utc)
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(1.0, float(ttl_seconds))
        with self._lock:
            self._prune_expired(now)
            existing = self._entries.get(key)
            if existing is not None:
                return existing.execution_id
            self._entries[key] = _IdempotencyEntry(
                key=key,
                execution_id=execution_id,
                expires_at=now + timedelta(seconds=ttl),
            )
            return None

    def release(self, key: str) -> bool:
        """Release an active idempotency lock (e.g. after rollback)."""
        with self._lock:
            return self._entries.pop(key, None) is not None

    def is_locked(self, key: str) -> bool:
        """Return True if an active unexpired lock exists for key."""
        now = datetime.now(timezone.utc)
        with self._lock:
            self._prune_expired(now)
            return key in self._entries


@dataclass
class RollbackEntry:
    """Stored state snapshot enabling reversal of a previously executed SOAR action."""

    execution_id: str
    action: RemediationAction
    adapter_name: str
    rollback_token: str
    rollback_payload: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    rolled_back: bool = False
    rolled_back_at: Optional[datetime] = None


class RollbackRegistry:
    """Thread-safe registry tracking reversible SOAR operations."""

    def __init__(self) -> None:
        self._entries: Dict[str, RollbackEntry] = {}
        self._lock = threading.RLock()

    def register(self, entry: RollbackEntry) -> None:
        with self._lock:
            self._entries[entry.execution_id] = entry

    def get(self, execution_id: str) -> Optional[RollbackEntry]:
        with self._lock:
            return self._entries.get(execution_id)

    def list_reversible(self) -> List[RollbackEntry]:
        """Return all active actions that have not yet been rolled back."""
        with self._lock:
            return [e for e in self._entries.values() if not e.rolled_back]

    def mark_rolled_back(self, execution_id: str) -> Optional[RollbackEntry]:
        with self._lock:
            entry = self._entries.get(execution_id)
            if entry is None:
                return None
            entry.rolled_back = True
            entry.rolled_back_at = datetime.now(timezone.utc)
            return entry


class SOARAuditLog:
    """Append-only audit trail for SOAR dispatches, approvals, and rollbacks."""

    def __init__(self, log_path: Optional[Path] = None) -> None:
        self.log_path = Path(log_path) if log_path else None
        self._records: List[SOARAuditRecord] = []
        self._lock = threading.RLock()
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            if self.log_path.exists():
                self._load_existing()

    def _load_existing(self) -> None:
        if not self.log_path:
            return
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                self._records.append(SOARAuditRecord.model_validate_json(stripped))
            except Exception:
                continue

    def append(self, record: SOARAuditRecord) -> None:
        with self._lock:
            self._records.append(record)
            if self.log_path:
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(record.model_dump_json() + "\n")

    def get_record(self, execution_id: str) -> Optional[SOARAuditRecord]:
        with self._lock:
            for rec in self._records:
                if rec.execution_id == execution_id:
                    return rec
            return None

    def query(
        self,
        limit: int = 50,
        status: Optional[ExecutionStatus] = None,
        alert_id: Optional[str] = None,
    ) -> List[SOARAuditRecord]:
        """Return audit records in reverse chronological order with optional filtering."""
        with self._lock:
            items = list(reversed(self._records))
        if status is not None:
            items = [r for r in items if r.status == status]
        if alert_id is not None:
            items = [r for r in items if r.alert_id == alert_id]
        return items[:limit]


class SOARDispatcher:
    """Central SOAR action orchestrator with idempotency, approval gates, and rollbacks."""

    def __init__(
        self,
        dry_run_default: bool = True,
        require_approval_default: bool = False,
        idempotency_ttl_seconds: float = 300.0,
        audit_log_path: Optional[Path] = None,
        adapters: Optional[List[BaseRemediationAdapter]] = None,
    ) -> None:
        self.dry_run_default = dry_run_default
        self.require_approval_default = require_approval_default
        self.idempotency = IdempotencyRegistry(default_ttl_seconds=idempotency_ttl_seconds)
        self.rollback_registry = RollbackRegistry()
        self.audit_log = SOARAuditLog(log_path=audit_log_path)

        self._adapters: Dict[RemediationActionType, BaseRemediationAdapter] = {}
        self._adapters_by_name: Dict[str, BaseRemediationAdapter] = {}
        self._pending_actions: Dict[str, RemediationAction] = {}
        self._lock = threading.RLock()

        self.register_adapter(InMemorySimulationAdapter())
        for adapter in adapters or []:
            self.register_adapter(adapter)

    def register_adapter(self, adapter: BaseRemediationAdapter) -> None:
        """Register a remediation adapter for all of its supported action types."""
        with self._lock:
            self._adapters_by_name[adapter.adapter_name] = adapter
            for action_type in adapter.supported_actions:
                self._adapters[action_type] = adapter

    def plan_actions_for_alert(
        self,
        alert: ThreatAlert,
        target_cidr: str = "198.51.100.0/24",
        workload_target: str = "cloudpulse-api-deployment",
    ) -> List[RemediationAction]:
        """Translate a ThreatAlert and its matched playbook into structured SOAR actions."""
        playbook = IncidentResponseRecommender.get_playbook(alert.threat_hypothesis)
        hyp_lower = alert.threat_hypothesis.lower()
        actions: List[RemediationAction] = []

        if "ddos" in hyp_lower or "flood" in hyp_lower:
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.RATE_LIMIT_WAF,
                    target_resource="IngressWafAcl",
                    parameters={"rate_limit_5min": 1000, "scope": "REGIONAL"},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.BLOCK_IP_IPTABLES,
                    target_resource=target_cidr,
                    parameters={"port": 443, "protocol": "tcp"},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )
        elif "credential" in hyp_lower or "auth" in hyp_lower:
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.BLOCK_IP_WAF,
                    target_resource=target_cidr,
                    parameters={"ip_set_name": "AbusiveAuthIPs", "scope": "REGIONAL"},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )
        elif "exfiltration" in hyp_lower:
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.QUARANTINE_IAM_ROLE,
                    target_resource="compromised-workload-role",
                    parameters={"policy_arn": "arn:aws:iam::aws:policy/AWSDenyAll"},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.ISOLATE_K8S_POD,
                    target_resource=workload_target,
                    parameters={"namespace": "production", "deny_egress": True},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )
        elif "reconnaissance" in hyp_lower or "probing" in hyp_lower:
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.BLOCK_IP_IPTABLES,
                    target_resource=target_cidr,
                    parameters={"port": 8080, "protocol": "tcp"},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )
        elif "latency" in hyp_lower or "saturation" in hyp_lower:
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.SCALE_WORKLOAD,
                    target_resource=workload_target,
                    parameters={"desired_replicas": 10},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )
        else:
            actions.append(
                RemediationAction(
                    alert_id=alert.alert_id,
                    playbook_id=playbook.playbook_id,
                    action_type=RemediationActionType.ISOLATE_K8S_POD,
                    target_resource=workload_target,
                    parameters={"namespace": "production", "deny_ingress": True},
                    reason=alert.threat_hypothesis,
                    severity=alert.severity,
                )
            )

        return actions

    def dispatch_action(
        self,
        action: RemediationAction,
        dry_run: Optional[bool] = None,
        actor: str = "autonomous-soar",
        require_approval: Optional[bool] = None,
    ) -> SOARAuditRecord:
        """Validate policy/idempotency, execute adapter, and write immutable audit record."""
        effective_dry_run = self.dry_run_default if dry_run is None else dry_run
        needs_approval = self.require_approval_default if require_approval is None else require_approval
        execution_id = str(uuid.uuid4())

        if needs_approval:
            with self._lock:
                self._pending_actions[execution_id] = action
            record = SOARAuditRecord(
                execution_id=execution_id,
                action_id=action.action_id,
                alert_id=action.alert_id,
                playbook_id=action.playbook_id,
                action_type=action.action_type,
                target_resource=action.target_resource,
                idempotency_key=action.idempotency_key,
                status=ExecutionStatus.PENDING_APPROVAL,
                dry_run=effective_dry_run,
                actor=actor,
                message=f"Action queued for human analyst approval ({action.action_type.value} on '{action.target_resource}').",
            )
            self.audit_log.append(record)
            return record

        if not effective_dry_run:
            existing_exec_id = self.idempotency.check_and_acquire(
                key=action.idempotency_key,
                execution_id=execution_id,
            )
            if existing_exec_id is not None:
                record = SOARAuditRecord(
                    execution_id=execution_id,
                    action_id=action.action_id,
                    alert_id=action.alert_id,
                    playbook_id=action.playbook_id,
                    action_type=action.action_type,
                    target_resource=action.target_resource,
                    idempotency_key=action.idempotency_key,
                    status=ExecutionStatus.SKIPPED_IDEMPOTENT,
                    dry_run=False,
                    actor=actor,
                    message=f"Skipped duplicate action; active remediation lock held by execution '{existing_exec_id}'.",
                )
                self.audit_log.append(record)
                return record

        adapter = self._adapters.get(action.action_type)
        if adapter is None:
            if not effective_dry_run:
                self.idempotency.release(action.idempotency_key)
            record = SOARAuditRecord(
                execution_id=execution_id,
                action_id=action.action_id,
                alert_id=action.alert_id,
                playbook_id=action.playbook_id,
                action_type=action.action_type,
                target_resource=action.target_resource,
                idempotency_key=action.idempotency_key,
                status=ExecutionStatus.FAILED,
                dry_run=effective_dry_run,
                actor=actor,
                message=f"No registered adapter supports action type '{action.action_type.value}'.",
            )
            self.audit_log.append(record)
            return record

        try:
            result = adapter.execute(action, dry_run=effective_dry_run)
        except Exception as err:
            if not effective_dry_run:
                self.idempotency.release(action.idempotency_key)
            record = SOARAuditRecord(
                execution_id=execution_id,
                action_id=action.action_id,
                alert_id=action.alert_id,
                playbook_id=action.playbook_id,
                action_type=action.action_type,
                target_resource=action.target_resource,
                idempotency_key=action.idempotency_key,
                status=ExecutionStatus.FAILED,
                dry_run=effective_dry_run,
                actor=actor,
                message=f"Adapter '{adapter.adapter_name}' raised error: {err}",
            )
            self.audit_log.append(record)
            return record

        if not result.success:
            if not effective_dry_run:
                self.idempotency.release(action.idempotency_key)
            status = ExecutionStatus.FAILED
            rb_available = False
        elif effective_dry_run:
            status = ExecutionStatus.DRY_RUN_SIMULATED
            rb_available = False
        else:
            status = ExecutionStatus.EXECUTED
            rb_available = bool(result.rollback_token)
            if rb_available and result.rollback_token:
                self.rollback_registry.register(
                    RollbackEntry(
                        execution_id=execution_id,
                        action=action,
                        adapter_name=adapter.adapter_name,
                        rollback_token=result.rollback_token,
                        rollback_payload=result.rollback_payload,
                    )
                )

        record = SOARAuditRecord(
            execution_id=execution_id,
            action_id=action.action_id,
            alert_id=action.alert_id,
            playbook_id=action.playbook_id,
            action_type=action.action_type,
            target_resource=action.target_resource,
            idempotency_key=action.idempotency_key,
            status=status,
            dry_run=effective_dry_run,
            actor=actor,
            message=result.message,
            rollback_available=rb_available,
            rollback_token=result.rollback_token,
            artifacts=result.artifacts,
        )
        self.audit_log.append(record)
        return record

    def dispatch_alert(
        self,
        alert: ThreatAlert,
        dry_run: Optional[bool] = None,
        actor: str = "autonomous-soar",
        require_approval: Optional[bool] = None,
    ) -> List[SOARAuditRecord]:
        """Plan and dispatch all recommended remediations for a ThreatAlert."""
        planned = self.plan_actions_for_alert(alert)
        return [
            self.dispatch_action(
                action,
                dry_run=dry_run,
                actor=actor,
                require_approval=require_approval,
            )
            for action in planned
        ]

    def list_pending_actions(self) -> Dict[str, RemediationAction]:
        """Return a snapshot of actions currently queued for human analyst approval."""
        with self._lock:
            return dict(self._pending_actions)

    def approve_pending(
        self,
        execution_id: str,
        analyst: str = "soc-analyst",
        dry_run: bool = False,
    ) -> SOARAuditRecord:
        """Approve and execute an action previously held in PENDING_APPROVAL state."""
        with self._lock:
            action = self._pending_actions.pop(execution_id, None)
        if action is None:
            raise KeyError(f"No pending SOAR action found for execution_id '{execution_id}'.")
        return self.dispatch_action(
            action,
            dry_run=dry_run,
            actor=f"analyst:{analyst}",
            require_approval=False,
        )

    def rollback_execution(
        self,
        execution_id: str,
        actor: str = "soc-analyst",
        dry_run: bool = False,
    ) -> SOARAuditRecord:
        """Revert a live remediation using its RollbackRegistry state snapshot."""
        entry = self.rollback_registry.get(execution_id)
        if entry is None:
            raise KeyError(f"No rollback state registered for execution_id '{execution_id}'.")
        if entry.rolled_back:
            raise ValueError(f"Execution '{execution_id}' has already been rolled back.")

        adapter = self._adapters_by_name.get(entry.adapter_name) or self._adapters.get(entry.action.action_type)
        if adapter is None:
            raise RuntimeError(f"Adapter '{entry.adapter_name}' is unavailable for rollback.")

        rb_res = adapter.rollback(
            entry.action,
            rollback_token=entry.rollback_token,
            rollback_payload=entry.rollback_payload,
            dry_run=dry_run,
        )
        if not rb_res.success:
            fail_rec = SOARAuditRecord(
                action_id=entry.action.action_id,
                alert_id=entry.action.alert_id,
                playbook_id=entry.action.playbook_id,
                action_type=entry.action.action_type,
                target_resource=entry.action.target_resource,
                idempotency_key=entry.action.idempotency_key,
                status=ExecutionStatus.FAILED,
                dry_run=dry_run,
                actor=actor,
                message=f"Rollback failed: {rb_res.message}",
                rollback_token=entry.rollback_token,
            )
            self.audit_log.append(fail_rec)
            return fail_rec

        if not dry_run:
            self.rollback_registry.mark_rolled_back(execution_id)
            self.idempotency.release(entry.action.idempotency_key)

        now = datetime.now(timezone.utc)
        rb_record = SOARAuditRecord(
            action_id=entry.action.action_id,
            alert_id=entry.action.alert_id,
            playbook_id=entry.action.playbook_id,
            action_type=entry.action.action_type,
            target_resource=entry.action.target_resource,
            idempotency_key=entry.action.idempotency_key,
            status=ExecutionStatus.DRY_RUN_SIMULATED if dry_run else ExecutionStatus.ROLLED_BACK,
            dry_run=dry_run,
            actor=actor,
            message=rb_res.message,
            rollback_available=dry_run,
            rollback_token=entry.rollback_token,
            rolled_back_at=None if dry_run else now,
            artifacts=rb_res.artifacts,
        )
        self.audit_log.append(rb_record)
        return rb_record
