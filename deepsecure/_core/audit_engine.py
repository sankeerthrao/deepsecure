"""Audit engine for tracking and querying agent activity.

Provides structured JSONL audit logging with persistent storage,
filtering, real-time streaming, and summary capabilities.
"""

import json
import logging
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional
from threading import Lock

logger = logging.getLogger(__name__)


class AuditEventType(str, Enum):
    AGENT_CREATED = "agent.created"
    AGENT_DELETED = "agent.deleted"
    AGENT_KEY_ROTATED = "agent.key_rotated"
    CREDENTIAL_ISSUED = "credential.issued"
    CREDENTIAL_VERIFIED = "credential.verified"
    CREDENTIAL_REVOKED = "credential.revoked"
    CREDENTIAL_EXPIRED = "credential.expired"
    SECRET_STORED = "secret.stored"
    SECRET_ACCESSED = "secret.accessed"
    POLICY_APPLIED = "policy.applied"
    POLICY_VIOLATED = "policy.violated"
    SCAN_COMPLETED = "scan.completed"
    AUTH_SUCCESS = "auth.success"
    AUTH_FAILURE = "auth.failure"
    SANDBOX_STARTED = "sandbox.started"
    SANDBOX_COMPLETED = "sandbox.completed"
    SANDBOX_VIOLATION = "sandbox.violation"


class AuditSeverity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class AuditEvent:
    event_id: str
    event_type: str
    severity: str
    timestamp: str
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    identity: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    source: str = "deepsecure-cli"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AuditEvent":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


class AuditStore:
    """Persistent JSONL storage for audit events."""

    def __init__(self, storage_dir: Optional[Path] = None):
        self._storage_dir = storage_dir or Path.home() / ".deepsecure" / "audit"
        self._storage_dir.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()

    @property
    def _current_log_file(self) -> Path:
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return self._storage_dir / f"audit-{date_str}.jsonl"

    def append(self, event: AuditEvent) -> None:
        with self._lock:
            try:
                with open(self._current_log_file, "a") as f:
                    f.write(event.to_json() + "\n")
            except IOError as e:
                logger.error(f"Failed to write audit event: {e}")

    def query(
        self,
        event_type: Optional[str] = None,
        agent_id: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditEvent]:
        events: List[AuditEvent] = []
        log_files = sorted(self._storage_dir.glob("audit-*.jsonl"), reverse=True)
        for log_file in log_files:
            try:
                with open(log_file, "r") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            data = json.loads(line)
                            event = AuditEvent.from_dict(data)
                            if event_type and event.event_type != event_type:
                                continue
                            if agent_id and event.agent_id != agent_id:
                                continue
                            if severity and event.severity != severity:
                                continue
                            events.append(event)
                            if len(events) >= limit:
                                return events
                        except (json.JSONDecodeError, TypeError):
                            continue
            except IOError:
                continue
        return events

    def tail(self, filter_str: Optional[str] = None, max_events: int = 50) -> Generator[AuditEvent, None, None]:
        log_files = sorted(self._storage_dir.glob("audit-*.jsonl"), reverse=True)
        count = 0
        for log_file in log_files:
            if count >= max_events:
                break
            try:
                with open(log_file, "r") as f:
                    lines = f.readlines()
                for line in reversed(lines):
                    if count >= max_events:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        event = AuditEvent.from_dict(data)
                        if filter_str and filter_str.lower() not in event.to_json().lower():
                            continue
                        yield event
                        count += 1
                    except (json.JSONDecodeError, TypeError):
                        continue
            except IOError:
                continue

    def get_event_counts(self, agent_id: Optional[str] = None) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for event in self.query(agent_id=agent_id, limit=10000):
            counts[event.event_type] = counts.get(event.event_type, 0) + 1
        return counts


class AuditEngine:
    def __init__(self, store: Optional[AuditStore] = None):
        self._store = store or AuditStore()

    def record(
        self,
        event_type: AuditEventType,
        severity: AuditSeverity = AuditSeverity.INFO,
        agent_id: Optional[str] = None,
        agent_name: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            event_type=event_type.value,
            severity=severity.value,
            timestamp=datetime.now(timezone.utc).isoformat(),
            agent_id=agent_id,
            agent_name=agent_name,
            identity=agent_id,
            details=details or {},
        )
        self._store.append(event)
        logger.debug(f"Audit: {event.event_type} [{event.severity}]")
        return event

    def query(self, **kwargs) -> List[AuditEvent]:
        return self._store.query(**kwargs)

    def tail(self, **kwargs) -> Generator[AuditEvent, None, None]:
        return self._store.tail(**kwargs)

    def get_event_summary(self, agent_id: Optional[str] = None) -> Dict[str, int]:
        return self._store.get_event_counts(agent_id=agent_id)


audit_engine = AuditEngine()
