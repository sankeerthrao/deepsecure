"""Risk scoring engine for AI agent behavior analysis.

Computes dynamic risk scores based on agent behavior patterns,
credential usage, policy violations, and temporal analysis.
"""

import logging
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from .audit_engine import audit_engine, AuditEventType

logger = logging.getLogger(__name__)


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class RiskFactor:
    name: str
    description: str
    score: float  # 0.0 - 1.0
    weight: float
    category: str
    evidence: List[str] = field(default_factory=list)

    def weighted_score(self) -> float:
        return self.score * self.weight


@dataclass
class RiskAssessment:
    target_id: str
    target_type: str
    overall_score: float
    risk_level: str
    factors: List[RiskFactor] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    assessed_at: str = ""

    def __post_init__(self):
        if not self.assessed_at:
            self.assessed_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _classify(score: float) -> RiskLevel:
    if score >= 0.8:
        return RiskLevel.CRITICAL
    if score >= 0.6:
        return RiskLevel.HIGH
    if score >= 0.3:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


class RiskEngine:
    WEIGHTS = {
        "credential_usage": 0.25,
        "policy_violations": 0.30,
        "access_patterns": 0.20,
        "key_hygiene": 0.15,
        "authentication": 0.10,
    }

    def __init__(self):
        self._audit = audit_engine

    def score_agent(self, agent_id: str) -> RiskAssessment:
        factors = [
            self._assess_credential_usage(agent_id),
            self._assess_policy_violations(agent_id),
            self._assess_access_patterns(agent_id),
            self._assess_key_hygiene(agent_id),
            self._assess_authentication(agent_id),
        ]
        total_w = sum(f.weighted_score() for f in factors)
        total_d = sum(f.weight for f in factors)
        overall = min(1.0, max(0.0, total_w / total_d if total_d else 0.0))
        level = _classify(overall)
        recs = self._recommendations(factors, level)
        return RiskAssessment(
            target_id=agent_id, target_type="agent",
            overall_score=round(overall, 3), risk_level=level.value,
            factors=factors, recommendations=recs,
        )

    def _assess_credential_usage(self, agent_id: str) -> RiskFactor:
        events = self._audit.query(agent_id=agent_id, limit=500)
        issued = sum(1 for e in events if e.event_type == AuditEventType.CREDENTIAL_ISSUED.value)
        expired = sum(1 for e in events if e.event_type == AuditEventType.CREDENTIAL_EXPIRED.value)
        score, evidence = 0.0, []
        if issued > 100:
            score += 0.4; evidence.append(f"High issuance: {issued}")
        elif issued > 50:
            score += 0.2; evidence.append(f"Moderate issuance: {issued}")
        if expired > 20:
            score += 0.3; evidence.append(f"Many expired: {expired}")
        if not issued:
            evidence.append("No credentials issued yet")
        return RiskFactor("Credential Usage", "Credential lifecycle patterns",
                          min(1.0, score), self.WEIGHTS["credential_usage"],
                          "credential_usage", evidence)

    def _assess_policy_violations(self, agent_id: str) -> RiskFactor:
        events = self._audit.query(agent_id=agent_id, limit=500)
        violations = sum(1 for e in events if e.event_type in
                         (AuditEventType.POLICY_VIOLATED.value, AuditEventType.SANDBOX_VIOLATION.value))
        evidence = []
        if violations > 10:
            score = 0.9; evidence.append(f"Critical: {violations} violations")
        elif violations > 5:
            score = 0.6; evidence.append(f"Warning: {violations} violations")
        elif violations > 0:
            score = 0.3; evidence.append(f"{violations} violation(s)")
        else:
            score = 0.0; evidence.append("No policy violations")
        return RiskFactor("Policy Violations", "Policy breach history",
                          min(1.0, score), self.WEIGHTS["policy_violations"],
                          "policy_violations", evidence)

    def _assess_access_patterns(self, agent_id: str) -> RiskFactor:
        events = self._audit.query(agent_id=agent_id, limit=500)
        accesses = [e for e in events if e.event_type in
                    (AuditEventType.SECRET_ACCESSED.value, AuditEventType.CREDENTIAL_ISSUED.value)]
        score, evidence = 0.0, []
        if len(accesses) > 200:
            score += 0.5; evidence.append(f"Very high volume: {len(accesses)}")
        elif len(accesses) > 50:
            score += 0.2; evidence.append(f"Moderate volume: {len(accesses)}")
        scopes = {e.details.get("scope", "") for e in accesses if e.details.get("scope")}
        if len(scopes) > 20:
            score += 0.3; evidence.append(f"Many scopes: {len(scopes)}")
        if not accesses:
            evidence.append("No access patterns recorded")
        return RiskFactor("Access Patterns", "Resource access behavior",
                          min(1.0, score), self.WEIGHTS["access_patterns"],
                          "access_patterns", evidence)

    def _assess_key_hygiene(self, agent_id: str) -> RiskFactor:
        events = self._audit.query(agent_id=agent_id, limit=500)
        rotations = [e for e in events if e.event_type == AuditEventType.AGENT_KEY_ROTATED.value]
        if not rotations:
            return RiskFactor("Key Hygiene", "Cryptographic key management",
                              0.4, self.WEIGHTS["key_hygiene"], "key_hygiene",
                              ["No key rotation detected — keys may be stale"])
        return RiskFactor("Key Hygiene", "Cryptographic key management",
                          0.1, self.WEIGHTS["key_hygiene"], "key_hygiene",
                          [f"Key rotated {len(rotations)} time(s)"])

    def _assess_authentication(self, agent_id: str) -> RiskFactor:
        events = self._audit.query(agent_id=agent_id, limit=500)
        failures = sum(1 for e in events if e.event_type == AuditEventType.AUTH_FAILURE.value)
        evidence = []
        if failures > 10:
            score = 0.8; evidence.append(f"Critical: {failures} auth failures")
        elif failures > 3:
            score = 0.5; evidence.append(f"{failures} auth failures")
        elif failures > 0:
            score = 0.2; evidence.append(f"{failures} auth failure(s)")
        else:
            score = 0.0; evidence.append("No auth failures")
        return RiskFactor("Authentication", "Auth success/failure patterns",
                          min(1.0, score), self.WEIGHTS["authentication"],
                          "authentication", evidence)

    def _recommendations(self, factors: List[RiskFactor], level: RiskLevel) -> List[str]:
        recs = []
        for f in factors:
            if f.category == "policy_violations" and f.score > 0:
                recs.append("Investigate policy violations and tighten permissions")
            if f.category == "key_hygiene" and f.score > 0.3:
                recs.append("Rotate agent keys regularly (recommended: every 30 days)")
            if f.category == "authentication" and f.score > 0.3:
                recs.append("Investigate authentication failures — possible compromise")
        if level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            recs.append("PRIORITY: Conduct immediate security review")
        return recs

    def list_all_risk_scores(self) -> List[RiskAssessment]:
        all_events = self._audit.query(limit=10000)
        agent_ids = {e.agent_id for e in all_events if e.agent_id}
        assessments = []
        for aid in agent_ids:
            try:
                assessments.append(self.score_agent(aid))
            except Exception as e:
                logger.error(f"Failed to score {aid}: {e}")
        assessments.sort(key=lambda a: a.overall_score, reverse=True)
        return assessments


risk_engine = RiskEngine()
