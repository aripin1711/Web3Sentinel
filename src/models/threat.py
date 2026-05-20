"""Threat intelligence models for Web3Sentinel.

Defines data structures for threat indicators, known malicious addresses,
exploit signatures, and threat feed aggregation.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ThreatType(str, Enum):
    """Categories of blockchain threats."""

    SCAM_ADDRESS = "scam_address"
    PHISHING = "phishing"
    EXPLOIT = "exploit"
    RUG_PULL = "rug_pull"
    FLASH_LOAN_ATTACK = "flash_loan_attack"
    BRIDGE_EXPLOIT = "bridge_exploit"
    GOVERNANCE_ATTACK = "governance_attack"
    SYBIL_ATTACK = "sybil_attack"
    SANDWICH_BOT = "sandwich_bot"
    FRONTRUNNER = "frontrunner"
    MIXER = "mixer"
    LAUNDERING = "laundering"
    TERRORIST_FINANCING = "terrorist_financing"
    SANCTIONS_VIOLATION = "sanctions_violation"
    MALICIOUS_CONTRACT = "malicious_contract"
    HONEYPOT = "honeypot"
    RUG_TOKEN = "rug_token"


class ThreatConfidence(str, Enum):
    """Confidence level in threat intelligence."""

    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNVERIFIED = "unverified"


class ThreatSource(str, Enum):
    """Source of threat intelligence data."""

    ONCHAIN_ANALYSIS = "onchain_analysis"
    COMMUNITY_REPORT = "community_report"
    SECURITY_FIRM = "security_firm"
    GOVERNMENT_LIST = "government_list"
    ML_DETECTION = "ml_detection"
    HEURISTIC = "heuristic"
    MANUAL = "manual"
    OSINT = "osint"


class ThreatIndicator(BaseModel):
    """A single threat indicator (IoC) for blockchain security.

    Attributes:
        id: Unique indicator identifier.
        threat_type: Category of threat.
        value: The indicator value (address, tx hash, contract, etc.).
        indicator_type: Type of indicator (address, contract, token, etc.).
        confidence: Confidence in this indicator.
        source: Where this indicator came from.
        chain: Affected blockchain (None means cross-chain).
        description: Human-readable description.
        first_seen: When activity was first observed.
        last_seen: Most recent observation.
        expiry: When this indicator should be considered stale.
        tags: Searchable tags.
        metadata: Additional structured data.
        false_positive_reports: Number of false positive reports.
        related_indicators: IDs of related indicators.
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    threat_type: ThreatType
    value: str = Field(..., min_length=1)
    indicator_type: str = Field(default="address")
    confidence: ThreatConfidence = Field(default=ThreatConfidence.MEDIUM)
    source: ThreatSource = Field(default=ThreatSource.HEURISTIC)
    chain: Optional[str] = None
    description: str = Field(default="")
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    last_seen: datetime = Field(default_factory=datetime.utcnow)
    expiry: Optional[datetime] = None
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    false_positive_reports: int = Field(default=0, ge=0)
    related_indicators: list[str] = Field(default_factory=list)

    @property
    def is_expired(self) -> bool:
        """Check if this indicator has expired."""
        if self.expiry is None:
            return False
        return datetime.utcnow() > self.expiry

    @property
    def reliability_score(self) -> float:
        """Compute reliability score based on confidence and FP reports.

        Returns:
            Score from 0.0 to 1.0.
        """
        confidence_scores = {
            ThreatConfidence.CONFIRMED: 1.0,
            ThreatConfidence.HIGH: 0.85,
            ThreatConfidence.MEDIUM: 0.6,
            ThreatConfidence.LOW: 0.35,
            ThreatConfidence.UNVERIFIED: 0.15,
        }
        base = confidence_scores[self.confidence]
        fp_penalty = min(0.5, self.false_positive_reports * 0.05)
        return max(0.0, base - fp_penalty)


class ExploitSignature(BaseModel):
    """Signature for detecting known exploit patterns.

    Attributes:
        id: Unique signature identifier.
        name: Human-readable name.
        description: Detailed description of the exploit.
        cve_ids: Related CVE identifiers.
        function_selectors: Known malicious function selectors.
        bytecode_patterns: Bytecode patterns to match.
        log_patterns: Event log patterns to detect.
        value_thresholds: Value-based detection thresholds.
        first_seen: When the exploit was first observed.
        affected_protocols: Protocols known to be affected.
        estimated_loss_usd: Estimated financial impact.
        detection_logic: Pseudocode/logic description.
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., min_length=1)
    description: str = Field(default="")
    cve_ids: list[str] = Field(default_factory=list)
    function_selectors: list[str] = Field(default_factory=list)
    bytecode_patterns: list[str] = Field(default_factory=list)
    log_patterns: list[str] = Field(default_factory=list)
    value_thresholds: dict[str, float] = Field(default_factory=dict)
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    affected_protocols: list[str] = Field(default_factory=list)
    estimated_loss_usd: float = Field(default=0.0, ge=0)
    detection_logic: str = Field(default="")


class ThreatFeed(BaseModel):
    """A threat intelligence feed configuration.

    Attributes:
        id: Feed identifier.
        name: Human-readable feed name.
        url: Feed URL or API endpoint.
        feed_type: Type of data in the feed.
        update_interval_minutes: How often to poll.
        last_updated: When the feed was last fetched.
        enabled: Whether this feed is active.
        api_key_env_var: Environment variable for API key.
        indicator_count: Number of indicators from this feed.
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    url: str
    feed_type: str = "address_list"
    update_interval_minutes: int = Field(default=60, ge=1)
    last_updated: Optional[datetime] = None
    enabled: bool = True
    api_key_env_var: Optional[str] = None
    indicator_count: int = Field(default=0, ge=0)


class ThreatReport(BaseModel):
    """Aggregated threat report from multiple sources.

    Attributes:
        id: Report identifier.
        generated_at: When the report was generated.
        time_range_start: Start of analysis window.
        time_range_end: End of analysis window.
        indicators: Threat indicators found.
        exploit_signatures: Relevant exploit signatures.
        active_threats: Currently active threats.
        summary: Executive summary text.
        risk_score: Overall risk score 0-100.
        recommendations: Recommended actions.
    """

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    time_range_start: datetime = Field(default_factory=datetime.utcnow)
    time_range_end: datetime = Field(default_factory=datetime.utcnow)
    indicators: list[ThreatIndicator] = Field(default_factory=list)
    exploit_signatures: list[ExploitSignature] = Field(default_factory=list)
    active_threats: list[ThreatIndicator] = Field(default_factory=list)
    summary: str = Field(default="")
    risk_score: float = Field(default=0.0, ge=0, le=100)
    recommendations: list[str] = Field(default_factory=list)
