"""Alert Engine Agent for Web3Sentinel.

Generates, scores, deduplicates, and manages security alerts from
events produced by other monitoring agents. Provides severity scoring
and alert lifecycle management.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime, timedelta
from typing import Any, Optional

from src.agents.base import BaseAgent
from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory
from src.models.alert import (
    Alert,
    AlertCategory,
    AlertContext,
    AlertSeverity,
    AlertStatus,
    AlertSummary,
)


# Severity scoring weights for different event types
SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 1.0,
    "high": 0.75,
    "medium": 0.5,
    "low": 0.25,
    "info": 0.1,
}


def compute_severity_score(severity: AlertSeverity, confidence: float = 1.0) -> float:
    """Compute numeric severity score for ranking alerts.

    Args:
        severity: Alert severity level.
        confidence: Detection confidence 0.0-1.0.

    Returns:
        Numeric score from 0.0 to 100.0.
    """
    base_scores = {
        AlertSeverity.CRITICAL: 100.0,
        AlertSeverity.HIGH: 75.0,
        AlertSeverity.MEDIUM: 50.0,
        AlertSeverity.LOW: 25.0,
        AlertSeverity.INFO: 10.0,
    }
    return base_scores.get(severity, 0.0) * confidence


def classify_severity(
    risk_score: float,
    anomaly_count: int = 0,
    threat_confidence: float = 0.0,
) -> AlertSeverity:
    """Classify alert severity based on multiple factors.

    Args:
        risk_score: Risk score 0-100.
        anomaly_count: Number of anomalies detected.
        threat_confidence: Threat detection confidence 0-1.

    Returns:
        Classified AlertSeverity.
    """
    composite = risk_score + (anomaly_count * 10) + (threat_confidence * 30)
    if composite >= 80:
        return AlertSeverity.CRITICAL
    elif composite >= 60:
        return AlertSeverity.HIGH
    elif composite >= 35:
        return AlertSeverity.MEDIUM
    elif composite >= 15:
        return AlertSeverity.LOW
    return AlertSeverity.INFO


class AlertDeduplicator:
    """Handles alert deduplication using fingerprinting.

    Attributes:
        seen_fingerprints: Map of dedup key to alert ID.
        suppression_window: Seconds to suppress duplicates.
        occurrence_counts: Track how many times each key fired.
    """

    def __init__(self, suppression_window: float = 300.0):
        """Initialize deduplicator.

        Args:
            suppression_window: Seconds to suppress duplicate alerts.
        """
        self.seen_fingerprints: dict[str, str] = {}
        self.suppression_window = suppression_window
        self.occurrence_counts: dict[str, int] = {}
        self._last_seen: dict[str, float] = {}

    def compute_fingerprint(self, alert: Alert) -> str:
        """Compute a dedup fingerprint for an alert.

        Args:
            alert: The alert to fingerprint.

        Returns:
            Deduplication key string.
        """
        return alert.compute_dedup_key()

    def is_duplicate(self, alert: Alert) -> bool:
        """Check if an alert is a duplicate of a recent alert.

        Args:
            alert: The alert to check.

        Returns:
            True if this is a duplicate that should be suppressed.
        """
        key = self.compute_fingerprint(alert)
        now = time.time()
        if key in self._last_seen:
            if now - self._last_seen[key] < self.suppression_window:
                self.occurrence_counts[key] = self.occurrence_counts.get(key, 1) + 1
                return True
        self._last_seen[key] = now
        self.occurrence_counts[key] = self.occurrence_counts.get(key, 0) + 1
        return False

    def get_occurrence_count(self, alert: Alert) -> int:
        """Get how many times an alert pattern has fired.

        Args:
            alert: The alert to query.

        Returns:
            Number of occurrences.
        """
        key = self.compute_fingerprint(alert)
        return self.occurrence_counts.get(key, 1)


class AlertEngine(BaseAgent):
    """Alert generation and management agent.

    Processes events from all monitoring agents, generates scored alerts,
    deduplicates similar alerts, and manages alert lifecycle.

    Attributes:
        active_alerts: Currently open alerts by ID.
        alert_history: All generated alerts.
        deduplicator: Alert deduplication engine.
        min_severity: Minimum severity to generate alerts for.
    """

    def __init__(
        self,
        memory: SharedMemory,
        event_bus: EventBus,
        llm_client: Optional[LLMClient] = None,
        min_severity: AlertSeverity = AlertSeverity.LOW,
        suppression_window: float = 300.0,
    ):
        """Initialize the Alert Engine.

        Args:
            memory: Shared memory store.
            event_bus: Event bus.
            llm_client: Optional LLM client.
            min_severity: Minimum severity threshold.
            suppression_window: Dedup window in seconds.
        """
        super().__init__(
            name="AlertEngine",
            description="Generates, scores, and manages security alerts",
            memory=memory,
            event_bus=event_bus,
            llm_client=llm_client,
        )
        self.active_alerts: dict[str, Alert] = {}
        self.alert_history: list[Alert] = []
        self.deduplicator = AlertDeduplicator(suppression_window)
        self.min_severity = min_severity
        self._severity_order = {
            AlertSeverity.CRITICAL: 5,
            AlertSeverity.HIGH: 4,
            AlertSeverity.MEDIUM: 3,
            AlertSeverity.LOW: 2,
            AlertSeverity.INFO: 1,
        }

    async def setup(self) -> None:
        """Initialize alert engine."""
        self.logger.info("Alert engine initialized")

    async def cleanup(self) -> None:
        """Save alert state."""
        await self.memory.set(
            "total_alerts_generated",
            len(self.alert_history),
            namespace="stats",
        )
        self.logger.info(
            f"Alert engine stopping. Generated {len(self.alert_history)} alerts."
        )

    def get_subscribed_events(self) -> list[EventType]:
        """Return event types this agent handles.

        Returns:
            List of EventType values.
        """
        return [
            EventType.ANOMALY_DETECTED,
            EventType.THREAT_DETECTED,
            EventType.FUND_FLOW_DETECTED,
            EventType.MIXER_DETECTED,
            EventType.AML_FLAG,
            EventType.SANCTIONS_HIT,
        ]

    async def process_event(self, event: Event) -> Optional[Event]:
        """Process an event and potentially generate an alert.

        Args:
            event: The event to process.

        Returns:
            ALERT_CREATED event if an alert was generated.
        """
        alert = self._event_to_alert(event)
        if alert is None:
            return None

        severity_score = compute_severity_score(
            alert.severity, alert.context.confidence_score
        )

        # Check minimum severity
        if self._severity_order.get(alert.severity, 0) < self._severity_order.get(
            self.min_severity, 0
        ):
            return None

        # Deduplication check
        if self.deduplicator.is_duplicate(alert):
            existing_key = self.deduplicator.compute_fingerprint(alert)
            for existing_alert in self.active_alerts.values():
                if self.deduplicator.compute_fingerprint(existing_alert) == existing_key:
                    existing_alert.occurrence_count = self.deduplicator.get_occurrence_count(
                        existing_alert
                    )
                    existing_alert.updated_at = datetime.utcnow()
                    break
            return None

        # Store alert
        self.active_alerts[alert.id] = alert
        self.alert_history.append(alert)

        # Persist to memory
        await self.memory.append_to_list(
            "alerts",
            alert.model_dump(mode="json"),
            namespace="alerts",
            max_size=5000,
        )

        self.logger.alert_detected(alert.id, alert.severity.value, alert.title)

        return Event(
            event_type=EventType.ALERT_CREATED,
            source=self.name,
            data={
                "alert": alert.model_dump(mode="json"),
                "severity_score": severity_score,
            },
        )

    def _event_to_alert(self, event: Event) -> Optional[Alert]:
        """Convert an event to an Alert.

        Args:
            event: Source event.

        Returns:
            Alert object or None if event cannot be converted.
        """
        data = event.data
        tx_data = data.get("transaction", {})

        if event.event_type == EventType.ANOMALY_DETECTED:
            severity_str = data.get("severity", "medium")
            severity = AlertSeverity(severity_str)
            anomalies = data.get("anomalies", [])
            anomaly_types = [a.get("type", "unknown") for a in anomalies]
            return Alert(
                title=f"Anomaly detected: {', '.join(anomaly_types[:3])}",
                description=f"Detected {len(anomalies)} anomalies in tx "
                f"{tx_data.get('hash', 'unknown')}",
                severity=severity,
                category=AlertCategory.UNUSUAL_PATTERN,
                context=AlertContext(
                    transaction_hash=tx_data.get("hash"),
                    chain=tx_data.get("chain"),
                    from_address=tx_data.get("from_address"),
                    to_address=tx_data.get("to_address"),
                    confidence_score=min(1.0, data.get("anomaly_count", 1) * 0.3),
                    raw_data=data,
                ),
                source_agent=event.source,
                tags=["anomaly"] + anomaly_types,
            )

        elif event.event_type == EventType.THREAT_DETECTED:
            threats = data.get("threats", [])
            max_conf = data.get("max_confidence", 0.5)
            severity = classify_severity(
                risk_score=max_conf * 100, threat_confidence=max_conf
            )
            threat_types = [t.get("type", "unknown") for t in threats]
            return Alert(
                title=f"Threat detected: {', '.join(set(threat_types)[:3])}",
                description=f"Found {len(threats)} threat indicators",
                severity=severity,
                category=AlertCategory.KNOWN_SCAM,
                context=AlertContext(
                    transaction_hash=tx_data.get("hash"),
                    chain=tx_data.get("chain"),
                    from_address=tx_data.get("from_address"),
                    to_address=tx_data.get("to_address"),
                    confidence_score=max_conf,
                    raw_data=data,
                ),
                source_agent=event.source,
                tags=["threat"] + threat_types,
            )

        elif event.event_type == EventType.MIXER_DETECTED:
            return Alert(
                title=f"Mixer interaction: {data.get('mixer_name', 'unknown')}",
                description=f"Address {data.get('address', 'unknown')} "
                f"interacted with mixer {data.get('mixer_name', '')}",
                severity=AlertSeverity.HIGH,
                category=AlertCategory.MIXER_USAGE,
                context=AlertContext(
                    transaction_hash=data.get("tx_hash"),
                    from_address=data.get("address"),
                    value_usd=data.get("value_eth", 0) * 2000,
                    confidence_score=0.85,
                    raw_data=data,
                ),
                source_agent=event.source,
                tags=["mixer", data.get("mixer_name", "")],
            )

        elif event.event_type == EventType.FUND_FLOW_DETECTED:
            value = data.get("value_eth", 0)
            return Alert(
                title=f"Large fund flow: {value:.2f} ETH",
                description=f"Funds moved from {data.get('source', '')} "
                f"to {data.get('destination', '')}",
                severity=AlertSeverity.MEDIUM,
                category=AlertCategory.LARGE_TRANSFER,
                context=AlertContext(
                    transaction_hash=data.get("tx_hash"),
                    from_address=data.get("source"),
                    to_address=data.get("destination"),
                    confidence_score=0.6,
                    raw_data=data,
                ),
                source_agent=event.source,
                tags=["fund_flow"],
            )

        elif event.event_type == EventType.AML_FLAG:
            return Alert(
                title=f"AML Flag: {data.get('category', 'unknown')}",
                description=data.get("description", "AML compliance flag triggered"),
                severity=AlertSeverity.HIGH,
                category=AlertCategory.AML_FLAG,
                context=AlertContext(
                    confidence_score=data.get("risk_score", 50) / 100,
                    raw_data=data,
                ),
                source_agent=event.source,
                tags=["aml", data.get("category", "")],
            )

        elif event.event_type == EventType.SANCTIONS_HIT:
            return Alert(
                title="Sanctions list hit",
                description=f"Address matched sanctions list: {data.get('list_type', '')}",
                severity=AlertSeverity.CRITICAL,
                category=AlertCategory.SANCTIONS_HIT,
                context=AlertContext(
                    from_address=data.get("matched_address"),
                    confidence_score=data.get("confidence", 0.5),
                    raw_data=data,
                ),
                source_agent=event.source,
                tags=["sanctions"],
            )

        return None

    def acknowledge_alert(self, alert_id: str, by: str = "analyst") -> bool:
        """Acknowledge an alert.

        Args:
            alert_id: ID of alert to acknowledge.
            by: Who acknowledged it.

        Returns:
            True if alert was found and acknowledged.
        """
        alert = self.active_alerts.get(alert_id)
        if alert:
            alert.acknowledge(by)
            return True
        return False

    def resolve_alert(self, alert_id: str, resolution: str = "resolved") -> bool:
        """Resolve an alert.

        Args:
            alert_id: ID of alert to resolve.
            resolution: Resolution description.

        Returns:
            True if alert was found and resolved.
        """
        alert = self.active_alerts.get(alert_id)
        if alert:
            alert.resolve(resolution)
            del self.active_alerts[alert_id]
            return True
        return False

    def get_alert_summary(self) -> AlertSummary:
        """Get summary of all alerts.

        Returns:
            AlertSummary with counts and metadata.
        """
        by_severity: dict[str, int] = {}
        by_category: dict[str, int] = {}
        by_status: dict[str, int] = {}
        oldest_open = None
        newest = None

        for alert in self.alert_history:
            sev = alert.severity.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
            cat = alert.category.value
            by_category[cat] = by_category.get(cat, 0) + 1
            stat = alert.status.value
            by_status[stat] = by_status.get(stat, 0) + 1

            if alert.status in (AlertStatus.OPEN, AlertStatus.ACKNOWLEDGED):
                if oldest_open is None or alert.created_at < oldest_open:
                    oldest_open = alert.created_at
            if newest is None or alert.created_at > newest:
                newest = alert.created_at

        return AlertSummary(
            total_alerts=len(self.alert_history),
            by_severity=by_severity,
            by_category=by_category,
            by_status=by_status,
            oldest_open=oldest_open,
            newest_alert=newest,
        )

    def get_active_alerts(
        self,
        min_severity: Optional[AlertSeverity] = None,
        category: Optional[AlertCategory] = None,
    ) -> list[Alert]:
        """Get active alerts with optional filtering.

        Args:
            min_severity: Minimum severity filter.
            category: Category filter.

        Returns:
            Filtered list of active alerts.
        """
        alerts = list(self.active_alerts.values())
        if min_severity:
            min_ord = self._severity_order.get(min_severity, 0)
            alerts = [
                a for a in alerts
                if self._severity_order.get(a.severity, 0) >= min_ord
            ]
        if category:
            alerts = [a for a in alerts if a.category == category]
        return sorted(
            alerts,
            key=lambda a: self._severity_order.get(a.severity, 0),
            reverse=True,
        )
