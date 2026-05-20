"""Event bus for inter-agent communication.

Provides a publish-subscribe event system enabling agents to communicate
asynchronously through typed events without direct coupling.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Coroutine, Optional


class EventType(str, Enum):
    """Types of events flowing through the system."""

    # Transaction events
    TX_DETECTED = "tx.detected"
    TX_CONFIRMED = "tx.confirmed"
    TX_REVERTED = "tx.reverted"
    TX_SUSPICIOUS = "tx.suspicious"
    MEMPOOL_TX = "tx.mempool"

    # Anomaly events
    ANOMALY_DETECTED = "anomaly.detected"
    PATTERN_MATCH = "anomaly.pattern_match"
    THRESHOLD_BREACH = "anomaly.threshold"

    # Threat events
    THREAT_DETECTED = "threat.detected"
    SCAM_ADDRESS_SEEN = "threat.scam_address"
    EXPLOIT_SIGNATURE = "threat.exploit_signature"
    FEED_UPDATED = "threat.feed_updated"

    # Wallet events
    WALLET_FLAGGED = "wallet.flagged"
    FUND_FLOW_DETECTED = "wallet.fund_flow"
    MIXER_DETECTED = "wallet.mixer"
    CLUSTER_FOUND = "wallet.cluster"

    # Alert events
    ALERT_CREATED = "alert.created"
    ALERT_ESCALATED = "alert.escalated"
    ALERT_RESOLVED = "alert.resolved"
    ALERT_SUPPRESSED = "alert.suppressed"

    # Compliance events
    AML_FLAG = "compliance.aml_flag"
    SANCTIONS_HIT = "compliance.sanctions"
    REPORT_GENERATED = "compliance.report"

    # System events
    AGENT_STARTED = "system.agent_started"
    AGENT_STOPPED = "system.agent_stopped"
    AGENT_ERROR = "system.agent_error"
    SYSTEM_HEALTH = "system.health"
    PIPELINE_COMPLETE = "system.pipeline_complete"


@dataclass
class Event:
    """An event in the system.

    Attributes:
        id: Unique event identifier.
        event_type: Type classification of the event.
        source: Name of the agent or component that emitted the event.
        data: Event payload data.
        timestamp: When the event was created.
        correlation_id: ID to correlate related events.
        priority: Event priority (higher = more urgent).
        ttl: Time-to-live in seconds for the event.
    """

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    event_type: EventType = EventType.TX_DETECTED
    source: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)
    correlation_id: Optional[str] = None
    priority: int = field(default=0)
    ttl: float = 300.0

    @property
    def is_expired(self) -> bool:
        """Check if this event has expired.

        Returns:
            True if the event TTL has elapsed.
        """
        elapsed = (datetime.utcnow() - self.timestamp).total_seconds()
        return elapsed > self.ttl


class EventBus:
    """Async publish-subscribe event bus for agent communication.

    Manages event routing, subscriptions, history, and delivery
    guarantees for the multi-agent pipeline.

    Attributes:
        _subscriptions: Event type to handler mappings.
        _history: Recent event history for replay.
        _max_history: Maximum events to retain.
        _event_count: Total events processed.
    """

    def __init__(self, max_history: int = 10000):
        """Initialize the event bus.

        Args:
            max_history: Maximum number of events to keep in history.
        """
        self._subscriptions: dict[EventType, list[Callable]] = defaultdict(list)
        self._global_subscriptions: list[Callable] = []
        self._history: list[Event] = []
        self._max_history = max_history
        self._event_count = 0
        self._lock = asyncio.Lock()

    def subscribe(
        self, event_type: EventType, handler: Callable[..., Coroutine]
    ) -> str:
        """Subscribe a handler to an event type.

        Args:
            event_type: The event type to listen for.
            handler: Async callback function.

        Returns:
            Subscription ID for unsubscribing.
        """
        sub_id = str(uuid.uuid4())[:8]
        self._subscriptions[event_type].append(handler)
        return sub_id

    def subscribe_all(self, handler: Callable[..., Coroutine]) -> str:
        """Subscribe to all events.

        Args:
            handler: Async callback for any event.

        Returns:
            Subscription ID.
        """
        sub_id = str(uuid.uuid4())[:8]
        self._global_subscriptions.append(handler)
        return sub_id

    async def publish(self, event: Event) -> int:
        """Publish an event to all subscribers.

        Args:
            event: The event to publish.

        Returns:
            Number of handlers that processed the event.
        """
        async with self._lock:
            self._history.append(event)
            if len(self._history) > self._max_history:
                self._history = self._history[-self._max_history:]
            self._event_count += 1
        handlers = list(self._subscriptions.get(event.event_type, []))
        handlers.extend(self._global_subscriptions)
        delivered = 0
        for handler in handlers:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(event)
                else:
                    handler(event)
                delivered += 1
            except Exception:
                pass
        return delivered

    async def emit(
        self,
        event_type: EventType,
        source: str,
        data: Optional[dict[str, Any]] = None,
        correlation_id: Optional[str] = None,
        priority: int = 0,
    ) -> int:
        """Convenience method to create and publish an event.

        Args:
            event_type: Type of event.
            source: Source agent name.
            data: Event payload.
            correlation_id: Optional correlation ID.
            priority: Event priority.

        Returns:
            Number of handlers that processed the event.
        """
        event = Event(
            event_type=event_type,
            source=source,
            data=data or {},
            correlation_id=correlation_id,
            priority=priority,
        )
        return await self.publish(event)

    def get_history(
        self,
        event_type: Optional[EventType] = None,
        limit: int = 100,
        source: Optional[str] = None,
    ) -> list[Event]:
        """Retrieve event history with optional filtering.

        Args:
            event_type: Filter by event type.
            limit: Maximum events to return.
            source: Filter by source agent.

        Returns:
            List of matching events.
        """
        events = self._history
        if event_type:
            events = [e for e in events if e.event_type == event_type]
        if source:
            events = [e for e in events if e.source == source]
        return events[-limit:]

    @property
    def stats(self) -> dict[str, Any]:
        """Get event bus statistics.

        Returns:
            Dictionary of stats.
        """
        return {
            "total_events": self._event_count,
            "history_size": len(self._history),
            "subscriptions": {
                et.value: len(handlers)
                for et, handlers in self._subscriptions.items()
            },
            "global_subscribers": len(self._global_subscriptions),
        }
