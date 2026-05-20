"""Base agent abstraction for Web3Sentinel.

Provides the abstract base class that all monitoring agents inherit from,
defining the common lifecycle, event handling, and coordination interface.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory
from src.utils.logger import AgentLogger


class AgentState(str, Enum):
    """Lifecycle states of an agent."""

    INITIALIZED = "initialized"
    STARTING = "starting"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    STOPPED = "stopped"
    ERROR = "error"


@dataclass
class AgentMetrics:
    """Performance metrics for an agent.

    Attributes:
        events_processed: Total events processed.
        events_emitted: Total events emitted.
        errors_encountered: Total errors.
        average_processing_ms: Average event processing time.
        last_processed_at: Timestamp of last processing.
        uptime_seconds: Total running time.
        llm_tokens_used: Total LLM tokens consumed.
        llm_cost_usd: Total LLM cost.
    """

    events_processed: int = 0
    events_emitted: int = 0
    errors_encountered: int = 0
    average_processing_ms: float = 0.0
    last_processed_at: Optional[datetime] = None
    uptime_seconds: float = 0.0
    llm_tokens_used: int = 0
    llm_cost_usd: float = 0.0

    @property
    def error_rate(self) -> float:
        """Calculate error rate as percentage.

        Returns:
            Error rate between 0.0 and 100.0.
        """
        if self.events_processed == 0:
            return 0.0
        return (self.errors_encountered / self.events_processed) * 100.0


class BaseAgent(ABC):
    """Abstract base class for all Web3Sentinel monitoring agents.

    Provides common functionality for lifecycle management, event
    handling, shared state access, and LLM integration.

    Attributes:
        name: Unique agent name.
        description: Human-readable description.
        state: Current lifecycle state.
        metrics: Performance metrics.
        logger: Structured logger instance.
        memory: Shared memory store.
        event_bus: Event bus for communication.
        llm_client: LLM client for AI analysis.
        agent_id: Unique instance identifier.
    """

    def __init__(
        self,
        name: str,
        description: str,
        memory: SharedMemory,
        event_bus: EventBus,
        llm_client: Optional[LLMClient] = None,
    ):
        """Initialize the base agent.

        Args:
            name: Unique agent name.
            description: Human-readable description.
            memory: Shared memory store for state.
            event_bus: Event bus for communication.
            llm_client: Optional LLM client for AI features.
        """
        self.name = name
        self.description = description
        self.state = AgentState.INITIALIZED
        self.metrics = AgentMetrics()
        self.logger = AgentLogger(name)
        self.memory = memory
        self.event_bus = event_bus
        self.llm_client = llm_client or LLMClient()
        self.agent_id = str(uuid.uuid4())[:8]
        self._start_time: float = 0.0
        self._processing_times: list[float] = []

    async def start(self) -> None:
        """Start the agent and begin processing events.

        Transitions the agent from INITIALIZED to RUNNING state,
        subscribes to relevant events, and starts the main loop.
        """
        self.state = AgentState.STARTING
        self._start_time = time.monotonic()
        self.logger.agent_started()
        try:
            await self.setup()
            self._subscribe_events()
            self.state = AgentState.RUNNING
            await self.event_bus.emit(
                EventType.AGENT_STARTED,
                source=self.name,
                data={"agent_id": self.agent_id, "state": self.state.value},
            )
        except Exception as e:
            self.state = AgentState.ERROR
            self.logger.error(f"Failed to start: {e}")
            raise

    async def stop(self) -> None:
        """Gracefully stop the agent.

        Transitions to STOPPING state, runs cleanup, then to STOPPED.
        """
        self.state = AgentState.STOPPING
        self.logger.agent_stopped()
        try:
            await self.cleanup()
        except Exception as e:
            self.logger.error(f"Error during cleanup: {e}")
        self.state = AgentState.STOPPED
        self.metrics.uptime_seconds = time.monotonic() - self._start_time
        await self.event_bus.emit(
            EventType.AGENT_STOPPED,
            source=self.name,
            data={
                "agent_id": self.agent_id,
                "uptime": self.metrics.uptime_seconds,
                "events_processed": self.metrics.events_processed,
            },
        )

    async def pause(self) -> None:
        """Pause the agent (stops processing but maintains state)."""
        if self.state == AgentState.RUNNING:
            self.state = AgentState.PAUSED
            self.logger.info("Agent paused")

    async def resume(self) -> None:
        """Resume a paused agent."""
        if self.state == AgentState.PAUSED:
            self.state = AgentState.RUNNING
            self.logger.info("Agent resumed")

    @abstractmethod
    async def setup(self) -> None:
        """Perform agent-specific initialization.

        Called once during agent startup. Override to load models,
        establish connections, or read configuration.
        """
        pass

    @abstractmethod
    async def cleanup(self) -> None:
        """Perform agent-specific cleanup.

        Called during graceful shutdown. Override to close connections,
        flush buffers, or save state.
        """
        pass

    @abstractmethod
    async def process_event(self, event: Event) -> Optional[Event]:
        """Process a single event.

        Args:
            event: The event to process.

        Returns:
            Optional output event to emit, or None.
        """
        pass

    @abstractmethod
    def get_subscribed_events(self) -> list[EventType]:
        """Return the list of event types this agent subscribes to.

        Returns:
            List of EventType values this agent handles.
        """
        pass

    def _subscribe_events(self) -> None:
        """Subscribe to all events this agent handles."""
        for event_type in self.get_subscribed_events():
            self.event_bus.subscribe(event_type, self._handle_event)

    async def _handle_event(self, event: Event) -> None:
        """Internal event handler with metrics tracking.

        Args:
            event: The event to process.
        """
        if self.state != AgentState.RUNNING:
            return
        start = time.monotonic()
        try:
            result = await self.process_event(event)
            elapsed_ms = (time.monotonic() - start) * 1000
            self._processing_times.append(elapsed_ms)
            self.metrics.events_processed += 1
            self.metrics.last_processed_at = datetime.utcnow()
            if self._processing_times:
                self.metrics.average_processing_ms = sum(
                    self._processing_times[-100:]
                ) / len(self._processing_times[-100:])
            if result is not None:
                await self.event_bus.publish(result)
                self.metrics.events_emitted += 1
        except Exception as e:
            self.metrics.errors_encountered += 1
            self.logger.error(f"Error processing event: {e}")
            await self.event_bus.emit(
                EventType.AGENT_ERROR,
                source=self.name,
                data={"error": str(e), "event_id": event.id},
            )

    async def emit_event(
        self,
        event_type: EventType,
        data: dict[str, Any],
        priority: int = 0,
        correlation_id: Optional[str] = None,
    ) -> int:
        """Emit an event from this agent.

        Args:
            event_type: Type of event to emit.
            data: Event payload.
            priority: Event priority.
            correlation_id: Optional correlation with other events.

        Returns:
            Number of handlers that received the event.
        """
        count = await self.event_bus.emit(
            event_type=event_type,
            source=self.name,
            data=data,
            correlation_id=correlation_id,
            priority=priority,
        )
        self.metrics.events_emitted += 1
        return count

    def get_status(self) -> dict[str, Any]:
        """Get the current agent status.

        Returns:
            Dictionary with agent state and metrics.
        """
        return {
            "agent_id": self.agent_id,
            "name": self.name,
            "description": self.description,
            "state": self.state.value,
            "events_processed": self.metrics.events_processed,
            "events_emitted": self.metrics.events_emitted,
            "errors": self.metrics.errors_encountered,
            "error_rate": self.metrics.error_rate,
            "avg_processing_ms": self.metrics.average_processing_ms,
            "llm_tokens": self.metrics.llm_tokens_used,
            "llm_cost_usd": self.metrics.llm_cost_usd,
        }
