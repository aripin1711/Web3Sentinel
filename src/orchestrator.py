"""Main orchestrator for Web3Sentinel.

Coordinates all 6 monitoring agents, manages their lifecycle,
handles inter-agent communication via the event bus, and provides
a unified interface for system control.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime
from typing import Any, Optional

from src.agents.alert_engine import AlertEngine
from src.agents.anomaly_detector import AnomalyDetector
from src.agents.compliance_reporter import ComplianceReporter
from src.agents.threat_intel import ThreatIntelligence
from src.agents.tx_scanner import TransactionScanner
from src.agents.wallet_forensics import WalletForensics
from src.core.chain import ChainManager, ChainConfig
from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory
from src.models.alert import AlertSeverity


class SentinelOrchestrator:
    """Main orchestrator coordinating all monitoring agents.

    Manages agent lifecycle, health monitoring, and provides
    unified control over the entire monitoring pipeline.

    Attributes:
        memory: Shared memory store.
        event_bus: Event bus for inter-agent communication.
        llm_client: LLM client for AI-enhanced analysis.
        chain_manager: Multi-chain RPC manager.
        agents: Dictionary of all managed agents.
        is_running: Whether the system is currently running.
        start_time: When the system was started.
    """

    def __init__(
        self,
        memory: Optional[SharedMemory] = None,
        event_bus: Optional[EventBus] = None,
        llm_client: Optional[LLMClient] = None,
        chain_manager: Optional[ChainManager] = None,
    ):
        """Initialize the orchestrator.

        Args:
            memory: Optional shared memory (creates new if None).
            event_bus: Optional event bus (creates new if None).
            llm_client: Optional LLM client (creates new if None).
            chain_manager: Optional chain manager (creates new if None).
        """
        self.memory = memory or SharedMemory()
        self.event_bus = event_bus or EventBus()
        self.llm_client = llm_client or LLMClient()
        self.chain_manager = chain_manager or ChainManager()
        self.is_running = False
        self.start_time: float = 0.0

        # Initialize all 6 agents
        self.agents: dict[str, Any] = {}
        self._init_agents()

    def _init_agents(self) -> None:
        """Initialize all monitoring agents."""
        self.agents["tx_scanner"] = TransactionScanner(
            memory=self.memory,
            event_bus=self.event_bus,
            chain_manager=self.chain_manager,
            llm_client=self.llm_client,
        )
        self.agents["anomaly_detector"] = AnomalyDetector(
            memory=self.memory,
            event_bus=self.event_bus,
            llm_client=self.llm_client,
        )
        self.agents["threat_intel"] = ThreatIntelligence(
            memory=self.memory,
            event_bus=self.event_bus,
            llm_client=self.llm_client,
        )
        self.agents["wallet_forensics"] = WalletForensics(
            memory=self.memory,
            event_bus=self.event_bus,
            llm_client=self.llm_client,
        )
        self.agents["alert_engine"] = AlertEngine(
            memory=self.memory,
            event_bus=self.event_bus,
            llm_client=self.llm_client,
        )
        self.agents["compliance_reporter"] = ComplianceReporter(
            memory=self.memory,
            event_bus=self.event_bus,
            llm_client=self.llm_client,
        )

    async def start(self) -> None:
        """Start all agents and begin monitoring.

        Initializes and starts each agent in order, then marks
        the system as running.
        """
        self.start_time = time.monotonic()
        self.is_running = True

        for name, agent in self.agents.items():
            try:
                await agent.start()
            except Exception as e:
                print(f"Failed to start agent {name}: {e}")

        await self.event_bus.emit(
            EventType.SYSTEM_HEALTH,
            source="orchestrator",
            data={"status": "started", "agents": list(self.agents.keys())},
        )

    async def stop(self) -> None:
        """Gracefully stop all agents.

        Stops each agent in reverse order and marks the system
        as no longer running.
        """
        self.is_running = False

        for name in reversed(list(self.agents.keys())):
            agent = self.agents[name]
            try:
                await agent.stop()
            except Exception as e:
                print(f"Error stopping agent {name}: {e}")

        await self.event_bus.emit(
            EventType.SYSTEM_HEALTH,
            source="orchestrator",
            data={
                "status": "stopped",
                "uptime_seconds": time.monotonic() - self.start_time,
            },
        )

    async def inject_event(self, event: Event) -> int:
        """Inject an event into the system for processing.

        Args:
            event: Event to inject.

        Returns:
            Number of handlers that processed the event.
        """
        return await self.event_bus.publish(event)

    def get_system_status(self) -> dict[str, Any]:
        """Get comprehensive system status.

        Returns:
            Dictionary with system-wide status information.
        """
        uptime = time.monotonic() - self.start_time if self.is_running else 0
        agent_statuses = {}
        for name, agent in self.agents.items():
            agent_statuses[name] = agent.get_status()

        return {
            "is_running": self.is_running,
            "uptime_seconds": uptime,
            "agents": agent_statuses,
            "event_bus": self.event_bus.stats,
            "memory_stats": {},  # would need async call
            "active_chains": [c.value for c in self.chain_manager.active_chains],
        }

    async def get_alert_summary(self) -> dict[str, Any]:
        """Get alert summary from the alert engine.

        Returns:
            Alert summary dictionary.
        """
        alert_engine: AlertEngine = self.agents.get("alert_engine")
        if alert_engine:
            summary = alert_engine.get_alert_summary()
            return summary.model_dump()
        return {}

    async def generate_compliance_report(self) -> dict[str, Any]:
        """Generate a compliance report.

        Returns:
            Compliance report dictionary.
        """
        reporter: ComplianceReporter = self.agents.get("compliance_reporter")
        if reporter:
            report = await reporter.generate_compliance_report()
            return report.model_dump(mode="json")
        return {}

    async def scan_address(self, address: str) -> dict[str, Any]:
        """Perform comprehensive analysis of an address.

        Args:
            address: Blockchain address to analyze.

        Returns:
            Combined analysis results from all relevant agents.
        """
        results: dict[str, Any] = {"address": address}

        # Wallet forensics
        forensics: WalletForensics = self.agents.get("wallet_forensics")
        if forensics:
            results["forensics"] = await forensics.analyze_wallet(address)

        # Threat intel
        threat: ThreatIntelligence = self.agents.get("threat_intel")
        if threat:
            indicator = await threat._check_address(address)
            results["threat_indicator"] = (
                indicator.model_dump() if indicator else None
            )

        # Compliance
        reporter: ComplianceReporter = self.agents.get("compliance_reporter")
        if reporter:
            profile = reporter.get_wallet_risk_profile(address)
            results["compliance_profile"] = (
                profile.model_dump() if profile else None
            )
            sanctions = reporter.sanctions_screener.screen_address(address)
            results["sanctions_hit"] = (
                sanctions.model_dump() if sanctions else None
            )

        return results
