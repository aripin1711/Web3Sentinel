"""Threat Intelligence Agent for Web3Sentinel.

Aggregates threat data from on-chain analysis, known scam addresses,
exploit databases, and community reports to provide real-time
threat context for security monitoring.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Optional

from src.agents.base import BaseAgent
from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory
from src.models.threat import (
    ExploitSignature,
    ThreatConfidence,
    ThreatFeed,
    ThreatIndicator,
    ThreatReport,
    ThreatSource,
    ThreatType,
)


# Known scam/exploit addresses (simulated database)
KNOWN_SCAM_ADDRESSES: dict[str, dict[str, Any]] = {
    "0x000000000000000000000000000000000000dEaD": {
        "type": "burn_address",
        "risk": "low",
        "description": "Common burn address",
    },
}

# Known tornado cash contract addresses (simplified)
TORNADO_CASH_ADDRESSES: set[str] = {
    "0x722122df12d4e14e13ac3b6895a86e84145b6967",  # Tornado Cash 0.1 ETH
    "0xd4b88df4d29f5cedd6857912842cff3b20c8cfa3",  # Tornado Cash 1 ETH
    "0xfd8610d20aa15b7b2e3be39b396a1bc757b5a2f5",  # Tornado Cash 10 ETH
    "0x07687e702b410fa43f4cb4af7fa097918ffd2730",  # Tornado Cash 100 ETH
}

# Known exploit signatures
EXPLOIT_SIGNATURES: list[dict[str, Any]] = [
    {
        "name": "Reentrancy Attack",
        "function_selectors": ["0x6a761202", "0xc0e3b86d"],
        "description": "Classic reentrancy exploit pattern",
        "detection_logic": "Multiple calls to same function before state update",
    },
    {
        "name": "Flash Loan Oracle Manipulation",
        "function_selectors": ["0x156e29f6", "0x5cffe9de"],
        "description": "Flash loan used to manipulate price oracle",
        "detection_logic": "Flash loan + swap + borrow in same block",
    },
    {
        "name": "Approval Sweeper",
        "function_selectors": ["0x095ea7b3"],
        "description": "Malicious contract requesting unlimited approval",
        "detection_logic": "approve(spender, 2^256-1) to unknown contract",
    },
]


class ThreatDatabase:
    """In-memory threat intelligence database.

    Stores and indexes threat indicators for fast lookup by address,
    transaction hash, contract, or pattern.

    Attributes:
        indicators: All threat indicators.
        address_index: Index by address.
        signatures: Exploit signatures.
        feeds: Threat intelligence feeds.
    """

    def __init__(self):
        """Initialize the threat database."""
        self.indicators: list[ThreatIndicator] = []
        self.address_index: dict[str, ThreatIndicator] = {}
        self.contract_index: dict[str, ThreatIndicator] = {}
        self.signatures: list[ExploitSignature] = []
        self.feeds: list[ThreatFeed] = []
        self._load_initial_data()

    def _load_initial_data(self) -> None:
        """Load initial threat data from built-in sources."""
        for addr, info in KNOWN_SCAM_ADDRESSES.items():
            indicator = ThreatIndicator(
                threat_type=ThreatType.SCAM_ADDRESS,
                value=addr.lower(),
                indicator_type="address",
                confidence=ThreatConfidence.HIGH,
                source=ThreatSource.SECURITY_FIRM,
                description=info.get("description", ""),
                tags=[info.get("type", "unknown")],
            )
            self.add_indicator(indicator)
        for addr in TORNADO_CASH_ADDRESSES:
            indicator = ThreatIndicator(
                threat_type=ThreatType.MIXER,
                value=addr.lower(),
                indicator_type="contract",
                confidence=ThreatConfidence.CONFIRMED,
                source=ThreatSource.ONCHAIN_ANALYSIS,
                description="Tornado Cash mixer contract",
                tags=["mixer", "tornado_cash", "privacy"],
            )
            self.add_indicator(indicator)
        for sig_data in EXPLOIT_SIGNATURES:
            sig = ExploitSignature(
                name=sig_data["name"],
                description=sig_data["description"],
                function_selectors=sig_data.get("function_selectors", []),
                detection_logic=sig_data.get("detection_logic", ""),
            )
            self.signatures.append(sig)

    def add_indicator(self, indicator: ThreatIndicator) -> None:
        """Add a threat indicator to the database.

        Args:
            indicator: The threat indicator to add.
        """
        self.indicators.append(indicator)
        if indicator.indicator_type == "address":
            self.address_index[indicator.value.lower()] = indicator
        elif indicator.indicator_type == "contract":
            self.contract_index[indicator.value.lower()] = indicator

    def lookup_address(self, address: str) -> Optional[ThreatIndicator]:
        """Look up an address in the threat database.

        Args:
            address: Ethereum address to check.

        Returns:
            Threat indicator if found, None otherwise.
        """
        return self.address_index.get(address.lower())

    def lookup_contract(self, address: str) -> Optional[ThreatIndicator]:
        """Look up a contract in the threat database.

        Args:
            address: Contract address to check.

        Returns:
            Threat indicator if found, None otherwise.
        """
        return self.contract_index.get(address.lower())

    def check_function_selector(self, selector: str) -> list[ExploitSignature]:
        """Check a function selector against known exploit signatures.

        Args:
            selector: 4-byte function selector.

        Returns:
            Matching exploit signatures.
        """
        matches = []
        for sig in self.signatures:
            if selector in sig.function_selectors:
                matches.append(sig)
        return matches

    def get_stats(self) -> dict[str, int]:
        """Get database statistics.

        Returns:
            Dictionary of count statistics.
        """
        return {
            "total_indicators": len(self.indicators),
            "addresses_indexed": len(self.address_index),
            "contracts_indexed": len(self.contract_index),
            "exploit_signatures": len(self.signatures),
            "threat_feeds": len(self.feeds),
        }


class ThreatIntelligence(BaseAgent):
    """Threat intelligence aggregation and analysis agent.

    Maintains a database of known threats, checks transactions and
    addresses against threat indicators, and generates threat reports.

    Attributes:
        threat_db: Threat intelligence database.
        checked_addresses: Cache of already-checked addresses.
        threat_hits: Recent threat matches found.
    """

    def __init__(
        self,
        memory: SharedMemory,
        event_bus: EventBus,
        llm_client: Optional[LLMClient] = None,
    ):
        """Initialize the Threat Intelligence agent.

        Args:
            memory: Shared memory store.
            event_bus: Event bus.
            llm_client: Optional LLM client.
        """
        super().__init__(
            name="ThreatIntelligence",
            description="Aggregates threat data from on-chain and external sources",
            memory=memory,
            event_bus=event_bus,
            llm_client=llm_client,
        )
        self.threat_db = ThreatDatabase()
        self.checked_addresses: dict[str, Optional[ThreatIndicator]] = {}
        self.threat_hits: list[dict[str, Any]] = []

    async def setup(self) -> None:
        """Initialize threat database and load external feeds."""
        stats = self.threat_db.get_stats()
        self.logger.info(f"Threat DB loaded: {stats}")
        for addr, indicator in self.threat_db.address_index.items():
            await self.memory.set(addr, True, namespace="threat_addresses")

    async def cleanup(self) -> None:
        """Save threat state and close connections."""
        await self.memory.set(
            "threat_hits_count",
            len(self.threat_hits),
            namespace="stats",
        )

    def get_subscribed_events(self) -> list[EventType]:
        """Return event types this agent handles.

        Returns:
            List of EventType values.
        """
        return [EventType.TX_DETECTED, EventType.ANOMALY_DETECTED]

    async def process_event(self, event: Event) -> Optional[Event]:
        """Process a transaction or anomaly for threat intelligence.

        Args:
            event: Transaction or anomaly event.

        Returns:
            THREAT_DETECTED event if threat indicator matches found.
        """
        tx_data = event.data.get("transaction", {})
        from_addr = tx_data.get("from_address", "")
        to_addr = tx_data.get("to_address", "")
        method_id = tx_data.get("method_id", "")
        threats = []
        if from_addr:
            threat = await self._check_address(from_addr)
            if threat:
                threats.append(self._format_threat_hit(threat, from_addr, "sender"))
        if to_addr:
            threat = await self._check_address(to_addr)
            if threat:
                threats.append(self._format_threat_hit(threat, to_addr, "recipient"))
        if method_id:
            sig_threats = self.threat_db.check_function_selector(method_id)
            for sig in sig_threats:
                threats.append({
                    "type": "exploit_signature",
                    "name": sig.name,
                    "description": sig.description,
                    "confidence": 0.6,
                    "selector": method_id,
                })
        if threats:
            self.threat_hits.extend(threats)
            max_confidence = max(t.get("confidence", 0) for t in threats)
            return Event(
                event_type=EventType.THREAT_DETECTED,
                source=self.name,
                data={
                    "transaction": tx_data,
                    "threats": threats,
                    "threat_count": len(threats),
                    "max_confidence": max_confidence,
                },
            )
        return None

    async def _check_address(
        self, address: str
    ) -> Optional[ThreatIndicator]:
        """Check an address against the threat database.

        Args:
            address: Address to check.

        Returns:
            Threat indicator if found, None otherwise.
        """
        addr_lower = address.lower()
        if addr_lower in self.checked_addresses:
            return self.checked_addresses[addr_lower]
        indicator = self.threat_db.lookup_address(addr_lower)
        if indicator is None:
            indicator = self.threat_db.lookup_contract(addr_lower)
        self.checked_addresses[addr_lower] = indicator
        return indicator

    def _format_threat_hit(
        self, indicator: ThreatIndicator, address: str, role: str
    ) -> dict[str, Any]:
        """Format a threat indicator match into a report dictionary.

        Args:
            indicator: The matched threat indicator.
            address: The matched address.
            role: Role of the address (sender/recipient).

        Returns:
            Formatted threat hit dictionary.
        """
        return {
            "type": indicator.threat_type.value,
            "address": address,
            "role": role,
            "confidence": indicator.reliability_score,
            "description": indicator.description,
            "source": indicator.source.value,
            "tags": indicator.tags,
            "indicator_id": indicator.id,
        }

    async def generate_threat_report(self) -> ThreatReport:
        """Generate a comprehensive threat report.

        Returns:
            Aggregated threat report.
        """
        active_threats = []
        for indicator in self.threat_db.indicators:
            if not indicator.is_expired:
                active_threats.append(indicator)
        risk_score = min(
            100.0,
            len(self.threat_hits) * 5 + len(active_threats) * 2,
        )
        return ThreatReport(
            indicators=self.threat_db.indicators[:100],
            active_threats=active_threats[:50],
            risk_score=risk_score,
            summary=f"Identified {len(self.threat_hits)} threat hits across "
            f"{len(active_threats)} active indicators.",
            recommendations=[
                "Continue monitoring flagged addresses",
                "Review high-confidence threat indicators",
                "Update threat feeds from external sources",
            ],
        )
