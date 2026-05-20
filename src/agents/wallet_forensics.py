"""Wallet Forensics Agent for Web3Sentinel.

Traces fund flows between wallets, clusters related addresses,
detects mixer usage, and performs blockchain forensic analysis
to support security investigations.
"""

from __future__ import annotations

import hashlib
import time
from collections import defaultdict
from datetime import datetime
from typing import Any, Optional

from src.agents.base import BaseAgent
from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory


# Known mixer and privacy tool addresses
KNOWN_MIXERS: dict[str, dict[str, str]] = {
    "0x722122df12d4e14e13ac3b6895a86e84145b6967": {
        "name": "Tornado Cash 0.1 ETH",
        "type": "mixer",
    },
    "0xd4b88df4d29f5cedd6857912842cff3b20c8cfa3": {
        "name": "Tornado Cash 1 ETH",
        "type": "mixer",
    },
    "0xfd8610d20aa15b7b2e3be39b396a1bc757b5a2f5": {
        "name": "Tornado Cash 10 ETH",
        "type": "mixer",
    },
}

# Thresholds for fund flow analysis
HOP_DEPTH_LIMIT = 10
CLUSTER_MIN_SHARED_TXS = 3
FUND_SPLITTING_THRESHOLD = 5


class FundFlowEdge:
    """An edge in the fund flow graph.

    Attributes:
        from_addr: Source address.
        to_addr: Destination address.
        value_eth: Transfer amount in ETH.
        tx_hash: Transaction hash.
        timestamp: When the transfer occurred.
        chain: Blockchain network.
    """

    def __init__(
        self,
        from_addr: str,
        to_addr: str,
        value_eth: float,
        tx_hash: str,
        timestamp: datetime,
        chain: str = "ethereum",
    ):
        """Initialize a fund flow edge.

        Args:
            from_addr: Sender address.
            to_addr: Recipient address.
            value_eth: Amount in ETH.
            tx_hash: Transaction hash.
            timestamp: Transfer timestamp.
            chain: Blockchain name.
        """
        self.from_addr = from_addr.lower()
        self.to_addr = to_addr.lower()
        self.value_eth = value_eth
        self.tx_hash = tx_hash
        self.timestamp = timestamp
        self.chain = chain


class FundFlowGraph:
    """Directed graph tracking fund flows between addresses.

    Provides methods for building, querying, and analyzing the
    movement of funds across blockchain addresses.

    Attributes:
        edges: All fund flow edges.
        adjacency: Adjacency list representation.
        reverse_adjacency: Reverse adjacency for incoming flows.
    """

    def __init__(self):
        """Initialize the fund flow graph."""
        self.edges: list[FundFlowEdge] = []
        self.adjacency: dict[str, list[FundFlowEdge]] = defaultdict(list)
        self.reverse_adjacency: dict[str, list[FundFlowEdge]] = defaultdict(list)
        self.address_totals_in: dict[str, float] = defaultdict(float)
        self.address_totals_out: dict[str, float] = defaultdict(float)

    def add_edge(self, edge: FundFlowEdge) -> None:
        """Add a fund flow edge to the graph.

        Args:
            edge: The fund flow edge to add.
        """
        self.edges.append(edge)
        self.adjacency[edge.from_addr].append(edge)
        self.reverse_adjacency[edge.to_addr].append(edge)
        self.address_totals_out[edge.from_addr] += edge.value_eth
        self.address_totals_in[edge.to_addr] += edge.value_eth

    def get_outgoing(self, address: str) -> list[FundFlowEdge]:
        """Get all outgoing flows from an address.

        Args:
            address: Source address.

        Returns:
            List of outgoing fund flow edges.
        """
        return self.adjacency.get(address.lower(), [])

    def get_incoming(self, address: str) -> list[FundFlowEdge]:
        """Get all incoming flows to an address.

        Args:
            address: Destination address.

        Returns:
            List of incoming fund flow edges.
        """
        return self.reverse_adjacency.get(address.lower(), [])

    def trace_forward(
        self, start_addr: str, max_depth: int = 5
    ) -> list[list[FundFlowEdge]]:
        """Trace fund flows forward from a starting address.

        Args:
            start_addr: Starting address to trace from.
            max_depth: Maximum hop depth.

        Returns:
            List of flow paths (each path is a list of edges).
        """
        paths: list[list[FundFlowEdge]] = []
        visited: set[str] = set()

        def dfs(addr: str, path: list[FundFlowEdge], depth: int) -> None:
            if depth >= max_depth or addr in visited:
                if path:
                    paths.append(list(path))
                return
            visited.add(addr)
            for edge in self.get_outgoing(addr):
                path.append(edge)
                dfs(edge.to_addr, path, depth + 1)
                path.pop()
            visited.discard(addr)
            if not self.get_outgoing(addr) and path:
                paths.append(list(path))

        dfs(start_addr.lower(), [], 0)
        return paths

    def trace_backward(
        self, start_addr: str, max_depth: int = 5
    ) -> list[list[FundFlowEdge]]:
        """Trace fund flows backward to find funding sources.

        Args:
            start_addr: Starting address.
            max_depth: Maximum hop depth.

        Returns:
            List of source paths.
        """
        paths: list[list[FundFlowEdge]] = []
        visited: set[str] = set()

        def dfs(addr: str, path: list[FundFlowEdge], depth: int) -> None:
            if depth >= max_depth or addr in visited:
                if path:
                    paths.append(list(path))
                return
            visited.add(addr)
            for edge in self.get_incoming(addr):
                path.append(edge)
                dfs(edge.from_addr, path, depth + 1)
                path.pop()
            visited.discard(addr)
            if not self.get_incoming(addr) and path:
                paths.append(list(path))

        dfs(start_addr.lower(), [], 0)
        return paths

    def detect_splitting(self, address: str) -> dict[str, Any]:
        """Detect if an address is splitting funds into many destinations.

        Args:
            address: Address to analyze.

        Returns:
            Analysis results for fund splitting patterns.
        """
        outgoing = self.get_outgoing(address)
        if len(outgoing) < FUND_SPLITTING_THRESHOLD:
            return {"is_splitting": False, "destination_count": len(outgoing)}
        total_out = sum(e.value_eth for e in outgoing)
        unique_destinations = set(e.to_addr for e in outgoing)
        return {
            "is_splitting": True,
            "destination_count": len(unique_destinations),
            "total_value_eth": total_out,
            "outgoing_tx_count": len(outgoing),
            "unique_destinations": list(unique_destinations)[:20],
            "confidence": min(0.9, 0.3 + len(unique_destinations) * 0.05),
        }

    def detect_consolidation(self, address: str) -> dict[str, Any]:
        """Detect if funds are being consolidated from many sources.

        Args:
            address: Address to analyze.

        Returns:
            Analysis results for fund consolidation patterns.
        """
        incoming = self.get_incoming(address)
        if len(incoming) < FUND_SPLITTING_THRESHOLD:
            return {"is_consolidating": False, "source_count": len(incoming)}
        unique_sources = set(e.from_addr for e in incoming)
        total_in = sum(e.value_eth for e in incoming)
        return {
            "is_consolidating": True,
            "source_count": len(unique_sources),
            "total_value_eth": total_in,
            "incoming_tx_count": len(incoming),
            "confidence": min(0.9, 0.3 + len(unique_sources) * 0.05),
        }


class WalletCluster:
    """A cluster of related wallet addresses.

    Attributes:
        cluster_id: Unique identifier.
        addresses: Set of addresses in the cluster.
        shared_tx_count: Number of transactions linking addresses.
        confidence: Confidence that addresses are controlled by same entity.
        labels: Descriptive labels for the cluster.
    """

    def __init__(self, cluster_id: str):
        """Initialize a wallet cluster.

        Args:
            cluster_id: Unique cluster identifier.
        """
        self.cluster_id = cluster_id
        self.addresses: set[str] = set()
        self.shared_tx_count: int = 0
        self.confidence: float = 0.0
        self.labels: list[str] = []

    def add_address(self, address: str) -> None:
        """Add an address to the cluster.

        Args:
            address: Address to add.
        """
        self.addresses.add(address.lower())

    @property
    def size(self) -> int:
        """Number of addresses in the cluster."""
        return len(self.addresses)


class WalletForensics(BaseAgent):
    """Wallet forensics and fund tracing agent.

    Builds fund flow graphs, clusters related wallets, detects
    mixer usage, and traces the movement of funds for investigation.

    Attributes:
        flow_graph: Fund flow graph for tracking movements.
        clusters: Known wallet clusters.
        mixer_interactions: Detected mixer usage events.
    """

    def __init__(
        self,
        memory: SharedMemory,
        event_bus: EventBus,
        llm_client: Optional[LLMClient] = None,
    ):
        """Initialize the Wallet Forensics agent.

        Args:
            memory: Shared memory store.
            event_bus: Event bus.
            llm_client: Optional LLM client.
        """
        super().__init__(
            name="WalletForensics",
            description="Traces fund flows, clusters wallets, detects mixer usage",
            memory=memory,
            event_bus=event_bus,
            llm_client=llm_client,
        )
        self.flow_graph = FundFlowGraph()
        self.clusters: dict[str, WalletCluster] = {}
        self.mixer_interactions: list[dict[str, Any]] = []
        self._address_link_count: dict[tuple[str, str], int] = defaultdict(int)

    async def setup(self) -> None:
        """Initialize forensic analysis structures."""
        self.logger.info("Wallet forensics agent initialized")

    async def cleanup(self) -> None:
        """Save forensic state."""
        await self.memory.set(
            "flow_edges_count",
            len(self.flow_graph.edges),
            namespace="stats",
        )
        await self.memory.set(
            "clusters_count",
            len(self.clusters),
            namespace="stats",
        )

    def get_subscribed_events(self) -> list[EventType]:
        """Return event types this agent handles.

        Returns:
            List of EventType values.
        """
        return [EventType.TX_DETECTED, EventType.THREAT_DETECTED]

    async def process_event(self, event: Event) -> Optional[Event]:
        """Process a transaction for forensic analysis.

        Args:
            event: Transaction event.

        Returns:
            FUND_FLOW_DETECTED, MIXER_DETECTED, or CLUSTER_FOUND event.
        """
        tx_data = event.data.get("transaction", {})
        from_addr = tx_data.get("from_address", "")
        to_addr = tx_data.get("to_address", "")
        value_eth = tx_data.get("value_eth", 0.0)
        tx_hash = tx_data.get("hash", "")
        chain = tx_data.get("chain", "ethereum")
        if not from_addr or not to_addr:
            return None
        edge = FundFlowEdge(
            from_addr=from_addr,
            to_addr=to_addr,
            value_eth=value_eth,
            tx_hash=tx_hash,
            timestamp=datetime.utcnow(),
            chain=chain,
        )
        self.flow_graph.add_edge(edge)
        pair = tuple(sorted([from_addr.lower(), to_addr.lower()]))
        self._address_link_count[pair] += 1
        self._try_cluster_update(from_addr, to_addr)
        mixer_hit = self._check_mixer_interaction(from_addr, to_addr)
        if mixer_hit:
            return Event(
                event_type=EventType.MIXER_DETECTED,
                source=self.name,
                data={
                    "address": from_addr if mixer_hit["direction"] == "outgoing" else to_addr,
                    "mixer_address": mixer_hit["mixer_address"],
                    "mixer_name": mixer_hit["mixer_name"],
                    "direction": mixer_hit["direction"],
                    "value_eth": value_eth,
                    "tx_hash": tx_hash,
                },
            )
        if value_eth > 10.0:
            paths = self.flow_graph.trace_forward(to_addr, max_depth=3)
            splitting = self.flow_graph.detect_splitting(to_addr)
            return Event(
                event_type=EventType.FUND_FLOW_DETECTED,
                source=self.name,
                data={
                    "source": from_addr,
                    "destination": to_addr,
                    "value_eth": value_eth,
                    "flow_paths_count": len(paths),
                    "splitting_analysis": splitting,
                    "tx_hash": tx_hash,
                },
            )
        return None

    def _check_mixer_interaction(
        self, from_addr: str, to_addr: str
    ) -> Optional[dict[str, Any]]:
        """Check if a transaction involves a known mixer.

        Args:
            from_addr: Sender address.
            to_addr: Recipient address.

        Returns:
            Mixer interaction details or None.
        """
        from_lower = from_addr.lower()
        to_lower = to_addr.lower()
        if to_lower in KNOWN_MIXERS:
            mixer = KNOWN_MIXERS[to_lower]
            self.mixer_interactions.append({
                "address": from_addr,
                "mixer": mixer["name"],
                "direction": "outgoing",
                "timestamp": datetime.utcnow().isoformat(),
            })
            return {
                "mixer_address": to_lower,
                "mixer_name": mixer["name"],
                "direction": "outgoing",
            }
        if from_lower in KNOWN_MIXERS:
            mixer = KNOWN_MIXERS[from_lower]
            self.mixer_interactions.append({
                "address": to_addr,
                "mixer": mixer["name"],
                "direction": "incoming",
                "timestamp": datetime.utcnow().isoformat(),
            })
            return {
                "mixer_address": from_lower,
                "mixer_name": mixer["name"],
                "direction": "incoming",
            }
        return None

    def _try_cluster_update(self, addr1: str, addr2: str) -> None:
        """Attempt to cluster two addresses based on transaction links.

        Args:
            addr1: First address.
            addr2: Second address.
        """
        pair = tuple(sorted([addr1.lower(), addr2.lower()]))
        count = self._address_link_count[pair]
        if count >= CLUSTER_MIN_SHARED_TXS:
            existing_cluster = None
            for cluster in self.clusters.values():
                if addr1.lower() in cluster.addresses or addr2.lower() in cluster.addresses:
                    existing_cluster = cluster
                    break
            if existing_cluster is None:
                cluster_id = hashlib.sha256(
                    f"{addr1}:{addr2}".encode()
                ).hexdigest()[:12]
                existing_cluster = WalletCluster(cluster_id)
                self.clusters[cluster_id] = existing_cluster
            existing_cluster.add_address(addr1)
            existing_cluster.add_address(addr2)
            existing_cluster.shared_tx_count = count
            existing_cluster.confidence = min(0.95, 0.3 + count * 0.1)

    async def analyze_wallet(self, address: str) -> dict[str, Any]:
        """Perform comprehensive forensic analysis on a wallet.

        Args:
            address: Wallet address to analyze.

        Returns:
            Forensic analysis results.
        """
        outgoing = self.flow_graph.get_outgoing(address)
        incoming = self.flow_graph.get_incoming(address)
        splitting = self.flow_graph.detect_splitting(address)
        consolidation = self.flow_graph.detect_consolidation(address)
        forward_paths = self.flow_graph.trace_forward(address, max_depth=3)
        backward_paths = self.flow_graph.trace_backward(address, max_depth=3)
        cluster_membership = None
        for cluster in self.clusters.values():
            if address.lower() in cluster.addresses:
                cluster_membership = {
                    "cluster_id": cluster.cluster_id,
                    "cluster_size": cluster.size,
                    "confidence": cluster.confidence,
                }
                break
        risk_factors = []
        if splitting["is_splitting"]:
            risk_factors.append("fund_splitting")
        if consolidation["is_consolidating"]:
            risk_factors.append("fund_consolidation")
        for interaction in self.mixer_interactions:
            if interaction.get("address", "").lower() == address.lower():
                risk_factors.append("mixer_user")
                break
        return {
            "address": address,
            "outgoing_count": len(outgoing),
            "incoming_count": len(incoming),
            "total_out_eth": self.flow_graph.address_totals_out.get(
                address.lower(), 0
            ),
            "total_in_eth": self.flow_graph.address_totals_in.get(
                address.lower(), 0
            ),
            "splitting_analysis": splitting,
            "consolidation_analysis": consolidation,
            "forward_paths": len(forward_paths),
            "backward_paths": len(backward_paths),
            "cluster": cluster_membership,
            "risk_factors": risk_factors,
            "risk_score": min(100.0, len(risk_factors) * 25),
        }
