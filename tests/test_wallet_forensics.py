"""Tests for Wallet Forensics agent."""

import asyncio
from datetime import datetime

import pytest

from src.agents.wallet_forensics import (
    FundFlowEdge,
    FundFlowGraph,
    WalletCluster,
    WalletForensics,
)
from src.core.events import EventBus
from src.core.memory import SharedMemory


def test_fund_flow_graph_add_edge():
    """Test adding edges to fund flow graph."""
    graph = FundFlowGraph()
    edge = FundFlowEdge(
        from_addr="0x" + "a" * 40,
        to_addr="0x" + "b" * 40,
        value_eth=5.0,
        tx_hash="0x" + "c" * 64,
        timestamp=datetime.utcnow(),
    )
    graph.add_edge(edge)
    assert len(graph.edges) == 1
    assert len(graph.get_outgoing("0x" + "a" * 40)) == 1
    assert len(graph.get_incoming("0x" + "b" * 40)) == 1


def test_fund_flow_trace_forward():
    """Test forward fund tracing."""
    graph = FundFlowGraph()
    addr_a = "0x" + "a" * 40
    addr_b = "0x" + "b" * 40
    addr_c = "0x" + "c" * 40
    for src, dst in [(addr_a, addr_b), (addr_b, addr_c)]:
        edge = FundFlowEdge(
            from_addr=src,
            to_addr=dst,
            value_eth=1.0,
            tx_hash="0x" + "d" * 64,
            timestamp=datetime.utcnow(),
        )
        graph.add_edge(edge)
    paths = graph.trace_forward(addr_a, max_depth=5)
    assert len(paths) >= 1


def test_fund_flow_splitting_detection():
    """Test fund splitting detection."""
    graph = FundFlowGraph()
    source = "0x" + "a" * 40
    for i in range(6):
        edge = FundFlowEdge(
            from_addr=source,
            to_addr=f"0x{i:040x}",
            value_eth=1.0,
            tx_hash="0x" + "d" * 64,
            timestamp=datetime.utcnow(),
        )
        graph.add_edge(edge)
    result = graph.detect_splitting(source)
    assert result["is_splitting"] is True
    assert result["destination_count"] >= 5


def test_wallet_cluster():
    """Test WalletCluster functionality."""
    cluster = WalletCluster("test_cluster")
    cluster.add_address("0x" + "a" * 40)
    cluster.add_address("0x" + "b" * 40)
    assert cluster.size == 2


@pytest.mark.asyncio
async def test_wallet_forensics_init():
    """Test WalletForensics agent initialization."""
    memory = SharedMemory()
    bus = EventBus()
    agent = WalletForensics(memory=memory, event_bus=bus)
    assert agent.name == "WalletForensics"
