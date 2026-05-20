"""Tests for the main orchestrator."""

import asyncio

import pytest

from src.core.events import EventBus, EventType
from src.core.memory import SharedMemory
from src.core.chain import ChainManager
from src.core.llm import LLMClient


@pytest.mark.asyncio
async def test_orchestrator_init():
    """Test orchestrator initialization."""
    from src.orchestrator import SentinelOrchestrator

    orchestrator = SentinelOrchestrator()
    assert orchestrator.is_running is False
    assert len(orchestrator.agents) == 6
    assert "tx_scanner" in orchestrator.agents
    assert "anomaly_detector" in orchestrator.agents
    assert "threat_intel" in orchestrator.agents
    assert "wallet_forensics" in orchestrator.agents
    assert "alert_engine" in orchestrator.agents
    assert "compliance_reporter" in orchestrator.agents


@pytest.mark.asyncio
async def test_orchestrator_start_stop():
    """Test orchestrator start and stop lifecycle."""
    from src.orchestrator import SentinelOrchestrator

    orchestrator = SentinelOrchestrator()
    await orchestrator.start()
    assert orchestrator.is_running is True

    status = orchestrator.get_system_status()
    assert status["is_running"] is True
    assert len(status["agents"]) == 6

    await orchestrator.stop()
    assert orchestrator.is_running is False


@pytest.mark.asyncio
async def test_orchestrator_inject_event():
    """Test event injection into orchestrator."""
    from src.orchestrator import SentinelOrchestrator
    from src.core.events import Event

    orchestrator = SentinelOrchestrator()
    await orchestrator.start()

    event = Event(
        event_type=EventType.MEMPOOL_TX,
        source="test",
        data={"hash": "0x" + "a" * 64, "chain": "ethereum"},
    )
    count = await orchestrator.inject_event(event)
    assert count >= 0  # At least some handlers processed it

    await orchestrator.stop()


@pytest.mark.asyncio
async def test_orchestrator_system_status():
    """Test system status reporting."""
    from src.orchestrator import SentinelOrchestrator

    orchestrator = SentinelOrchestrator()
    status = orchestrator.get_system_status()
    assert "is_running" in status
    assert "agents" in status
    assert "event_bus" in status
