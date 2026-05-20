"""Tests for Threat Intelligence agent."""

import asyncio

import pytest

from src.agents.threat_intel import ThreatDatabase, ThreatIntelligence
from src.core.events import EventBus, EventType
from src.core.memory import SharedMemory
from src.models.threat import (
    ThreatConfidence,
    ThreatIndicator,
    ThreatSource,
    ThreatType,
)


def test_threat_database_init():
    """Test ThreatDatabase loads initial data."""
    db = ThreatDatabase()
    stats = db.get_stats()
    assert stats["total_indicators"] > 0
    assert stats["exploit_signatures"] > 0


def test_threat_database_lookup_address():
    """Test address lookup in threat database."""
    db = ThreatDatabase()
    # The burn address is in the initial data
    result = db.lookup_address("0x000000000000000000000000000000000000dead")
    assert result is not None
    assert result.threat_type == ThreatType.SCAM_ADDRESS


def test_threat_database_lookup_unknown():
    """Test lookup of unknown address."""
    db = ThreatDatabase()
    result = db.lookup_address("0x" + "ff" * 20)
    assert result is None


def test_threat_database_add_indicator():
    """Test adding a custom threat indicator."""
    db = ThreatDatabase()
    initial_count = len(db.indicators)
    indicator = ThreatIndicator(
        threat_type=ThreatType.PHISHING,
        value="0x" + "aa" * 20,
        indicator_type="address",
        confidence=ThreatConfidence.HIGH,
        source=ThreatSource.MANUAL,
        description="Test phishing address",
    )
    db.add_indicator(indicator)
    assert len(db.indicators) == initial_count + 1
    assert db.lookup_address("0x" + "aa" * 20) is not None


def test_threat_database_function_selector():
    """Test exploit signature matching."""
    db = ThreatDatabase()
    # Reentrancy attack selector
    matches = db.check_function_selector("0x6a761202")
    assert len(matches) > 0


@pytest.mark.asyncio
async def test_threat_intel_init():
    """Test ThreatIntelligence agent initialization."""
    memory = SharedMemory()
    bus = EventBus()
    agent = ThreatIntelligence(memory=memory, event_bus=bus)
    assert agent.name == "ThreatIntelligence"
    assert len(agent.threat_db.indicators) > 0
