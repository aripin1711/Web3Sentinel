"""Tests for Compliance Reporter agent."""

import asyncio
from datetime import datetime

import pytest

from src.agents.compliance_reporter import (
    AMLAnalyzer,
    ComplianceReporter,
    SanctionsScreener,
)
from src.core.events import EventBus
from src.core.memory import SharedMemory
from src.models.report import (
    AMLFlag,
    ComplianceStatus,
    RiskCategory,
    SanctionsListType,
)


def test_sanctions_screener_clean_address():
    """Test sanctions screening of clean address."""
    screener = SanctionsScreener()
    result = screener.screen_address("0x" + "ff" * 20)
    assert result is None


def test_sanctions_screener_hit():
    """Test sanctions screening of sanctioned address."""
    screener = SanctionsScreener()
    result = screener.screen_address(
        "0x8576acc5c05d6ce88f4e49bf65bdf0c62f91353c"
    )
    assert result is not None
    assert result.list_type == SanctionsListType.OFAC_SDN


def test_aml_analyzer_large_transaction():
    """Test AML flagging for large transactions."""
    analyzer = AMLAnalyzer(aml_threshold_eth=10.0)
    tx_data = {
        "hash": "0x" + "a" * 64,
        "from_address": "0x" + "1" * 40,
        "to_address": "0x" + "2" * 40,
        "value_eth": 50.0,
        "chain": "ethereum",
        "timestamp": 1000,
    }
    flags = analyzer.analyze_transaction(tx_data)
    assert len(flags) > 0
    assert flags[0].category == RiskCategory.AML


def test_aml_analyzer_small_transaction():
    """Test that small transactions don't trigger AML flags."""
    analyzer = AMLAnalyzer(aml_threshold_eth=10.0)
    tx_data = {
        "hash": "0x" + "b" * 64,
        "from_address": "0x" + "3" * 40,
        "to_address": "0x" + "4" * 40,
        "value_eth": 0.5,
        "chain": "ethereum",
        "timestamp": 1000,
    }
    flags = analyzer.analyze_transaction(tx_data)
    assert len(flags) == 0


@pytest.mark.asyncio
async def test_compliance_reporter_init():
    """Test ComplianceReporter initialization."""
    memory = SharedMemory()
    bus = EventBus()
    reporter = ComplianceReporter(memory=memory, event_bus=bus)
    assert reporter.name == "ComplianceReporter"
    assert reporter.aml_threshold == 10.0
