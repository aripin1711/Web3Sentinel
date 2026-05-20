"""Tests for Transaction Scanner agent."""

import asyncio
from datetime import datetime

import pytest

from src.core.chain import ChainManager
from src.core.events import EventBus, EventType
from src.core.memory import SharedMemory
from src.models.transaction import ChainType, TransactionType


@pytest.fixture
def shared_memory():
    return SharedMemory()


@pytest.fixture
def event_bus():
    return EventBus()


@pytest.fixture
def chain_manager():
    return ChainManager()


@pytest.mark.asyncio
async def test_tx_scanner_init(shared_memory, event_bus, chain_manager):
    """Test TransactionScanner initialization."""
    from src.agents.tx_scanner import TransactionScanner

    scanner = TransactionScanner(
        memory=shared_memory,
        event_bus=event_bus,
        chain_manager=chain_manager,
    )
    assert scanner.name == "TransactionScanner"
    assert scanner.state.value == "initialized"


@pytest.mark.asyncio
async def test_tx_scanner_classify_transfer(shared_memory, event_bus, chain_manager):
    """Test transaction classification for transfers."""
    from src.agents.tx_scanner import TransactionScanner
    from src.models.transaction import Transaction

    scanner = TransactionScanner(
        memory=shared_memory,
        event_bus=event_bus,
        chain_manager=chain_manager,
    )
    tx = Transaction(
        hash="0x" + "a" * 64,
        chain=ChainType.ETHEREUM,
        block_number=100,
        timestamp=datetime.utcnow(),
        from_address="0x" + "1" * 40,
        to_address="0x" + "2" * 40,
        value_wei=int(5e18),
        value_eth=5.0,
        method_id=None,
    )
    result = await scanner._classify_transaction(tx)
    assert result.tx_type == TransactionType.TRANSFER


@pytest.mark.asyncio
async def test_tx_scanner_assess_risk_high_value(shared_memory, event_bus, chain_manager):
    """Test risk assessment for high-value transactions."""
    from src.agents.tx_scanner import TransactionScanner
    from src.models.transaction import Transaction

    scanner = TransactionScanner(
        memory=shared_memory,
        event_bus=event_bus,
        chain_manager=chain_manager,
    )
    tx = Transaction(
        hash="0x" + "b" * 64,
        chain=ChainType.ETHEREUM,
        block_number=200,
        timestamp=datetime.utcnow(),
        from_address="0x" + "1" * 40,
        to_address="0x" + "2" * 40,
        value_wei=int(150e18),
        value_eth=150.0,
        tx_type=TransactionType.TRANSFER,
    )
    result = await scanner._assess_risk(tx)
    assert result.risk_score > 0
    assert any("high_value" in flag for flag in result.risk_flags)
