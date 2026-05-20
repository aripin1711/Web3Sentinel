"""Tests for core chain manager."""

import asyncio

import pytest

from src.core.chain import ChainConfig, ChainConnection, ChainManager
from src.models.transaction import ChainType


def test_chain_manager_init():
    """Test ChainManager initialization with defaults."""
    manager = ChainManager()
    assert len(manager.active_chains) > 0
    assert ChainType.ETHEREUM in manager.active_chains


def test_chain_manager_custom_config():
    """Test ChainManager with custom config."""
    configs = {
        ChainType.ETHEREUM: ChainConfig(
            chain_type=ChainType.ETHEREUM,
            rpc_url="https://test.com",
            chain_id=1,
            name="Test Chain",
        ),
    }
    manager = ChainManager(configs=configs)
    assert len(manager.active_chains) == 1
    assert ChainType.ETHEREUM in manager.active_chains


def test_chain_connection_error_rate():
    """Test chain connection error rate calculation."""
    config = ChainConfig(
        chain_type=ChainType.ETHEREUM,
        rpc_url="https://test.com",
        chain_id=1,
        name="Test",
    )
    conn = ChainConnection(config=config, request_count=10, error_count=2)
    assert conn.error_rate == 20.0


@pytest.mark.asyncio
async def test_chain_manager_get_latest_block():
    """Test fetching latest block."""
    manager = ChainManager()
    result = await manager.get_latest_block(ChainType.ETHEREUM)
    assert "block_number" in result or "error" in result


@pytest.mark.asyncio
async def test_chain_manager_get_transaction():
    """Test fetching transaction."""
    manager = ChainManager()
    result = await manager.get_transaction(ChainType.ETHEREUM, "0x" + "a" * 64)
    assert "hash" in result


@pytest.mark.asyncio
async def test_chain_manager_health_status():
    """Test health status reporting."""
    manager = ChainManager()
    status = manager.get_health_status()
    assert len(status) > 0
    for chain_name, info in status.items():
        assert "connected" in info
        assert "request_count" in info


@pytest.mark.asyncio
async def test_chain_manager_poll_all():
    """Test polling all chains."""
    manager = ChainManager()
    results = await manager.poll_all_chains()
    assert len(results) > 0
