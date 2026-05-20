"""Multi-chain RPC manager for Web3Sentinel.

Manages connections to multiple EVM-compatible blockchain RPC endpoints,
providing a unified interface for querying on-chain data across chains.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from src.models.transaction import ChainType


@dataclass
class ChainConfig:
    """Configuration for a single blockchain connection.

    Attributes:
        chain_type: The blockchain network identifier.
        rpc_url: RPC endpoint URL.
        chain_id: Numeric chain ID.
        name: Human-readable chain name.
        block_time: Average block time in seconds.
        native_symbol: Native token symbol.
        explorer_url: Block explorer base URL.
        ws_url: WebSocket RPC URL if available.
        max_requests_per_second: Rate limit.
        enabled: Whether this chain is active.
    """

    chain_type: ChainType
    rpc_url: str
    chain_id: int
    name: str
    block_time: float = 12.0
    native_symbol: str = "ETH"
    explorer_url: str = ""
    ws_url: Optional[str] = None
    max_requests_per_second: int = 50
    enabled: bool = True


@dataclass
class ChainConnection:
    """Active connection state for a blockchain.

    Attributes:
        config: Chain configuration.
        last_block: Most recent block number seen.
        last_poll: Timestamp of last poll.
        request_count: Total requests made.
        error_count: Total errors encountered.
        is_connected: Whether connection is healthy.
        latency_ms: Last measured RPC latency.
    """

    config: ChainConfig
    last_block: int = 0
    last_poll: float = 0.0
    request_count: int = 0
    error_count: int = 0
    is_connected: bool = False
    latency_ms: float = 0.0

    @property
    def error_rate(self) -> float:
        """Calculate the error rate as a percentage.

        Returns:
            Error rate between 0.0 and 100.0.
        """
        if self.request_count == 0:
            return 0.0
        return (self.error_count / self.request_count) * 100.0


# Default chain configurations for mainnet networks
DEFAULT_CHAIN_CONFIGS: dict[ChainType, ChainConfig] = {
    ChainType.ETHEREUM: ChainConfig(
        chain_type=ChainType.ETHEREUM,
        rpc_url="https://eth-mainnet.g.alchemy.com/v2/demo",
        chain_id=1,
        name="Ethereum Mainnet",
        block_time=12.0,
        native_symbol="ETH",
        explorer_url="https://etherscan.io",
    ),
    ChainType.BSC: ChainConfig(
        chain_type=ChainType.BSC,
        rpc_url="https://bsc-dataseed.binance.org/",
        chain_id=56,
        name="BNB Smart Chain",
        block_time=3.0,
        native_symbol="BNB",
        explorer_url="https://bscscan.com",
    ),
    ChainType.POLYGON: ChainConfig(
        chain_type=ChainType.POLYGON,
        rpc_url="https://polygon-rpc.com/",
        chain_id=137,
        name="Polygon PoS",
        block_time=2.0,
        native_symbol="MATIC",
        explorer_url="https://polygonscan.com",
    ),
    ChainType.ARBITRUM: ChainConfig(
        chain_type=ChainType.ARBITRUM,
        rpc_url="https://arb1.arbitrum.io/rpc",
        chain_id=42161,
        name="Arbitrum One",
        block_time=0.25,
        native_symbol="ETH",
        explorer_url="https://arbiscan.io",
    ),
    ChainType.OPTIMISM: ChainConfig(
        chain_type=ChainType.OPTIMISM,
        rpc_url="https://mainnet.optimism.io",
        chain_id=10,
        name="OP Mainnet",
        block_time=2.0,
        native_symbol="ETH",
        explorer_url="https://optimistic.etherscan.io",
    ),
    ChainType.AVALANCHE: ChainConfig(
        chain_type=ChainType.AVALANCHE,
        rpc_url="https://api.avax.network/ext/bc/C/rpc",
        chain_id=43114,
        name="Avalanche C-Chain",
        block_time=2.0,
        native_symbol="AVAX",
        explorer_url="https://snowtrace.io",
    ),
}


class ChainManager:
    """Multi-chain RPC connection manager.

    Manages connections to multiple blockchain networks, providing
    unified access to chain data with health monitoring and rate limiting.

    Attributes:
        connections: Active chain connections.
        poll_interval: Default polling interval in seconds.
    """

    def __init__(self, configs: Optional[dict[ChainType, ChainConfig]] = None):
        """Initialize the chain manager.

        Args:
            configs: Optional chain configurations. Uses defaults if None.
        """
        self.connections: dict[ChainType, ChainConnection] = {}
        self.poll_interval: float = 2.0
        source = configs or DEFAULT_CHAIN_CONFIGS
        for chain_type, config in source.items():
            if config.enabled:
                self.connections[chain_type] = ChainConnection(config=config)

    @property
    def active_chains(self) -> list[ChainType]:
        """Get list of active chain types.

        Returns:
            List of currently enabled chain types.
        """
        return list(self.connections.keys())

    def get_connection(self, chain: ChainType) -> Optional[ChainConnection]:
        """Get the connection for a specific chain.

        Args:
            chain: The blockchain network.

        Returns:
            ChainConnection if available, None otherwise.
        """
        return self.connections.get(chain)

    async def get_latest_block(self, chain: ChainType) -> dict[str, Any]:
        """Get the latest block number for a chain.

        Args:
            chain: The blockchain network.

        Returns:
            Dictionary with block number and timestamp.
        """
        conn = self.connections.get(chain)
        if conn is None:
            return {"error": f"Chain {chain.value} not configured"}
        start = time.monotonic()
        try:
            conn.request_count += 1
            # Simulate RPC call - in production, use web3.py
            mock_block = conn.last_block + 1
            conn.last_block = mock_block
            conn.last_poll = time.time()
            conn.is_connected = True
            conn.latency_ms = (time.monotonic() - start) * 1000
            return {
                "chain": chain.value,
                "block_number": mock_block,
                "timestamp": datetime.utcnow().isoformat(),
                "latency_ms": conn.latency_ms,
            }
        except Exception as e:
            conn.error_count += 1
            conn.is_connected = False
            return {"error": str(e), "chain": chain.value}

    async def get_block_by_number(
        self, chain: ChainType, block_number: int
    ) -> dict[str, Any]:
        """Fetch a specific block by number.

        Args:
            chain: The blockchain network.
            block_number: Block height to fetch.

        Returns:
            Block data dictionary.
        """
        conn = self.connections.get(chain)
        if conn is None:
            return {"error": f"Chain {chain.value} not configured"}
        conn.request_count += 1
        return {
            "chain": chain.value,
            "number": block_number,
            "timestamp": datetime.utcnow().isoformat(),
            "transactions": [],
            "gas_used": 0,
            "gas_limit": 30000000,
        }

    async def get_transaction(self, chain: ChainType, tx_hash: str) -> dict[str, Any]:
        """Fetch transaction details by hash.

        Args:
            chain: The blockchain network.
            tx_hash: Transaction hash to fetch.

        Returns:
            Transaction data dictionary.
        """
        conn = self.connections.get(chain)
        if conn is None:
            return {"error": f"Chain {chain.value} not configured"}
        conn.request_count += 1
        return {
            "hash": tx_hash,
            "chain": chain.value,
            "block_number": conn.last_block,
            "from": "0x0000000000000000000000000000000000000000",
            "to": "0x0000000000000000000000000000000000000000",
            "value": "0x0",
            "gas": 21000,
            "gasPrice": "0x0",
            "input": "0x",
            "status": "0x1",
        }

    async def get_transaction_receipt(
        self, chain: ChainType, tx_hash: str
    ) -> dict[str, Any]:
        """Fetch transaction receipt.

        Args:
            chain: The blockchain network.
            tx_hash: Transaction hash.

        Returns:
            Receipt data dictionary.
        """
        conn = self.connections.get(chain)
        if conn is None:
            return {"error": f"Chain {chain.value} not configured"}
        conn.request_count += 1
        return {
            "transactionHash": tx_hash,
            "status": "0x1",
            "gasUsed": "0x5208",
            "logs": [],
            "contractAddress": None,
        }

    async def get_code(self, chain: ChainType, address: str) -> str:
        """Get the bytecode at an address.

        Args:
            chain: The blockchain network.
            address: Contract address.

        Returns:
            Hex-encoded bytecode string.
        """
        conn = self.connections.get(chain)
        if conn is None:
            return "0x"
        conn.request_count += 1
        return "0x"

    async def get_balance(self, chain: ChainType, address: str) -> int:
        """Get native token balance for an address.

        Args:
            chain: The blockchain network.
            address: Wallet address.

        Returns:
            Balance in wei.
        """
        conn = self.connections.get(chain)
        if conn is None:
            return 0
        conn.request_count += 1
        return 0

    def get_health_status(self) -> dict[str, Any]:
        """Get health status of all chain connections.

        Returns:
            Dictionary with health info per chain.
        """
        status = {}
        for chain_type, conn in self.connections.items():
            status[chain_type.value] = {
                "connected": conn.is_connected,
                "last_block": conn.last_block,
                "latency_ms": conn.latency_ms,
                "request_count": conn.request_count,
                "error_count": conn.error_count,
                "error_rate": conn.error_rate,
            }
        return status

    async def poll_all_chains(self) -> dict[str, dict[str, Any]]:
        """Poll all active chains for their latest block.

        Returns:
            Dictionary mapping chain name to latest block data.
        """
        results = {}
        tasks = []
        for chain_type in self.connections:
            tasks.append(self.get_latest_block(chain_type))
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        for chain_type, response in zip(self.connections.keys(), responses):
            if isinstance(response, Exception):
                results[chain_type.value] = {"error": str(response)}
            else:
                results[chain_type.value] = response
        return results
