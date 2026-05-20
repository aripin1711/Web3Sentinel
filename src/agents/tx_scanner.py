"""Transaction Scanner Agent for Web3Sentinel.

Monitors mempool and confirmed transactions across multiple EVM chains,
classifies transaction types, and flags suspicious activity for further
analysis by downstream agents.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from datetime import datetime
from typing import Any, Optional

from src.agents.base import BaseAgent
from src.core.chain import ChainManager, ChainType
from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory
from src.models.transaction import (
    BlockInfo,
    MempoolTransaction,
    TokenInfo,
    TokenTransfer,
    Transaction,
    TransactionType,
)
from src.utils.hex_utils import (
    extract_approval_params,
    extract_transfer_params,
    get_function_selector,
    identify_function,
    is_valid_address,
    wei_to_eth,
)

# Method signatures for transaction classification
FLASH_LOAN_SELECTORS = {
    "0x156e29f6",  # initiateFlashLoan
    "0xab9c4b5d",  # flashLoan
    "0x5cffe9de",  # flashLoan (Aave v2)
    "0xa415bcad",  # flashLoanSimple (Aave v3)
}

BRIDGE_SELECTORS = {
    "0x3593564c",  # execute (across bridge)
    "0x8271aa0a",  # depositToL2
    "0xdeb07d8e",  # depositNativeToken
}

APPROVAL_SELECTORS = {
    "0x095ea7b3",  # approve(address,uint256)
    "0xd505accf",  # permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
    "0x8f283970",  # approve(address,uint256) alt
}

KNOWN_DUSTING_THRESHOLD = 0.001  # ETH


class TransactionScanner(BaseAgent):
    """Transaction monitoring agent across EVM chains.

    Scans mempool and confirmed blocks for transactions, classifies
    them by type, extracts token transfer information, and performs
    initial risk flagging before passing to downstream agents.

    Attributes:
        chain_manager: Multi-chain RPC manager.
        scanned_hashes: Set of already-scanned tx hashes.
        pending_txs: Buffer of pending mempool transactions.
        scan_batch_size: Number of txs to process per batch.
    """

    def __init__(
        self,
        memory: SharedMemory,
        event_bus: EventBus,
        chain_manager: ChainManager,
        llm_client: Optional[LLMClient] = None,
        scan_batch_size: int = 50,
    ):
        """Initialize the Transaction Scanner.

        Args:
            memory: Shared memory store.
            event_bus: Event bus for publishing events.
            chain_manager: Multi-chain RPC manager.
            llm_client: Optional LLM client.
            scan_batch_size: Batch size for scanning.
        """
        super().__init__(
            name="TransactionScanner",
            description="Monitors mempool and confirmed txs across EVM chains",
            memory=memory,
            event_bus=event_bus,
            llm_client=llm_client,
        )
        self.chain_manager = chain_manager
        self.scanned_hashes: set[str] = set()
        self.pending_txs: list[MempoolTransaction] = []
        self.scan_batch_size = scan_batch_size
        self._block_cursor: dict[str, int] = {}
        self._high_value_threshold_eth = 10.0
        self._approval_max_amount = 2**256 - 1  # Unlimited approval

    async def setup(self) -> None:
        """Initialize scanner connections and block cursors."""
        for chain in self.chain_manager.active_chains:
            latest = await self.chain_manager.get_latest_block(chain)
            block_num = latest.get("block_number", 0)
            self._block_cursor[chain.value] = max(0, block_num - 10)
        self.logger.info(
            f"Scanner initialized for {len(self.chain_manager.active_chains)} chains"
        )

    async def cleanup(self) -> None:
        """Flush pending transactions and close connections."""
        self.logger.info(
            f"Scanner stopping. Scanned {len(self.scanned_hashes)} total transactions."
        )
        await self.memory.set(
            "scanner_total_scanned",
            len(self.scanned_hashes),
            namespace="stats",
        )

    def get_subscribed_events(self) -> list[EventType]:
        """Return event types this agent handles.

        Returns:
            List of EventType values.
        """
        return [EventType.MEMPOOL_TX]

    async def process_event(self, event: Event) -> Optional[Event]:
        """Process an incoming mempool transaction event.

        Args:
            event: The mempool transaction event.

        Returns:
            TX_DETECTED event if transaction is noteworthy.
        """
        tx_hash = event.data.get("hash", "")
        if tx_hash in self.scanned_hashes:
            return None
        self.scanned_hashes.add(tx_hash)
        chain_name = event.data.get("chain", "ethereum")
        try:
            chain_type = ChainType(chain_name)
        except ValueError:
            chain_type = ChainType.ETHEREUM
        raw_tx = await self.chain_manager.get_transaction(chain_type, tx_hash)
        if "error" in raw_tx:
            return None
        transaction = await self._parse_transaction(raw_tx, chain_type)
        if transaction is None:
            return None
        transaction = await self._classify_transaction(transaction)
        transaction = await self._assess_risk(transaction)
        await self._store_transaction(transaction)
        if transaction.risk_score >= 30.0 or transaction.tx_type in {
            TransactionType.FLASH_LOAN,
            TransactionType.APPROVAL,
        }:
            return Event(
                event_type=EventType.TX_DETECTED,
                source=self.name,
                data={
                    "transaction": transaction.model_dump(),
                    "risk_score": transaction.risk_score,
                    "risk_flags": transaction.risk_flags,
                    "tx_type": transaction.tx_type.value,
                },
            )
        return None

    async def scan_block(self, chain: ChainType, block_number: int) -> list[Transaction]:
        """Scan all transactions in a specific block.

        Args:
            chain: The blockchain network.
            block_number: Block height to scan.

        Returns:
            List of parsed and classified transactions.
        """
        block_data = await self.chain_manager.get_block_by_number(chain, block_number)
        transactions = []
        for tx_hash in block_data.get("transactions", []):
            raw_tx = await self.chain_manager.get_transaction(chain, tx_hash)
            if "error" in raw_tx:
                continue
            tx = await self._parse_transaction(raw_tx, chain)
            if tx is None:
                continue
            tx = await self._classify_transaction(tx)
            tx = await self._assess_risk(tx)
            transactions.append(tx)
            self.scanned_hashes.add(tx_hash)
        return transactions

    async def _parse_transaction(
        self, raw_tx: dict[str, Any], chain: ChainType
    ) -> Optional[Transaction]:
        """Parse raw transaction data into a Transaction model.

        Args:
            raw_tx: Raw transaction dictionary from RPC.
            chain: Blockchain network.

        Returns:
            Parsed Transaction or None if parsing fails.
        """
        try:
            tx_hash = raw_tx.get("hash", "0x" + "0" * 64)
            value_hex = raw_tx.get("value", "0x0")
            value_wei = int(value_hex, 16) if isinstance(value_hex, str) else int(value_hex)
            gas_price_hex = raw_tx.get("gasPrice", "0x0")
            gas_price = int(gas_price_hex, 16) if isinstance(gas_price_hex, str) else int(gas_price_hex)
            input_data = raw_tx.get("input", "0x")
            method_id = get_function_selector(input_data)
            method_name = identify_function(input_data)
            receipt = await self.chain_manager.get_transaction_receipt(chain, tx_hash)
            status_hex = receipt.get("status", "0x1")
            status = int(status_hex, 16) if isinstance(status_hex, str) else int(status_hex)
            gas_used_hex = receipt.get("gasUsed", "0x0")
            gas_used = int(gas_used_hex, 16) if isinstance(gas_used_hex, str) else int(gas_used_hex)
            return Transaction(
                hash=tx_hash,
                chain=chain,
                block_number=raw_tx.get("blockNumber", 0),
                timestamp=datetime.utcnow(),
                from_address=raw_tx.get("from", "0x0"),
                to_address=raw_tx.get("to"),
                value_wei=value_wei,
                value_eth=wei_to_eth(value_wei),
                gas_price=gas_price,
                gas_used=gas_used,
                gas_limit=int(raw_tx.get("gas", 0)),
                nonce=int(raw_tx.get("nonce", 0)),
                status=status,
                method_id=method_id,
                method_name=method_name,
                raw_input=input_data,
            )
        except Exception as e:
            self.logger.debug(f"Failed to parse transaction: {e}")
            return None

    async def _classify_transaction(self, tx: Transaction) -> Transaction:
        """Classify a transaction by type.

        Examines method selector, value, and patterns to determine
        what kind of transaction this is.

        Args:
            tx: Transaction to classify.

        Returns:
            Transaction with tx_type set.
        """
        if tx.method_id is None:
            if tx.value_eth > 0:
                tx.tx_type = TransactionType.TRANSFER
            else:
                tx.tx_type = TransactionType.CONTRACT_CALL
            return tx
        selector = tx.method_id.lower()
        if selector in FLASH_LOAN_SELECTORS:
            tx.tx_type = TransactionType.FLASH_LOAN
            tx.risk_flags.append("flash_loan_detected")
        elif selector in APPROVAL_SELECTORS:
            tx.tx_type = TransactionType.APPROVAL
            params = extract_approval_params(tx.raw_input)
            if params and params["amount"] >= self._approval_max_amount:
                tx.risk_flags.append("unlimited_approval")
        elif selector in BRIDGE_SELECTORS:
            tx.tx_type = TransactionType.BRIDGE
        elif selector in {"0xa9059cbb", "0x23b872dd"}:
            tx.tx_type = TransactionType.TRANSFER
        elif selector in {
            "0x38ed1739", "0x7ff36ab5", "0x18cbafe5",
            "0x5c11d795", "0xfb3bdb41",
        }:
            tx.tx_type = TransactionType.SWAP
        elif selector in {
            "0x42842e0e", "0xb88d4fde",
        }:
            tx.tx_type = TransactionType.NFT_TRANSFER
        elif selector in {"0x1249c58b", "0xa0712d68", "0x40c10f19"}:
            tx.tx_type = TransactionType.NFT_MINT
            if "mint" in tx.method_name.lower():
                tx.tx_type = TransactionType.NFT_MINT
        elif selector in {"0x69328dec", "0x2e95b6c8", "0x463177a4"}:
            tx.tx_type = TransactionType.SWAP
        elif tx.to_address is None:
            tx.tx_type = TransactionType.CONTRACT_DEPLOY
        elif tx.value_eth > 0 and tx.method_id == "0x":
            tx.tx_type = TransactionType.TRANSFER
        else:
            tx.tx_type = TransactionType.CONTRACT_CALL
        return tx

    async def _assess_risk(self, tx: Transaction) -> Transaction:
        """Perform initial risk assessment on a transaction.

        Evaluates multiple risk factors and computes a composite
        risk score from 0 (safe) to 100 (critical).

        Args:
            tx: Transaction to assess.

        Returns:
            Transaction with risk_score and risk_flags populated.
        """
        score = 0.0
        if tx.value_eth > 100:
            score += 25
            tx.risk_flags.append(f"high_value:{tx.value_eth:.2f}ETH")
        elif tx.value_eth > 10:
            score += 10
        if tx.tx_type == TransactionType.FLASH_LOAN:
            score += 30
            tx.risk_flags.append("flash_loan")
        if tx.tx_type == TransactionType.APPROVAL:
            score += 15
            if "unlimited_approval" in tx.risk_flags:
                score += 20
                tx.risk_flags.append("max_uint_approval")
        if tx.status == 0:
            score += 10
            tx.risk_flags.append("reverted")
        if tx.gas_used > 500000:
            score += 10
            tx.risk_flags.append(f"high_gas:{tx.gas_used}")
        if tx.value_eth < KNOWN_DUSTING_THRESHOLD and tx.value_eth > 0:
            score += 5
            tx.risk_flags.append("possible_dust_transfer")
        if tx.to_address and not is_valid_address(tx.to_address):
            score += 20
            tx.risk_flags.append("invalid_to_address")
        known_scam = await self.memory.get(
            tx.to_address or "", namespace="threat_addresses"
        )
        if known_scam:
            score += 40
            tx.risk_flags.append("known_scam_address")
        tx.risk_score = min(100.0, score)
        return tx

    async def _store_transaction(self, tx: Transaction) -> None:
        """Store transaction in shared memory for other agents.

        Args:
            tx: Transaction to store.
        """
        await self.memory.append_to_list(
            "recent_transactions",
            tx.model_dump(mode="json"),
            namespace="scanner",
            max_size=1000,
        )
        if tx.risk_score >= 50:
            await self.memory.append_to_list(
                "high_risk_transactions",
                tx.model_dump(mode="json"),
                namespace="scanner",
                max_size=500,
            )
        for addr in tx.involved_addresses:
            await self.memory.add_to_set(
                f"address_txs:{addr}",
                tx.hash,
                namespace="scanner",
            )

    async def run_scan_loop(self, duration_seconds: float = 60.0) -> None:
        """Run the main scanning loop for a specified duration.

        Args:
            duration_seconds: How long to run the scan loop.
        """
        end_time = time.monotonic() + duration_seconds
        while time.monotonic() < end_time and self.state.value == "running":
            for chain in self.chain_manager.active_chains:
                cursor = self._block_cursor.get(chain.value, 0)
                latest = await self.chain_manager.get_latest_block(chain)
                latest_block = latest.get("block_number", cursor)
                while cursor < latest_block:
                    await self.scan_block(chain, cursor)
                    cursor += 1
                self._block_cursor[chain.value] = cursor
            await asyncio.sleep(self.chain_manager.poll_interval)
