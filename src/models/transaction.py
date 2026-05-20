"""Transaction Pydantic models for Web3Sentinel.

Provides data models for blockchain transactions, token transfers,
and related on-chain activity across multiple EVM chains.
"""

from __future__ import annotations

import hashlib
import time
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class ChainType(str, Enum):
    """Supported EVM-compatible blockchain networks."""

    ETHEREUM = "ethereum"
    BSC = "bsc"
    POLYGON = "polygon"
    ARBITRUM = "arbitrum"
    OPTIMISM = "optimism"
    AVALANCHE = "avalanche"


class TransactionType(str, Enum):
    """Classification of transaction types detected on-chain."""

    TRANSFER = "transfer"
    SWAP = "swap"
    APPROVAL = "approval"
    FLASH_LOAN = "flash_loan"
    BRIDGE = "bridge"
    NFT_MINT = "nft_mint"
    NFT_TRANSFER = "nft_transfer"
    CONTRACT_DEPLOY = "contract_deploy"
    CONTRACT_CALL = "contract_call"
    GOVERNANCE = "governance"
    STAKE = "stake"
    UNSTAKE = "unstake"
    LIQUIDATION = "liquidation"
    UNKNOWN = "unknown"


class TokenStandard(str, Enum):
    """Token standards supported for analysis."""

    ERC20 = "erc20"
    ERC721 = "erc721"
    ERC1155 = "erc1155"
    NATIVE = "native"


class RiskLevel(str, Enum):
    """Risk severity levels for flagged activity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TokenInfo(BaseModel):
    """Information about a token involved in a transaction.

    Attributes:
        address: Contract address of the token.
        symbol: Token ticker symbol (e.g., ETH, USDC).
        name: Full token name.
        decimals: Number of decimal places.
        standard: Token standard (ERC20, ERC721, etc.).
        price_usd: Current USD price if available.
    """

    address: str = Field(..., description="Token contract address")
    symbol: str = Field(default="UNKNOWN", description="Token symbol")
    name: str = Field(default="Unknown Token", description="Token name")
    decimals: int = Field(default=18, ge=0, le=77)
    standard: TokenStandard = Field(default=TokenStandard.ERC20)
    price_usd: Optional[float] = Field(default=None, ge=0)


class LogEntry(BaseModel):
    """An event log emitted during transaction execution.

    Attributes:
        address: Contract that emitted the log.
        topics: Indexed event topics.
        data: Non-indexed event data.
        log_index: Position of log within transaction.
        event_name: Decoded event name if available.
    """

    address: str
    topics: list[str] = Field(default_factory=list)
    data: str = Field(default="")
    log_index: int = Field(default=0, ge=0)
    event_name: Optional[str] = None


class InternalTransaction(BaseModel):
    """An internal transaction (message call) within a transaction trace.

    Attributes:
        from_address: Sender of the internal call.
        to_address: Recipient of the internal call.
        value_wei: Value transferred in wei.
        gas_used: Gas consumed by the internal call.
        call_type: Type of internal call (call, delegatecall, etc.).
    """

    from_address: str
    to_address: str
    value_wei: int = Field(default=0, ge=0)
    gas_used: int = Field(default=0, ge=0)
    call_type: str = Field(default="call")


class Transaction(BaseModel):
    """Complete blockchain transaction model.

    Represents a single on-chain transaction with all metadata needed
    for security analysis, anomaly detection, and compliance screening.

    Attributes:
        hash: Transaction hash (unique identifier).
        chain: Blockchain network where tx was confirmed.
        block_number: Block number containing this tx.
        timestamp: Unix timestamp of the block.
        from_address: Sender address.
        to_address: Recipient address (None for contract creation).
        value_wei: Native token value in wei.
        value_eth: Native token value in human-readable format.
        gas_price: Gas price in wei.
        gas_used: Actual gas consumed.
        gas_limit: Gas limit set by sender.
        nonce: Sender nonce.
        status: 1 for success, 0 for revert.
        tx_type: Classified transaction type.
        method_id: First 4 bytes of calldata (function selector).
        method_name: Decoded function name if available.
        tokens_transferred: List of token transfers detected.
        logs: Event logs emitted.
        internal_txs: Internal transactions (if trace available).
        risk_score: Computed risk score 0-100.
        risk_flags: List of risk indicators found.
        raw_input: Raw calldata hex.
    """

    hash: str = Field(..., min_length=66, max_length=66)
    chain: ChainType
    block_number: int = Field(ge=0)
    timestamp: datetime
    from_address: str
    to_address: Optional[str] = None
    value_wei: int = Field(default=0, ge=0)
    value_eth: float = Field(default=0.0, ge=0)
    gas_price: int = Field(default=0, ge=0)
    gas_used: int = Field(default=0, ge=0)
    gas_limit: int = Field(default=0, ge=0)
    nonce: int = Field(default=0, ge=0)
    status: int = Field(default=1, ge=0, le=1)
    tx_type: TransactionType = Field(default=TransactionType.UNKNOWN)
    method_id: Optional[str] = None
    method_name: Optional[str] = None
    tokens_transferred: list[TokenTransfer] = Field(default_factory=list)
    logs: list[LogEntry] = Field(default_factory=list)
    internal_txs: list[InternalTransaction] = Field(default_factory=list)
    risk_score: float = Field(default=0.0, ge=0, le=100)
    risk_flags: list[str] = Field(default_factory=list)
    raw_input: str = Field(default="0x")

    @field_validator("hash")
    @classmethod
    def validate_hash(cls, v: str) -> str:
        """Ensure transaction hash starts with 0x prefix."""
        if not v.startswith("0x"):
            raise ValueError("Transaction hash must start with 0x")
        return v.lower()

    @property
    def fingerprint(self) -> str:
        """Generate a unique fingerprint for deduplication."""
        raw = f"{self.chain}:{self.hash}:{self.block_number}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @property
    def is_high_value(self) -> bool:
        """Check if this is a high-value transaction (>10 ETH equivalent)."""
        return self.value_eth > 10.0

    @property
    def involved_addresses(self) -> set[str]:
        """Get all unique addresses involved in this transaction."""
        addresses = {self.from_address}
        if self.to_address:
            addresses.add(self.to_address)
        for tok in self.tokens_transferred:
            addresses.add(tok.from_address)
            addresses.add(tok.to_address)
        return addresses


class TokenTransfer(BaseModel):
    """An ERC-20/721/1155 token transfer event.

    Attributes:
        token: Information about the transferred token.
        from_address: Sender address.
        to_address: Recipient address.
        amount_raw: Raw transfer amount (unadjusted for decimals).
        amount_human: Human-readable amount (adjusted for decimals).
        log_index: Index of the Transfer event log.
    """

    token: TokenInfo
    from_address: str
    to_address: str
    amount_raw: int = Field(default=0, ge=0)
    amount_human: float = Field(default=0.0, ge=0)
    log_index: int = Field(default=0, ge=0)


class MempoolTransaction(BaseModel):
    """A pending transaction from the mempool.

    Attributes:
        hash: Transaction hash.
        chain: Target blockchain.
        from_address: Sender address.
        to_address: Target address.
        value_wei: Value in wei.
        gas_price: Offered gas price.
        max_fee_per_gas: EIP-1559 max fee.
        max_priority_fee: EIP-1559 priority fee.
        nonce: Sender nonce.
        raw_data: Raw transaction data.
        timestamp_seen: When we first saw this tx in mempool.
        predicted_type: Preliminary classification.
    """

    hash: str
    chain: ChainType
    from_address: str
    to_address: Optional[str] = None
    value_wei: int = Field(default=0)
    gas_price: int = Field(default=0)
    max_fee_per_gas: Optional[int] = None
    max_priority_fee: Optional[int] = None
    nonce: int = Field(default=0)
    raw_data: str = Field(default="0x")
    timestamp_seen: datetime = Field(default_factory=datetime.utcnow)
    predicted_type: TransactionType = Field(default=TransactionType.UNKNOWN)


class BlockInfo(BaseModel):
    """Summary information about a blockchain block.

    Attributes:
        chain: Which chain this block belongs to.
        number: Block height.
        timestamp: Block timestamp.
        hash: Block hash.
        parent_hash: Parent block hash.
        gas_used: Total gas used.
        gas_limit: Block gas limit.
        base_fee: EIP-1559 base fee if applicable.
        tx_count: Number of transactions.
        miner: Block producer address.
    """

    chain: ChainType
    number: int = Field(ge=0)
    timestamp: datetime
    hash: str
    parent_hash: str
    gas_used: int = Field(ge=0)
    gas_limit: int = Field(ge=0)
    base_fee: Optional[int] = None
    tx_count: int = Field(default=0, ge=0)
    miner: str = ""


# Fix forward reference
Transaction.model_rebuild()
