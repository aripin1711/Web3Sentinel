"""Utility functions for hex data processing.

Provides helpers for parsing, validating, and converting hex-encoded
data commonly found in blockchain transactions and smart contracts.
"""

from __future__ import annotations

import re
from typing import Optional


# Known function selectors mapped to human-readable names
KNOWN_SELECTORS: dict[str, str] = {
    "0xa9059cbb": "transfer(address,uint256)",
    "0x23b872dd": "transferFrom(address,address,uint256)",
    "0x095ea7b3": "approve(address,uint256)",
    "0x1249c58b": "mint(address,uint256)",
    "0xa0712d68": "mint(uint256)",
    "0x40c10f19": "mint(address,uint256)",
    "0x42842e0e": "safeTransferFrom(address,address,uint256)",
    "0xb88d4fde": "safeTransferFrom(address,address,uint256,bytes)",
    "0xf305d719": "addLiquidityETH(...)",
    "0x02751cec": "removeLiquidity(...)",
    "0x38ed1739": "swapExactTokensForTokens(...)",
    "0x7ff36ab5": "swapExactETHForTokens(...)",
    "0x18cbafe5": "swapExactTokensForETH(...)",
    "0x5c11d795": "swapExactTokensForTokensSupportingFeeOnTransferTokens(...)",
    "0xfb3bdb41": "swapETHForExactTokens(...)",
    "0x3593564c": "execute(bytes,bytes[],uint256)",
    "0x5ae401dc": "multicall(uint256,bytes[])",
    "0x12fb68e0": "delegate(address)",
    "0xc3cda520": "delegateBySig(address,uint256,uint256,uint8,bytes32,bytes32)",
    "0x40e58ee5": "propose(address[],uint256[],bytes[],string)",
    "0x7d2f9f03": "castVote(uint256,bool)",
    "0x156e29f6": "initiateFlashLoan(address,uint256,bytes)",
    "0x2e1a7d4d": "withdraw(uint256)",
    "0xd0e30db0": "deposit()",
    "0x69328dec": "withdraw(address,uint256,uint256)",
    "0x8dbdbe6d": "deposit(address,uint256,address,uint16)",
    "0x2e95b6c8": "openPosition(...)",
    "0x463177a4": "closePosition(...)",
}


def ensure_hex_prefix(value: str) -> str:
    """Ensure a hex string has the 0x prefix.

    Args:
        value: Hex string to normalize.

    Returns:
        Hex string guaranteed to start with 0x.
    """
    if not value.startswith("0x"):
        return "0x" + value
    return value


def strip_hex_prefix(value: str) -> str:
    """Remove the 0x prefix from a hex string.

    Args:
        value: Hex string to strip prefix from.

    Returns:
        Hex string without 0x prefix.
    """
    if value.startswith("0x") or value.startswith("0X"):
        return value[2:]
    return value


def is_valid_address(address: str) -> bool:
    """Validate an Ethereum-style address.

    Args:
        address: Address string to validate.

    Returns:
        True if the address is a valid 20-byte hex address.
    """
    if not isinstance(address, str):
        return False
    pattern = r"^0x[0-9a-fA-F]{40}$"
    return bool(re.match(pattern, address))


def is_valid_tx_hash(tx_hash: str) -> bool:
    """Validate a transaction hash.

    Args:
        tx_hash: Transaction hash to validate.

    Returns:
        True if the hash is a valid 32-byte hex hash.
    """
    if not isinstance(tx_hash, str):
        return False
    pattern = r"^0x[0-9a-fA-F]{64}$"
    return bool(re.match(pattern, tx_hash))


def get_function_selector(input_data: str) -> Optional[str]:
    """Extract the 4-byte function selector from calldata.

    Args:
        input_data: Raw transaction calldata hex string.

    Returns:
        The 4-byte function selector (e.g., 0xa9059cbb), or None
        if the data is too short or empty.
    """
    clean = strip_hex_prefix(input_data)
    if len(clean) < 8:
        return None
    return "0x" + clean[:8].lower()


def identify_function(input_data: str) -> str:
    """Identify the function being called from calldata.

    Args:
        input_data: Raw transaction calldata hex string.

    Returns:
        Human-readable function signature or 'unknown()'.
    """
    selector = get_function_selector(input_data)
    if selector is None:
        return "unknown()"
    return KNOWN_SELECTORS.get(selector, f"unknown({selector})")


def decode_address_from_data(data: str, offset: int = 0) -> Optional[str]:
    """Decode an Ethereum address from ABI-encoded data.

    Args:
        data: Hex-encoded ABI data.
        offset: Byte offset where the address starts (0-indexed word).

    Returns:
        Decoded address string, or None if invalid.
    """
    clean = strip_hex_prefix(data)
    start = offset * 64  # Each ABI word is 32 bytes = 64 hex chars
    if start + 64 > len(clean):
        return None
    word = clean[start : start + 64]
    # Address is right-padded in 32-byte word, last 40 hex chars
    addr_hex = word[-40:]
    if not re.match(r"^[0-9a-fA-F]{40}$", addr_hex):
        return None
    return "0x" + addr_hex.lower()


def decode_uint256_from_data(data: str, offset: int = 0) -> int:
    """Decode a uint256 value from ABI-encoded data.

    Args:
        data: Hex-encoded ABI data.
        offset: Word offset (0-indexed).

    Returns:
        Decoded unsigned integer value.
    """
    clean = strip_hex_prefix(data)
    start = offset * 64
    if start + 64 > len(clean):
        return 0
    word = clean[start : start + 64]
    return int(word, 16)


def extract_transfer_params(input_data: str) -> Optional[dict]:
    """Extract parameters from an ERC-20 transfer call.

    Args:
        input_data: Raw calldata for a transfer(address,uint256) call.

    Returns:
        Dictionary with 'to' and 'amount' keys, or None if parsing fails.
    """
    selector = get_function_selector(input_data)
    if selector != "0xa9059cbb":
        return None
    clean = strip_hex_prefix(input_data)
    if len(clean) < 136:  # 8 (selector) + 64 (to) + 64 (amount)
        return None
    to_addr = decode_address_from_data(input_data[10:], offset=0)
    amount = decode_uint256_from_data(input_data[10:], offset=0)
    if to_addr is None:
        return None
    return {"to": to_addr, "amount": amount}


def extract_approval_params(input_data: str) -> Optional[dict]:
    """Extract parameters from an ERC-20 approve call.

    Args:
        input_data: Raw calldata for an approve(address,uint256) call.

    Returns:
        Dictionary with 'spender' and 'amount' keys, or None if parsing fails.
    """
    selector = get_function_selector(input_data)
    if selector != "0x095ea7b3":
        return None
    clean = strip_hex_prefix(input_data)
    if len(clean) < 136:
        return None
    spender = decode_address_from_data(input_data[10:], offset=0)
    amount = decode_uint256_from_data(input_data[10:], offset=0)
    if spender is None:
        return None
    return {"spender": spender, "amount": amount}


def is_zero_address(address: str) -> bool:
    """Check if an address is the zero address (burn address).

    Args:
        address: Address to check.

    Returns:
        True if the address is 0x0000...0000.
    """
    return address.lower() == "0x0000000000000000000000000000000000000000"


def shorten_address(address: str, chars: int = 4) -> str:
    """Shorten an address for display.

    Args:
        address: Full address string.
        chars: Number of characters to keep on each side.

    Returns:
        Shortened address like '0x1234...abcd'.
    """
    if len(address) <= 2 + chars * 2:
        return address
    return f"{address[: 2 + chars]}...{address[-chars:]}"


def wei_to_eth(wei: int) -> float:
    """Convert wei to ETH.

    Args:
        wei: Value in wei.

    Returns:
        Value in ETH.
    """
    return wei / 1e18


def eth_to_wei(eth: float) -> int:
    """Convert ETH to wei.

    Args:
        eth: Value in ETH.

    Returns:
        Value in wei (truncated to integer).
    """
    return int(eth * 1e18)


def format_token_amount(raw: int, decimals: int) -> float:
    """Format a raw token amount with decimal adjustment.

    Args:
        raw: Raw token amount.
        decimals: Number of decimal places for the token.

    Returns:
        Human-readable token amount.
    """
    return raw / (10**decimals)
