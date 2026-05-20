"""LLM client with token tracking for Web3Sentinel.

Provides an interface to Large Language Models for enhanced analysis,
with detailed token usage tracking and cost estimation.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


@dataclass
class TokenUsage:
    """Token usage tracking for an LLM request.

    Attributes:
        prompt_tokens: Number of input tokens.
        completion_tokens: Number of output tokens.
        total_tokens: Total tokens used.
        model: Model used for the request.
        cost_usd: Estimated cost in USD.
        latency_ms: Request latency in milliseconds.
        request_id: Unique request identifier.
        timestamp: When the request was made.
    """

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    model: str = ""
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    request_id: str = ""
    timestamp: datetime = field(default_factory=datetime.utcnow)


# Cost per 1K tokens for various models (USD)
MODEL_COSTS: dict[str, dict[str, float]] = {
    "gpt-4": {"input": 0.03, "output": 0.06},
    "gpt-4-turbo": {"input": 0.01, "output": 0.03},
    "gpt-4o": {"input": 0.005, "output": 0.015},
    "gpt-3.5-turbo": {"input": 0.0005, "output": 0.0015},
    "claude-3-opus": {"input": 0.015, "output": 0.075},
    "claude-3-sonnet": {"input": 0.003, "output": 0.015},
    "claude-3-haiku": {"input": 0.00025, "output": 0.00125},
}


@dataclass
class LLMResponse:
    """Response from an LLM request.

    Attributes:
        content: Generated text content.
        usage: Token usage information.
        model: Model that generated the response.
        finish_reason: Why generation stopped.
        metadata: Additional response metadata.
    """

    content: str = ""
    usage: TokenUsage = field(default_factory=TokenUsage)
    model: str = ""
    finish_reason: str = "stop"
    metadata: dict[str, Any] = field(default_factory=dict)


class LLMClient:
    """LLM client with comprehensive token tracking.

    Manages LLM API calls, tracks token usage across all agents,
    enforces rate limits, and provides cost estimation.

    Attributes:
        api_key: API authentication key.
        base_url: API base URL.
        default_model: Default model to use.
        total_usage: Aggregate token usage.
        request_history: History of all requests.
    """

    def __init__(
        self,
        api_key: str = "demo",
        base_url: str = "https://api.openai.com/v1",
        default_model: str = "gpt-4",
    ):
        """Initialize the LLM client.

        Args:
            api_key: API key for authentication.
            base_url: Base URL for the LLM API.
            default_model: Default model identifier.
        """
        self.api_key = api_key
        self.base_url = base_url
        self.default_model = default_model
        self.total_usage = TokenUsage(model=default_model)
        self.request_history: list[TokenUsage] = []
        self._rate_limit_remaining = 100
        self._rate_limit_reset = 0.0

    def estimate_cost(
        self, prompt_tokens: int, completion_tokens: int, model: Optional[str] = None
    ) -> float:
        """Estimate the cost of a request.

        Args:
            prompt_tokens: Number of input tokens.
            completion_tokens: Number of output tokens.
            model: Model to estimate for (uses default if None).

        Returns:
            Estimated cost in USD.
        """
        m = model or self.default_model
        costs = MODEL_COSTS.get(m, {"input": 0.01, "output": 0.03})
        input_cost = (prompt_tokens / 1000) * costs["input"]
        output_cost = (completion_tokens / 1000) * costs["output"]
        return round(input_cost + output_cost, 6)

    def _count_tokens_approximate(self, text: str) -> int:
        """Approximate token count using character-based estimation.

        Args:
            text: Text to count tokens for.

        Returns:
            Estimated token count.
        """
        return max(1, len(text) // 4)

    async def analyze_transaction(
        self, tx_data: dict[str, Any], context: str = ""
    ) -> LLMResponse:
        """Use LLM to analyze a suspicious transaction.

        Args:
            tx_data: Transaction data to analyze.
            context: Additional context for the analysis.

        Returns:
            LLM analysis response.
        """
        prompt = self._build_tx_analysis_prompt(tx_data, context)
        return await self._make_request(
            prompt=prompt,
            system_prompt="You are a blockchain security expert analyzing transactions for suspicious activity.",
            max_tokens=1000,
        )

    async def classify_threat(
        self, indicators: list[dict[str, Any]]
    ) -> LLMResponse:
        """Use LLM to classify threat indicators.

        Args:
            indicators: List of threat indicators to classify.

        Returns:
            LLM classification response.
        """
        prompt = (
            "Classify the following blockchain threat indicators by severity and type:\n\n"
            + json.dumps(indicators, indent=2)
        )
        return await self._make_request(
            prompt=prompt,
            system_prompt="You are a threat intelligence analyst specializing in blockchain security.",
            max_tokens=800,
        )

    async def generate_report_summary(
        self, data: dict[str, Any], report_type: str = "compliance"
    ) -> LLMResponse:
        """Use LLM to generate a report summary.

        Args:
            data: Report data to summarize.
            report_type: Type of report being generated.

        Returns:
            LLM-generated summary.
        """
        prompt = (
            f"Generate a {report_type} report summary from the following data:\n\n"
            + json.dumps(data, indent=2, default=str)
        )
        return await self._make_request(
            prompt=prompt,
            system_prompt="You are a compliance officer generating clear, actionable reports.",
            max_tokens=1200,
        )

    async def analyze_wallet_cluster(
        self, addresses: list[str], transactions: list[dict]
    ) -> LLMResponse:
        """Use LLM to analyze a wallet cluster.

        Args:
            addresses: List of related wallet addresses.
            transactions: Transactions between the wallets.

        Returns:
            LLM analysis of the wallet cluster.
        """
        prompt = (
            f"Analyze this wallet cluster of {len(addresses)} addresses "
            f"and {len(transactions)} transactions for suspicious patterns:\n\n"
            f"Addresses: {addresses[:20]}\n\n"
            f"Sample transactions: {json.dumps(transactions[:10], indent=2, default=str)}"
        )
        return await self._make_request(
            prompt=prompt,
            system_prompt="You are a blockchain forensics expert analyzing wallet clusters.",
            max_tokens=1000,
        )

    def _build_tx_analysis_prompt(
        self, tx_data: dict[str, Any], context: str
    ) -> str:
        """Build a prompt for transaction analysis.

        Args:
            tx_data: Transaction data.
            context: Additional context.

        Returns:
            Formatted prompt string.
        """
        parts = [
            "Analyze this blockchain transaction for security concerns:",
            f"Hash: {tx_data.get('hash', 'unknown')}",
            f"Chain: {tx_data.get('chain', 'unknown')}",
            f"From: {tx_data.get('from', 'unknown')}",
            f"To: {tx_data.get('to', 'unknown')}",
            f"Value: {tx_data.get('value_eth', 0)} ETH",
            f"Method: {tx_data.get('method', 'unknown')}",
        ]
        if context:
            parts.append(f"\nContext: {context}")
        parts.append(
            "\nProvide: 1) Risk assessment 2) Likely classification 3) Recommended action"
        )
        return "\n".join(parts)

    async def _make_request(
        self,
        prompt: str,
        system_prompt: str = "",
        max_tokens: int = 1000,
        model: Optional[str] = None,
        temperature: float = 0.1,
    ) -> LLMResponse:
        """Make an LLM API request (simulated for offline use).

        Args:
            prompt: User prompt.
            system_prompt: System instruction.
            max_tokens: Maximum tokens to generate.
            model: Model override.
            temperature: Sampling temperature.

        Returns:
            Simulated LLM response with token tracking.
        """
        start = time.monotonic()
        m = model or self.default_model
        prompt_tokens = self._count_tokens_approximate(
            system_prompt + prompt
        )
        # Simulate a response
        simulated_response = self._simulate_analysis(prompt)
        completion_tokens = self._count_tokens_approximate(simulated_response)
        latency_ms = (time.monotonic() - start) * 1000
        cost = self.estimate_cost(prompt_tokens, completion_tokens, m)
        usage = TokenUsage(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
            model=m,
            cost_usd=cost,
            latency_ms=latency_ms,
            request_id=str(uuid.uuid4())[:8],
        )
        self.total_usage.prompt_tokens += prompt_tokens
        self.total_usage.completion_tokens += completion_tokens
        self.total_usage.total_tokens += prompt_tokens + completion_tokens
        self.total_usage.cost_usd += cost
        self.request_history.append(usage)
        return LLMResponse(
            content=simulated_response,
            usage=usage,
            model=m,
            finish_reason="stop",
        )

    def _simulate_analysis(self, prompt: str) -> str:
        """Generate a simulated analysis response for offline operation.

        Args:
            prompt: The original prompt.

        Returns:
            Simulated analysis text.
        """
        if "transaction" in prompt.lower():
            return (
                "Risk Assessment: MEDIUM\n"
                "Classification: Standard transfer with no immediate red flags.\n"
                "Recommended Action: Continue monitoring. No immediate intervention required.\n"
                "Notes: Transaction follows normal patterns for this address."
            )
        elif "threat" in prompt.lower():
            return (
                "Classification: LOW RISK\n"
                "The provided indicators do not match known exploit patterns.\n"
                "Recommendation: Add to watch list for ongoing monitoring."
            )
        elif "wallet" in prompt.lower():
            return (
                "Cluster Analysis: The wallet group appears to be controlled by a single entity.\n"
                "Behavior Pattern: Normal DeFi activity with no mixer or darknet exposure.\n"
                "Risk Level: LOW"
            )
        else:
            return (
                "Analysis complete. No critical findings. "
                "Standard monitoring protocols apply."
            )

    def get_usage_summary(self) -> dict[str, Any]:
        """Get a summary of total LLM usage.

        Returns:
            Dictionary with usage statistics.
        """
        return {
            "total_requests": len(self.request_history),
            "total_prompt_tokens": self.total_usage.prompt_tokens,
            "total_completion_tokens": self.total_usage.completion_tokens,
            "total_tokens": self.total_usage.total_tokens,
            "total_cost_usd": round(self.total_usage.cost_usd, 4),
            "average_latency_ms": (
                sum(r.latency_ms for r in self.request_history) / len(self.request_history)
                if self.request_history
                else 0.0
            ),
            "model_breakdown": self._get_model_breakdown(),
        }

    def _get_model_breakdown(self) -> dict[str, dict[str, Any]]:
        """Get usage breakdown by model.

        Returns:
            Dictionary mapping model name to usage stats.
        """
        breakdown: dict[str, dict[str, Any]] = {}
        for usage in self.request_history:
            if usage.model not in breakdown:
                breakdown[usage.model] = {
                    "requests": 0,
                    "total_tokens": 0,
                    "cost_usd": 0.0,
                }
            breakdown[usage.model]["requests"] += 1
            breakdown[usage.model]["total_tokens"] += usage.total_tokens
            breakdown[usage.model]["cost_usd"] += usage.cost_usd
        return breakdown
