"""Configuration management for Web3Sentinel.

Loads configuration from environment variables and .env files using
pydantic-settings, providing validated and typed configuration access
across all system components.
"""

from __future__ import annotations

from typing import Optional

try:
    from pydantic_settings import BaseSettings
except ImportError:
    from pydantic import BaseSettings  # type: ignore[no-redef]

from pydantic import ConfigDict, Field


class Web3SentinelSettings(BaseSettings):
    """Main application settings loaded from environment / .env file.

    Attributes:
        eth_rpc_url: Ethereum RPC endpoint.
        bsc_rpc_url: BSC RPC endpoint.
        polygon_rpc_url: Polygon RPC endpoint.
        arbitrum_rpc_url: Arbitrum RPC endpoint.
        optimism_rpc_url: Optimism RPC endpoint.
        avalanche_rpc_url: Avalanche RPC endpoint.
        llm_api_key: API key for LLM service.
        llm_base_url: LLM API base URL.
        llm_model: Default LLM model identifier.
        alert_webhook_url: Webhook URL for alert delivery.
        alert_email_enabled: Whether email alerts are enabled.
        alert_email_recipients: Comma-separated email recipients.
        redis_url: Redis connection URL.
        mempool_poll_interval: Seconds between mempool polls.
        block_poll_interval: Seconds between block polls.
        max_concurrent_scans: Maximum parallel scan operations.
        scan_batch_size: Transactions per scan batch.
        chainalysis_api_key: Chainalysis API key.
        etherscan_api_key: Etherscan API key.
        sanctions_list_url: OFAC sanctions list URL.
        aml_threshold_eth: ETH threshold for AML flagging.
        compliance_report_interval_hours: Hours between compliance reports.
        log_level: Logging level.
        log_file: Log file path.
    """

    model_config = ConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Chain RPC URLs
    eth_rpc_url: str = "https://eth-mainnet.g.alchemy.com/v2/demo"
    bsc_rpc_url: str = "https://bsc-dataseed.binance.org/"
    polygon_rpc_url: str = "https://polygon-rpc.com/"
    arbitrum_rpc_url: str = "https://arb1.arbitrum.io/rpc"
    optimism_rpc_url: str = "https://mainnet.optimism.io"
    avalanche_rpc_url: str = "https://api.avax.network/ext/bc/C/rpc"

    # LLM
    llm_api_key: str = "demo"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-4"

    # Alerting
    alert_webhook_url: str = ""
    alert_email_enabled: bool = False
    alert_email_recipients: str = ""

    # Database
    redis_url: str = "redis://localhost:6379/0"

    # Scanning
    mempool_poll_interval: int = Field(default=2, ge=1)
    block_poll_interval: int = Field(default=12, ge=1)
    max_concurrent_scans: int = Field(default=10, ge=1)
    scan_batch_size: int = Field(default=50, ge=1)

    # Threat Intel
    chainalysis_api_key: str = ""
    etherscan_api_key: str = ""
    tornado_cash_enabled: bool = True

    # Compliance
    sanctions_list_url: str = "https://api.ofac.com/sdn"
    aml_threshold_eth: float = Field(default=10.0, ge=0)
    compliance_report_interval_hours: int = Field(default=24, ge=1)

    # Logging
    log_level: str = "INFO"
    log_file: str = ""

    @property
    def chain_rpc_urls(self) -> dict[str, str]:
        """Get mapping of chain name to RPC URL.

        Returns:
            Dictionary mapping chain names to RPC endpoints.
        """
        return {
            "ethereum": self.eth_rpc_url,
            "bsc": self.bsc_rpc_url,
            "polygon": self.polygon_rpc_url,
            "arbitrum": self.arbitrum_rpc_url,
            "optimism": self.optimism_rpc_url,
            "avalanche": self.avalanche_rpc_url,
        }


# Singleton settings instance
_settings: Optional[Web3SentinelSettings] = None


def get_settings() -> Web3SentinelSettings:
    """Get or create the singleton settings instance.

    Returns:
        The application settings.
    """
    global _settings
    if _settings is None:
        _settings = Web3SentinelSettings()
    return _settings


def reload_settings() -> Web3SentinelSettings:
    """Force reload settings from environment.

    Returns:
        Fresh settings instance.
    """
    global _settings
    _settings = Web3SentinelSettings()
    return _settings
