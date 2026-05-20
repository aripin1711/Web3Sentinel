"""Structured logging configuration for Web3Sentinel.

Provides consistent, structured logging across all agents and components
with support for JSON output, log levels, and contextual metadata.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime
from typing import Any, Optional


class StructuredFormatter(logging.Formatter):
    """Custom formatter that outputs structured JSON log entries.

    Attributes:
        include_timestamp: Whether to include ISO timestamp.
        include_module: Whether to include module name.
        extra_fields: Additional fields to include in every log entry.
    """

    def __init__(
        self,
        include_timestamp: bool = True,
        include_module: bool = True,
        extra_fields: Optional[dict[str, Any]] = None,
    ):
        """Initialize the structured formatter.

        Args:
            include_timestamp: Include ISO format timestamp.
            include_module: Include the source module name.
            extra_fields: Additional key-value pairs for every log.
        """
        super().__init__()
        self.include_timestamp = include_timestamp
        self.include_module = include_module
        self.extra_fields = extra_fields or {}

    def format(self, record: logging.LogRecord) -> str:
        """Format a log record as a JSON string.

        Args:
            record: The log record to format.

        Returns:
            JSON-formatted log string.
        """
        log_entry: dict[str, Any] = {
            "level": record.levelname,
            "message": record.getMessage(),
        }
        if self.include_timestamp:
            log_entry["timestamp"] = datetime.utcnow().isoformat()
        if self.include_module:
            log_entry["module"] = record.module
            log_entry["function"] = record.funcName
            log_entry["line"] = record.lineno
        for key, value in self.extra_fields.items():
            log_entry[key] = value
        if record.exc_info and record.exc_info[0] is not None:
            log_entry["exception"] = self.formatException(record.exc_info)
        if hasattr(record, "agent_name"):
            log_entry["agent"] = record.agent_name
        if hasattr(record, "chain"):
            log_entry["chain"] = record.chain
        if hasattr(record, "tx_hash"):
            log_entry["tx_hash"] = record.tx_hash
        return json.dumps(log_entry)


class AgentLogger:
    """Logger wrapper with agent context for structured logging.

    Attributes:
        agent_name: Name of the agent using this logger.
        logger: Underlying Python logger instance.
    """

    def __init__(self, agent_name: str, level: int = logging.INFO):
        """Initialize agent-specific logger.

        Args:
            agent_name: Name of the agent for log context.
            level: Logging level.
        """
        self.agent_name = agent_name
        self.logger = logging.getLogger(f"web3sentinel.{agent_name}")
        self.logger.setLevel(level)
        if not self.logger.handlers:
            handler = logging.StreamHandler(sys.stdout)
            handler.setFormatter(
                StructuredFormatter(
                    extra_fields={"service": "web3sentinel", "agent": agent_name}
                )
            )
            self.logger.addHandler(handler)

    def _log(self, level: int, msg: str, **kwargs: Any) -> None:
        """Internal log method that adds agent context.

        Args:
            level: Log level.
            msg: Log message.
            **kwargs: Additional context fields.
        """
        extra = {"agent_name": self.agent_name}
        extra.update(kwargs)
        self.logger.log(level, msg, extra=extra)

    def info(self, msg: str, **kwargs: Any) -> None:
        """Log an info-level message.

        Args:
            msg: Message to log.
            **kwargs: Additional context fields.
        """
        self._log(logging.INFO, msg, **kwargs)

    def warning(self, msg: str, **kwargs: Any) -> None:
        """Log a warning-level message.

        Args:
            msg: Message to log.
            **kwargs: Additional context fields.
        """
        self._log(logging.WARNING, msg, **kwargs)

    def error(self, msg: str, **kwargs: Any) -> None:
        """Log an error-level message.

        Args:
            msg: Message to log.
            **kwargs: Additional context fields.
        """
        self._log(logging.ERROR, msg, **kwargs)

    def debug(self, msg: str, **kwargs: Any) -> None:
        """Log a debug-level message.

        Args:
            msg: Message to log.
            **kwargs: Additional context fields.
        """
        self._log(logging.DEBUG, msg, **kwargs)

    def critical(self, msg: str, **kwargs: Any) -> None:
        """Log a critical-level message.

        Args:
            msg: Message to log.
            **kwargs: Additional context fields.
        """
        self._log(logging.CRITICAL, msg, **kwargs)

    def alert_detected(self, alert_id: str, severity: str, title: str) -> None:
        """Log a security alert detection.

        Args:
            alert_id: Unique alert identifier.
            severity: Alert severity level.
            title: Alert title.
        """
        self.info(
            f"Alert detected: {title}",
            alert_id=alert_id,
            severity=severity,
            event_type="alert_detected",
        )

    def transaction_processed(self, tx_hash: str, chain: str, risk_score: float) -> None:
        """Log a processed transaction.

        Args:
            tx_hash: Transaction hash.
            chain: Blockchain network.
            risk_score: Computed risk score.
        """
        self.info(
            f"Transaction processed: {tx_hash}",
            tx_hash=tx_hash,
            chain=chain,
            risk_score=risk_score,
            event_type="tx_processed",
        )

    def agent_started(self) -> None:
        """Log that an agent has started."""
        self.info(f"Agent {self.agent_name} started", event_type="agent_started")

    def agent_stopped(self) -> None:
        """Log that an agent has stopped."""
        self.info(f"Agent {self.agent_name} stopped", event_type="agent_stopped")


def setup_logging(level: str = "INFO", log_file: Optional[str] = None) -> None:
    """Configure global logging for Web3Sentinel.

    Args:
        level: Logging level string (DEBUG, INFO, WARNING, ERROR, CRITICAL).
        log_file: Optional file path for log output.
    """
    root_logger = logging.getLogger("web3sentinel")
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    root_logger.handlers.clear()
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(StructuredFormatter())
    root_logger.addHandler(console_handler)
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(StructuredFormatter())
        root_logger.addHandler(file_handler)
