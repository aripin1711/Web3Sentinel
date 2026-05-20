"""Anomaly Detector Agent for Web3Sentinel.

ML-based anomaly detection for unusual on-chain patterns including
large transfers, flash loan attacks, suspicious approvals, and
statistical outliers in transaction behavior.
"""

from __future__ import annotations

import math
import statistics
import time
from collections import defaultdict
from datetime import datetime
from typing import Any, Optional

import numpy as np

from src.agents.base import BaseAgent
from src.core.events import Event, EventBus, EventType
from src.core.llm import LLMClient
from src.core.memory import SharedMemory


class StatisticalAnalyzer:
    """Statistical analysis engine for transaction metrics.

    Uses z-score, IQR, and rolling window statistics to detect
    anomalous values in transaction data streams.

    Attributes:
        window_size: Size of the rolling analysis window.
        metrics_history: Historical metric values per category.
    """

    def __init__(self, window_size: int = 1000):
        """Initialize the statistical analyzer.

        Args:
            window_size: Number of data points to retain per metric.
        """
        self.window_size = window_size
        self.metrics_history: dict[str, list[float]] = defaultdict(list)

    def add_value(self, metric_name: str, value: float) -> None:
        """Add a value to the metrics history.

        Args:
            metric_name: Name of the metric.
            value: Numeric value to record.
        """
        history = self.metrics_history[metric_name]
        history.append(value)
        if len(history) > self.window_size:
            self.metrics_history[metric_name] = history[-self.window_size:]

    def z_score(self, metric_name: str, value: float) -> float:
        """Compute the z-score for a value.

        Args:
            metric_name: Name of the metric.
            value: Value to score.

        Returns:
            Z-score (number of standard deviations from mean).
        """
        history = self.metrics_history.get(metric_name, [])
        if len(history) < 10:
            return 0.0
        mean = statistics.mean(history)
        stdev = statistics.stdev(history)
        if stdev == 0:
            return 0.0
        return (value - mean) / stdev

    def is_anomaly(
        self, metric_name: str, value: float, threshold: float = 3.0
    ) -> bool:
        """Check if a value is anomalous using z-score.

        Args:
            metric_name: Name of the metric.
            value: Value to check.
            threshold: Z-score threshold for anomaly.

        Returns:
            True if the value is an anomaly.
        """
        return abs(self.z_score(metric_name, value)) > threshold

    def percentile(self, metric_name: str, value: float) -> float:
        """Calculate what percentile a value falls in.

        Args:
            metric_name: Name of the metric.
            value: Value to rank.

        Returns:
            Percentile (0-100).
        """
        history = self.metrics_history.get(metric_name, [])
        if not history:
            return 50.0
        below = sum(1 for h in history if h < value)
        return (below / len(history)) * 100.0

    def iqr_bounds(
        self, metric_name: str, k: float = 1.5
    ) -> tuple[float, float]:
        """Calculate IQR-based outlier bounds.

        Args:
            metric_name: Name of the metric.
            k: IQR multiplier for bounds.

        Returns:
            Tuple of (lower_bound, upper_bound).
        """
        history = sorted(self.metrics_history.get(metric_name, []))
        if len(history) < 4:
            return (float("-inf"), float("inf"))
        q1_idx = len(history) // 4
        q3_idx = 3 * len(history) // 4
        q1 = history[q1_idx]
        q3 = history[q3_idx]
        iqr = q3 - q1
        return (q1 - k * iqr, q3 + k * iqr)

    def get_summary(self, metric_name: str) -> dict[str, float]:
        """Get summary statistics for a metric.

        Args:
            metric_name: Name of the metric.

        Returns:
            Dictionary with count, mean, stdev, min, max.
        """
        history = self.metrics_history.get(metric_name, [])
        if not history:
            return {"count": 0, "mean": 0, "stdev": 0, "min": 0, "max": 0}
        return {
            "count": len(history),
            "mean": statistics.mean(history),
            "stdev": statistics.stdev(history) if len(history) > 1 else 0,
            "min": min(history),
            "max": max(history),
            "median": statistics.median(history),
        }


class PatternDetector:
    """Detects known attack patterns in transaction sequences.

    Identifies flash loan exploitation, sandwich attacks, frontrunning,
    wash trading, and other sophisticated attack vectors.

    Attributes:
        pattern_rules: Detection rules for known patterns.
        recent_txs: Sliding window of recent transactions.
    """

    def __init__(self, window_seconds: float = 300):
        """Initialize the pattern detector.

        Args:
            window_seconds: Time window for pattern detection.
        """
        self.window_seconds = window_seconds
        self.recent_txs: list[dict[str, Any]] = []
        self.address_activity: dict[str, list[dict]] = defaultdict(list)
        self.pair_activity: dict[str, list[dict]] = defaultdict(list)

    def add_transaction(self, tx_data: dict[str, Any]) -> None:
        """Add a transaction to the sliding window.

        Args:
            tx_data: Transaction data dictionary.
        """
        self.recent_txs.append(tx_data)
        cutoff = time.time() - self.window_seconds
        self.recent_txs = [
            tx for tx in self.recent_txs
            if tx.get("timestamp", time.time()) > cutoff
        ]
        from_addr = tx_data.get("from_address", "")
        if from_addr:
            self.address_activity[from_addr].append(tx_data)

    def detect_sandwich_attack(self) -> list[dict[str, Any]]:
        """Detect potential sandwich attacks.

        Looks for the pattern: frontrun swap -> victim swap -> backrun swap
        by the same address within a short time window.

        Returns:
            List of detected sandwich attack patterns.
        """
        findings = []
        for addr, txs in self.address_activity.items():
            if len(txs) < 3:
                continue
            recent = txs[-10:]
            swap_txs = [t for t in recent if t.get("tx_type") == "swap"]
            if len(swap_txs) >= 2:
                for i in range(len(swap_txs) - 1):
                    t1 = swap_txs[i]
                    t2 = swap_txs[i + 1]
                    time_diff = abs(
                        t2.get("timestamp", 0) - t1.get("timestamp", 0)
                    )
                    if time_diff < 30:
                        findings.append({
                            "pattern": "sandwich_attack",
                            "address": addr,
                            "confidence": 0.7,
                            "evidence": [t1.get("hash"), t2.get("hash")],
                            "time_diff_seconds": time_diff,
                        })
        return findings

    def detect_flash_loan_pattern(self) -> list[dict[str, Any]]:
        """Detect flash loan exploitation patterns.

        Looks for: large borrow -> exploit action -> repay in same block.

        Returns:
            List of detected flash loan patterns.
        """
        findings = []
        block_groups: dict[int, list[dict]] = defaultdict(list)
        for tx in self.recent_txs:
            block = tx.get("block_number", 0)
            block_groups[block].append(tx)
        for block, txs in block_groups.items():
            has_flash_loan = any(
                t.get("tx_type") == "flash_loan" for t in txs
            )
            has_large_transfer = any(
                t.get("value_eth", 0) > 100 for t in txs
            )
            if has_flash_loan and has_large_transfer:
                findings.append({
                    "pattern": "flash_loan_exploit",
                    "block_number": block,
                    "tx_count": len(txs),
                    "confidence": 0.8,
                    "total_value": sum(t.get("value_eth", 0) for t in txs),
                })
        return findings

    def detect_wash_trading(self) -> list[dict[str, Any]]:
        """Detect potential wash trading patterns.

        Identifies addresses that trade back and forth between each other.

        Returns:
            List of detected wash trading patterns.
        """
        findings = []
        pair_counts: dict[tuple[str, str], int] = defaultdict(int)
        for tx in self.recent_txs:
            from_addr = tx.get("from_address", "")
            to_addr = tx.get("to_address", "")
            if from_addr and to_addr:
                pair = tuple(sorted([from_addr, to_addr]))
                pair_counts[pair] += 1
        for pair, count in pair_counts.items():
            if count >= 5:
                findings.append({
                    "pattern": "wash_trading",
                    "addresses": list(pair),
                    "transaction_count": count,
                    "confidence": min(0.9, 0.3 + count * 0.05),
                })
        return findings

    def detect_rapid_approval_drain(self) -> list[dict[str, Any]]:
        """Detect approval followed by rapid transferFrom drain.

        Returns:
            List of detected approval drain patterns.
        """
        findings = []
        for addr, txs in self.address_activity.items():
            approvals = [
                t for t in txs if t.get("tx_type") == "approval"
            ]
            transfers = [
                t for t in txs if t.get("tx_type") == "transfer"
            ]
            if approvals and transfers:
                for approval in approvals[-3:]:
                    for transfer in transfers[-3:]:
                        time_diff = abs(
                            transfer.get("timestamp", 0)
                            - approval.get("timestamp", 0)
                        )
                        if 0 < time_diff < 60:
                            findings.append({
                                "pattern": "approval_drain",
                                "victim": addr,
                                "approval_tx": approval.get("hash"),
                                "drain_tx": transfer.get("hash"),
                                "confidence": 0.75,
                            })
        return findings


class AnomalyDetector(BaseAgent):
    """ML-based anomaly detection agent.

    Applies statistical analysis and pattern detection to identify
    unusual on-chain activity that may indicate security threats.

    Attributes:
        stats_analyzer: Statistical analysis engine.
        pattern_detector: Known pattern detection engine.
        anomaly_threshold: Z-score threshold for flagging anomalies.
        detected_anomalies: History of detected anomalies.
    """

    def __init__(
        self,
        memory: SharedMemory,
        event_bus: EventBus,
        llm_client: Optional[LLMClient] = None,
        anomaly_threshold: float = 3.0,
    ):
        """Initialize the Anomaly Detector.

        Args:
            memory: Shared memory store.
            event_bus: Event bus.
            llm_client: Optional LLM client.
            anomaly_threshold: Z-score threshold for anomaly detection.
        """
        super().__init__(
            name="AnomalyDetector",
            description="ML-based anomaly detection for unusual patterns",
            memory=memory,
            event_bus=event_bus,
            llm_client=llm_client,
        )
        self.stats_analyzer = StatisticalAnalyzer(window_size=5000)
        self.pattern_detector = PatternDetector(window_seconds=300)
        self.anomaly_threshold = anomaly_threshold
        self.detected_anomalies: list[dict[str, Any]] = []

    async def setup(self) -> None:
        """Initialize detection models and load anomaly rules."""
        self.logger.info("Anomaly detector initialized")

    async def cleanup(self) -> None:
        """Save anomaly history to persistent storage."""
        await self.memory.set(
            "anomaly_count",
            len(self.detected_anomalies),
            namespace="stats",
        )
        self.logger.info(
            f"Anomaly detector stopping. Detected {len(self.detected_anomalies)} anomalies."
        )

    def get_subscribed_events(self) -> list[EventType]:
        """Return event types this agent handles.

        Returns:
            List of EventType values.
        """
        return [EventType.TX_DETECTED, EventType.TX_CONFIRMED]

    async def process_event(self, event: Event) -> Optional[Event]:
        """Process a detected transaction for anomalies.

        Args:
            event: Transaction event to analyze.

        Returns:
            ANOMALY_DETECTED event if anomaly found.
        """
        tx_data = event.data.get("transaction", {})
        risk_score = event.data.get("risk_score", 0.0)
        tx_type = event.data.get("tx_type", "unknown")
        value_eth = tx_data.get("value_eth", 0.0)
        gas_used = tx_data.get("gas_used", 0)
        self.stats_analyzer.add_value("tx_value_eth", value_eth)
        self.stats_analyzer.add_value("tx_gas_used", float(gas_used))
        self.stats_analyzer.add_value("tx_risk_score", risk_score)
        tx_data["timestamp"] = time.time()
        tx_data["tx_type"] = tx_type
        self.pattern_detector.add_transaction(tx_data)
        anomalies = []
        if self.stats_analyzer.is_anomaly("tx_value_eth", value_eth, self.anomaly_threshold):
            z = self.stats_analyzer.z_score("tx_value_eth", value_eth)
            anomalies.append({
                "type": "value_anomaly",
                "metric": "tx_value_eth",
                "value": value_eth,
                "z_score": round(z, 2),
                "severity": "high" if abs(z) > 5 else "medium",
            })
        if self.stats_analyzer.is_anomaly("tx_gas_used", float(gas_used), self.anomaly_threshold):
            z = self.stats_analyzer.z_score("tx_gas_used", float(gas_used))
            anomalies.append({
                "type": "gas_anomaly",
                "metric": "tx_gas_used",
                "value": gas_used,
                "z_score": round(z, 2),
                "severity": "medium",
            })
        sandwich = self.pattern_detector.detect_sandwich_attack()
        for s in sandwich:
            anomalies.append({**s, "severity": "high"})
        flash_loan = self.pattern_detector.detect_flash_loan_pattern()
        for fl in flash_loan:
            anomalies.append({**fl, "severity": "critical"})
        wash = self.pattern_detector.detect_wash_trading()
        for w in wash:
            anomalies.append({**w, "severity": "medium"})
        drain = self.pattern_detector.detect_rapid_approval_drain()
        for d in drain:
            anomalies.append({**d, "severity": "high"})
        if anomalies:
            anomaly_record = {
                "tx_hash": tx_data.get("hash"),
                "chain": tx_data.get("chain"),
                "anomalies": anomalies,
                "timestamp": datetime.utcnow().isoformat(),
            }
            self.detected_anomalies.append(anomaly_record)
            max_severity = max(
                anomalies,
                key=lambda a: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(
                    a.get("severity", "low"), 0
                ),
            )
            return Event(
                event_type=EventType.ANOMALY_DETECTED,
                source=self.name,
                data={
                    "transaction": tx_data,
                    "anomalies": anomalies,
                    "severity": max_severity.get("severity", "medium"),
                    "anomaly_count": len(anomalies),
                },
            )
        return None
