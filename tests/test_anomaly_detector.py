"""Tests for Anomaly Detector agent."""

import asyncio

import pytest

from src.agents.anomaly_detector import (
    AnomalyDetector,
    PatternDetector,
    StatisticalAnalyzer,
)
from src.core.events import EventBus, EventType
from src.core.memory import SharedMemory


@pytest.fixture
def stats_analyzer():
    return StatisticalAnalyzer(window_size=100)


@pytest.fixture
def pattern_detector():
    return PatternDetector(window_seconds=300)


def test_statistical_analyzer_z_score(stats_analyzer):
    """Test z-score computation."""
    for v in [10.0] * 20:
        stats_analyzer.add_value("test_metric", v)
    # Same value => z-score 0
    assert stats_analyzer.z_score("test_metric", 10.0) == 0.0
    # Different value with zero stdev => 0
    z = stats_analyzer.z_score("test_metric", 20.0)
    assert z == 0.0  # all same values => stdev=0


def test_statistical_analyzer_with_variance(stats_analyzer):
    """Test z-score with variance in data."""
    import random
    random.seed(42)
    for _ in range(50):
        stats_analyzer.add_value("varied", random.gauss(100, 10))
    # A value of 200 should be anomalous
    z = stats_analyzer.z_score("varied", 200.0)
    assert abs(z) > 2.0


def test_statistical_analyzer_iqr_bounds(stats_analyzer):
    """Test IQR bounds calculation."""
    for i in range(100):
        stats_analyzer.add_value("iqr_test", float(i))
    lower, upper = stats_analyzer.iqr_bounds("iqr_test")
    assert lower < 0
    assert upper > 99


def test_pattern_detector_wash_trading(pattern_detector):
    """Test wash trading detection."""
    import time as _time
    addr_a = "0x" + "a" * 40
    addr_b = "0x" + "b" * 40
    now = _time.time()
    for i in range(6):
        pattern_detector.add_transaction({
            "from_address": addr_a if i % 2 == 0 else addr_b,
            "to_address": addr_b if i % 2 == 0 else addr_a,
            "hash": f"0x{'c' * 60}{i:04d}",
            "timestamp": now + i,
        })
    findings = pattern_detector.detect_wash_trading()
    assert len(findings) > 0
    assert findings[0]["pattern"] == "wash_trading"


@pytest.mark.asyncio
async def test_anomaly_detector_init():
    """Test AnomalyDetector initialization."""
    memory = SharedMemory()
    bus = EventBus()
    detector = AnomalyDetector(memory=memory, event_bus=bus)
    assert detector.name == "AnomalyDetector"
    assert detector.anomaly_threshold == 3.0


def test_statistical_analyzer_summary(stats_analyzer):
    """Test summary statistics."""
    for v in [1, 2, 3, 4, 5]:
        stats_analyzer.add_value("summary_test", float(v))
    summary = stats_analyzer.get_summary("summary_test")
    assert summary["count"] == 5
    assert summary["mean"] == 3.0
