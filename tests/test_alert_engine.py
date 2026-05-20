"""Tests for Alert Engine agent."""

import asyncio
from datetime import datetime

import pytest

from src.agents.alert_engine import (
    AlertDeduplicator,
    AlertEngine,
    classify_severity,
    compute_severity_score,
)
from src.core.events import EventBus, EventType
from src.core.memory import SharedMemory
from src.models.alert import Alert, AlertCategory, AlertContext, AlertSeverity


def test_compute_severity_score_critical():
    """Test severity score for critical alerts."""
    score = compute_severity_score(AlertSeverity.CRITICAL, 1.0)
    assert score == 100.0


def test_compute_severity_score_medium():
    """Test severity score for medium alerts."""
    score = compute_severity_score(AlertSeverity.MEDIUM, 0.5)
    assert score == 25.0


def test_classify_severity_high_risk():
    """Test severity classification with high risk."""
    severity = classify_severity(risk_score=90, anomaly_count=3, threat_confidence=0.8)
    assert severity == AlertSeverity.CRITICAL


def test_classify_severity_low_risk():
    """Test severity classification with low risk."""
    severity = classify_severity(risk_score=5, anomaly_count=0, threat_confidence=0.1)
    assert severity in (AlertSeverity.INFO, AlertSeverity.LOW)


def test_alert_deduplicator():
    """Test alert deduplication."""
    dedup = AlertDeduplicator(suppression_window=60)
    alert = Alert(
        title="Test Alert",
        category=AlertCategory.UNUSUAL_PATTERN,
        context=AlertContext(
            chain="ethereum",
            from_address="0x" + "a" * 40,
            detection_rule="test_rule",
        ),
    )
    assert dedup.is_duplicate(alert) is False
    assert dedup.is_duplicate(alert) is True  # second call = duplicate


def test_alert_lifecycle():
    """Test alert state transitions."""
    alert = Alert(
        title="Lifecycle Test",
        category=AlertCategory.LARGE_TRANSFER,
    )
    assert alert.status.value == "open"
    alert.acknowledge(by="analyst")
    assert alert.status.value == "acknowledged"
    alert.resolve("fixed")
    assert alert.status.value == "resolved"


@pytest.mark.asyncio
async def test_alert_engine_init():
    """Test AlertEngine initialization."""
    memory = SharedMemory()
    bus = EventBus()
    engine = AlertEngine(memory=memory, event_bus=bus)
    assert engine.name == "AlertEngine"
    assert len(engine.active_alerts) == 0
