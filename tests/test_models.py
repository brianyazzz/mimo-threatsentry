"""Tests for data models."""
import pytest
from datetime import datetime
from src.models import LogEntry, ThreatEvent, Severity, ThreatCategory, ThreatReport


def test_log_entry_creation():
    log = LogEntry(
        timestamp=datetime.now(), source="test", level="info",
        message="test message", raw="raw line", ip="1.2.3.4",
    )
    assert log.ip == "1.2.3.4"
    assert log.level == "info"


def test_threat_event_severity():
    t = ThreatEvent(
        id="abc", timestamp=datetime.now(), severity=Severity.HIGH,
        category=ThreatCategory.BRUTE_FORCE, title="Test",
        description="Test desc", source_logs=[], indicators=[],
        affected_assets=[], confidence=0.9,
    )
    assert t.severity == Severity.HIGH
    assert t.confidence == 0.9
