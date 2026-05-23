"""Tests for the rule-based threat detection engine."""
import pytest
from datetime import datetime
from src.models import LogEntry, Severity, ThreatCategory
from src.analyzers.rule_engine import RuleEngine


def make_log(msg, ip=None, user=None, source="test"):
    return LogEntry(
        timestamp=datetime.now(), source=source, level="warning",
        message=msg, raw=msg, ip=ip, user=user,
    )


class TestBruteForce:
    def test_detects_brute_force(self):
        engine = RuleEngine(brute_threshold=3)
        logs = [make_log("Failed password for root from 10.0.0.1", ip="10.0.0.1") for _ in range(5)]
        threats = engine.evaluate(logs)
        assert any(t.category == ThreatCategory.BRUTE_FORCE for t in threats)

    def test_no_false_positive(self):
        engine = RuleEngine(brute_threshold=10)
        logs = [make_log("Failed password for root from 10.0.0.1", ip="10.0.0.1")]
        threats = engine.evaluate(logs)
        assert not any(t.category == ThreatCategory.BRUTE_FORCE for t in threats)


class TestSQLInjection:
    def test_detects_union_select(self):
        engine = RuleEngine()
        logs = [make_log("' UNION SELECT * FROM users--", ip="10.0.0.2")]
        threats = engine.evaluate(logs)
        assert any(t.category == ThreatCategory.SQL_INJECTION for t in threats)

    def test_detects_or_true(self):
        engine = RuleEngine()
        logs = [make_log("username: admin' OR 1=1--", ip="10.0.0.3")]
        threats = engine.evaluate(logs)
        assert any(t.category == ThreatCategory.SQL_INJECTION for t in threats)


class TestScannerDetection:
    def test_detects_sqlmap(self):
        engine = RuleEngine()
        logs = [make_log('GET /api/users Agent: sqlmap/1.0', ip="10.0.0.4")]
        threats = engine.evaluate(logs)
        assert any(t.category == ThreatCategory.ANOMALY for t in threats)

    def test_detects_nmap(self):
        engine = RuleEngine()
        logs = [make_log('Port scan from nmap/7.94', ip="10.0.0.5")]
        threats = engine.evaluate(logs)
        assert any(t.category == ThreatCategory.ANOMALY for t in threats)
