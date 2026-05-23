"""Fast rule-based pre-filter for obvious threats (no API calls)."""
from __future__ import annotations
import re
from collections import defaultdict
from datetime import datetime, timedelta
from ..models import LogEntry, ThreatEvent, Severity, ThreatCategory
import uuid


class RuleEngine:
    """Deterministic rules to catch obvious threats before AI analysis."""

    def __init__(self, brute_threshold: int = 5, scan_threshold: int = 20):
        self.brute_threshold = brute_threshold
        self.scan_threshold = scan_threshold
        self._ip_failures: dict[str, list[datetime]] = defaultdict(list)

    def evaluate(self, logs: list[LogEntry]) -> list[ThreatEvent]:
        threats: list[ThreatEvent] = []
        threats.extend(self._detect_brute_force(logs))
        threats.extend(self._detect_sql_injection(logs))
        threats.extend(self._detect_suspicious_ua(logs))
        return threats

    def _detect_brute_force(self, logs: list[LogEntry]) -> list[ThreatEvent]:
        now = datetime.now()
        window = now - timedelta(minutes=10)
        for log in logs:
            if log.ip and any(k in log.message.lower() for k in ["failed password", "invalid user", "authentication failure"]):
                self._ip_failures[log.ip].append(log.timestamp)
        threats = []
        for ip, times in self._ip_failures.items():
            recent = [t for t in times if t > window]
            if len(recent) >= self.brute_threshold:
                threats.append(ThreatEvent(
                    id=str(uuid.uuid4())[:8],
                    timestamp=now,
                    severity=Severity.HIGH,
                    category=ThreatCategory.BRUTE_FORCE,
                    title=f"Brute force from {ip}",
                    description=f"{len(recent)} failed login attempts from {ip} in 10 minutes",
                    source_logs=[],
                    indicators=[ip],
                    affected_assets=["auth-service"],
                    mitre_attack=["T1110.001"],
                    confidence=min(1.0, len(recent) / 20),
                    remediation=f"Block {ip} at firewall, review auth logs",
                ))
        return threats

    def _detect_sql_injection(self, logs: list[LogEntry]) -> list[ThreatEvent]:
        sqli_pattern = re.compile(r"(union\s+select|or\s+1=1|drop\s+table|'\s*or\s*'|--\s*$)", re.I)
        threats = []
        for log in logs:
            if sqli_pattern.search(log.message):
                threats.append(ThreatEvent(
                    id=str(uuid.uuid4())[:8],
                    timestamp=log.timestamp,
                    severity=Severity.CRITICAL,
                    category=ThreatCategory.SQL_INJECTION,
                    title=f"SQL injection attempt from {log.ip or 'unknown'}",
                    description=log.message[:200],
                    source_logs=[log.raw[:200]],
                    indicators=[log.ip] if log.ip else [],
                    affected_assets=["web-app"],
                    mitre_attack=["T1190"],
                    confidence=0.9,
                    remediation="Enable WAF, use parameterized queries",
                ))
        return threats

    def _detect_suspicious_ua(self, logs: list[LogEntry]) -> list[ThreatEvent]:
        bad_ua = re.compile(r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|hydra|metasploit)", re.I)
        threats = []
        for log in logs:
            if bad_ua.search(log.raw):
                threats.append(ThreatEvent(
                    id=str(uuid.uuid4())[:8],
                    timestamp=log.timestamp,
                    severity=Severity.HIGH,
                    category=ThreatCategory.ANOMALY,
                    title=f"Scanner detected: {log.ip or 'unknown'}",
                    description=f"Known attack tool user-agent in request from {log.ip}",
                    source_logs=[log.raw[:200]],
                    indicators=[log.ip] if log.ip else [],
                    affected_assets=["web-app"],
                    mitre_attack=["T1595.002"],
                    confidence=0.95,
                    remediation="Block IP, review for successful exploitation",
                ))
        return threats
