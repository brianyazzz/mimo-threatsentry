"""Core data models for ThreatSentry."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ThreatCategory(str, Enum):
    BRUTE_FORCE = "brute_force"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    LATERAL_MOVEMENT = "lateral_movement"
    C2_BEACON = "c2_beacon"
    CRYPTO_MINING = "crypto_mining"
    DDOS = "ddos"
    INSIDER_THREAT = "insider_threat"
    ANOMALY = "anomaly"


@dataclass
class LogEntry:
    timestamp: datetime
    source: str
    level: str
    message: str
    raw: str
    ip: Optional[str] = None
    user: Optional[str] = None
    metadata: dict = field(default_factory=dict)


@dataclass
class ThreatEvent:
    id: str
    timestamp: datetime
    severity: Severity
    category: ThreatCategory
    title: str
    description: str
    source_logs: list[str]
    indicators: list[str]
    affected_assets: list[str]
    mitre_attack: list[str] = field(default_factory=list)
    confidence: float = 0.0
    remediation: str = ""
    raw_analysis: str = ""


@dataclass
class ThreatReport:
    generated_at: datetime
    period_start: datetime
    period_end: datetime
    total_logs_processed: int
    threats_detected: list[ThreatEvent]
    severity_breakdown: dict[str, int]
    top_attackers: list[tuple[str, int]]
    top_targets: list[tuple[str, int]]
    ai_summary: str
    recommendations: list[str]
