"""Configuration management."""
from __future__ import annotations
import os
import yaml
from pathlib import Path
from dataclasses import dataclass, field


@dataclass
class MiMoConfig:
    api_key: str = ""
    base_url: str = "https://api.mimo.xiaomi.com/v1"
    model: str = "mimo-v2.5-pro"
    max_tokens: int = 4096
    temperature: float = 0.1
    requests_per_minute: int = 120


@dataclass
class CollectorConfig:
    syslog_enabled: bool = True
    syslog_port: int = 514
    file_paths: list[str] = field(default_factory=lambda: ["/var/log/auth.log", "/var/log/syslog"])
    journal_enabled: bool = True
    cloudtrail_enabled: bool = False
    cloudtrail_bucket: str = ""


@dataclass
class AlertConfig:
    slack_webhook: str = ""
    pagerduty_key: str = ""
    email_smtp: str = ""
    email_from: str = ""
    email_to: list[str] = field(default_factory=list)
    severity_threshold: str = "medium"


@dataclass
class ThreatSentryConfig:
    mimo: MiMoConfig = field(default_factory=MiMoConfig)
    collectors: CollectorConfig = field(default_factory=CollectorConfig)
    alerts: AlertConfig = field(default_factory=AlertConfig)
    scan_interval: int = 60
    batch_size: int = 100
    max_context_logs: int = 500
    output_dir: str = "./reports"
    mitre_data_path: str = "./data/mitre.json"

    @classmethod
    def from_yaml(cls, path: str) -> "ThreatSentryConfig":
        p = Path(path)
        if not p.exists():
            return cls()
        with open(p) as f:
            data = yaml.safe_load(f) or {}
        cfg = cls()
        if "mimo" in data:
            for k, v in data["mimo"].items():
                if hasattr(cfg.mimo, k):
                    setattr(cfg.mimo, k, v)
        if "collectors" in data:
            for k, v in data["collectors"].items():
                if hasattr(cfg.collectors, k):
                    setattr(cfg.collectors, k, v)
        if "alerts" in data:
            for k, v in data["alerts"].items():
                if hasattr(cfg.alerts, k):
                    setattr(cfg.alerts, k, v)
        for k in ("scan_interval", "batch_size", "max_context_logs", "output_dir"):
            if k in data:
                setattr(cfg, k, data[k])
        cfg.mimo.api_key = cfg.mimo.api_key or os.environ.get("MIMO_API_KEY", "")
        return cfg
