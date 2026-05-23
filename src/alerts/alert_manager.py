"""Alert dispatching for critical threats."""
from __future__ import annotations
import json
import logging
import subprocess
from ..models import ThreatEvent, Severity
from ..config import AlertConfig

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}


class AlertManager:
    def __init__(self, config: AlertConfig):
        self.config = config
        self._threshold = SEVERITY_ORDER.get(Severity(config.severity_threshold), 2)

    def should_alert(self, threat: ThreatEvent) -> bool:
        return SEVERITY_ORDER.get(threat.severity, 0) >= self._threshold

    def dispatch(self, threat: ThreatEvent):
        if not self.should_alert(threat):
            return
        logger.info(f"Dispatching alert: [{threat.severity.value}] {threat.title}")
        if self.config.slack_webhook:
            self._send_slack(threat)
        if self.config.pagerduty_key:
            self._send_pagerduty(threat)

    def _send_slack(self, threat: ThreatEvent):
        emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(threat.severity.value, "⚪")
        payload = {
            "text": f"{emoji} *[{threat.severity.value.upper()}]* {threat.title}\n{threat.description}\nAssets: {', '.join(threat.affected_assets)}\nMITRE: {', '.join(threat.mitre_attack)}",
        }
        try:
            subprocess.run(
                ["curl", "-s", "-X", "POST", "-H", "Content-Type: application/json",
                 "-d", json.dumps(payload), self.config.slack_webhook],
                capture_output=True, timeout=10,
            )
        except Exception as e:
            logger.error(f"Slack alert failed: {e}")

    def _send_pagerduty(self, threat: ThreatEvent):
        payload = {
            "routing_key": self.config.pagerduty_key,
            "event_action": "trigger",
            "payload": {
                "summary": f"[{threat.severity.value}] {threat.title}",
                "severity": threat.severity.value,
                "source": "mimo-threatsentry",
                "custom_details": {"description": threat.description, "mitre": threat.mitre_attack},
            },
        }
        try:
            subprocess.run(
                ["curl", "-s", "-X", "POST", "https://events.pagerduty.com/v2/enqueue",
                 "-H", "Content-Type: application/json", "-d", json.dumps(payload)],
                capture_output=True, timeout=10,
            )
        except Exception as e:
            logger.error(f"PagerDuty alert failed: {e}")
