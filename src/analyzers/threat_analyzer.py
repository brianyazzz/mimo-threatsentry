"""AI-powered threat analysis using Xiaomi MiMo."""
from __future__ import annotations
import json
import uuid
import logging
from datetime import datetime
from typing import Optional

from ..models import LogEntry, ThreatEvent, Severity, ThreatCategory
from ..mimo_client import MiMoClient

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are MiMo ThreatSentry, an expert security analyst AI.
Analyze the provided log entries and identify security threats.

For each threat found, return a JSON object with key "threats" containing an array:
{
  "threats": [
    {
      "severity": "critical|high|medium|low|info",
      "category": "brute_force|sql_injection|xss|privilege_escalation|data_exfiltration|lateral_movement|c2_beacon|crypto_mining|ddos|insider_threat|anomaly",
      "title": "Brief threat title",
      "description": "Detailed description of what was detected",
      "indicators": ["list", "of", "ioc", "indicators"],
      "affected_assets": ["ip", "hostname", "or", "user"],
      "mitre_attack": ["T1110", "T1078"],
      "confidence": 0.0-1.0,
      "remediation": "Recommended action to take"
    }
  ]
}

Rules:
- Be precise. Only flag REAL threats, not normal operations.
- Always map to MITRE ATT&CK technique IDs when possible.
- Confidence reflects certainty (1.0 = confirmed attack, 0.5 = suspicious).
- Include specific IPs, usernames, timestamps from the logs.
- If no threats found, return {"threats": []}.
"""

CORRELATION_PROMPT = """You are a threat correlation engine. Given a set of individual threat events,
identify attack campaigns, kill chains, and coordinated activity.

Analyze temporal patterns, shared IPs/users, and progression of tactics.
Return JSON:
{
  "campaigns": [
    {
      "name": "Campaign name",
      "threat_ids": ["id1", "id2"],
      "kill_chain": ["reconnaissance", "initial_access", "execution"],
      "attribution": "Likely actor type",
      "risk_score": 0-100,
      "narrative": "What happened in this campaign"
    }
  ],
  "recommendations": ["action1", "action2"]
}
"""


class ThreatAnalyzer:
    """MiMo-powered threat analysis engine."""

    def __init__(self, client: MiMoClient):
        self.client = client

    def analyze_batch(self, logs: list[LogEntry]) -> list[ThreatEvent]:
        if not logs:
            return []
        log_text = "\n".join(
            f"[{l.timestamp.isoformat()}] [{l.source}] {l.level}: {l.message}"
            + (f" (ip={l.ip})" if l.ip else "")
            + (f" (user={l.user})" if l.user else "")
            for l in logs[:500]
        )
        prompt = f"Analyze these {len(logs)} log entries for security threats:\n\n{log_text}"
        result = self.client.analyze_json(SYSTEM_PROMPT, prompt)
        threats = []
        for t in result.get("threats", []):
            try:
                event = ThreatEvent(
                    id=str(uuid.uuid4())[:8],
                    timestamp=datetime.now(),
                    severity=Severity(t.get("severity", "info")),
                    category=ThreatCategory(t.get("category", "anomaly")),
                    title=t.get("title", "Unknown Threat"),
                    description=t.get("description", ""),
                    source_logs=[l.raw[:200] for l in logs[:5]],
                    indicators=t.get("indicators", []),
                    affected_assets=t.get("affected_assets", []),
                    mitre_attack=t.get("mitre_attack", []),
                    confidence=float(t.get("confidence", 0.5)),
                    remediation=t.get("remediation", ""),
                    raw_analysis=json.dumps(t),
                )
                threats.append(event)
            except (ValueError, KeyError) as e:
                logger.warning(f"Failed to parse threat event: {e}")
        logger.info(f"Detected {len(threats)} threats from {len(logs)} logs")
        return threats

    def correlate(self, threats: list[ThreatEvent]) -> dict:
        if len(threats) < 2:
            return {"campaigns": [], "recommendations": []}
        threat_text = "\n".join(
            f"[{t.id}] {t.severity.value}/{t.category.value}: {t.title} "
            f"(assets: {t.affected_assets}, confidence: {t.confidence})"
            for t in threats
        )
        return self.client.analyze_json(CORRELATION_PROMPT, threat_text)

    def enrich_ioc(self, ip: str) -> dict:
        prompt = f"Provide threat intelligence context for IP {ip}. Include: geolocation, known malicious activity, ASN, reputation score (0-100 where 100=clean). Return JSON."
        return self.client.analyze_json(
            "You are a threat intelligence analyst. Return structured JSON with fields: geo, asn, reputation, known_activity, recommendation.",
            prompt,
        )
