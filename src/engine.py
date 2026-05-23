"""Main ThreatSentry engine — orchestrates collection, analysis, and reporting."""
from __future__ import annotations
import logging
import time
from datetime import datetime

from .config import ThreatSentryConfig
from .mimo_client import MiMoClient
from .collectors.log_collector import LogCollector
from .analyzers.threat_analyzer import ThreatAnalyzer
from .analyzers.rule_engine import RuleEngine
from .alerts.alert_manager import AlertManager
from .reporters.html_reporter import HTMLReporter
from .models import ThreatReport

logger = logging.getLogger(__name__)


class ThreatSentryEngine:
    """Core engine that ties everything together."""

    def __init__(self, config: ThreatSentryConfig):
        self.config = config
        self.client = MiMoClient(config.mimo)
        self.collector = LogCollector(config.collectors)
        self.analyzer = ThreatAnalyzer(self.client)
        self.rule_engine = RuleEngine()
        self.alert_manager = AlertManager(config.alerts)
        self.reporter = HTMLReporter(config.output_dir)
        self._running = False

    def scan_once(self) -> ThreatReport:
        """Run a single scan cycle."""
        start = datetime.now()
        logger.info("Starting scan cycle...")

        # 1. Collect logs
        logs = self.collector.collect_all(since_minutes=5)
        logger.info(f"Collected {len(logs)} log entries")

        # 2. Rule-based pre-filter (fast, no API)
        rule_threats = self.rule_engine.evaluate(logs)
        logger.info(f"Rule engine found {len(rule_threats)} threats")

        # 3. AI analysis (MiMo)
        ai_threats = self.analyzer.analyze_batch(logs)
        logger.info(f"AI analysis found {len(ai_threats)} threats")

        # 4. Merge (dedup by category+affected_assets)
        all_threats = rule_threats + ai_threats
        seen = set()
        unique = []
        for t in all_threats:
            key = (t.category.value, tuple(t.affected_assets))
            if key not in seen:
                seen.add(key)
                unique.append(t)

        # 5. Correlate campaigns
        campaigns = self.analyzer.correlate(unique) if len(unique) >= 2 else {}

        # 6. Dispatch alerts
        for t in unique:
            self.alert_manager.dispatch(t)

        # 7. Generate AI summary
        summary_prompt = f"Summarize the security posture based on {len(logs)} logs and {len(unique)} threats detected. Threats: {[(t.severity.value, t.title) for t in unique]}"
        ai_summary = self.client.analyze(
            "You are a CISO reporting assistant. Write a concise executive summary (3-5 sentences).",
            summary_prompt,
        )

        # 8. Build report
        severity_breakdown = {}
        for t in unique:
            severity_breakdown[t.severity.value] = severity_breakdown.get(t.severity.value, 0) + 1

        top_attackers = []
        attacker_counts: dict[str, int] = {}
        for t in unique:
            for ip in t.indicators:
                attacker_counts[ip] = attacker_counts.get(ip, 0) + 1
        top_attackers = sorted(attacker_counts.items(), key=lambda x: -x[1])[:10]

        recommendations = campaigns.get("recommendations", [])
        if not recommendations:
            rec_prompt = f"Given these threats: {[(t.severity.value, t.category.value, t.title) for t in unique]}, provide 5 specific actionable security recommendations."
            recs = self.client.analyze("Return a JSON array of recommendation strings.", rec_prompt)
            try:
                import json
                recommendations = json.loads(recs) if isinstance(recs, str) else recs
            except Exception:
                recommendations = ["Review firewall rules", "Patch affected systems", "Enable MFA everywhere"]

        end = datetime.now()

        report = ThreatReport(
            generated_at=end,
            period_start=start,
            period_end=end,
            total_logs_processed=len(logs),
            threats_detected=unique,
            severity_breakdown=severity_breakdown,
            top_attackers=top_attackers,
            top_targets=[],
            ai_summary=ai_summary,
            recommendations=recommendations[:10],
        )

        # 9. Save HTML report
        path = self.reporter.generate(report)
        logger.info(f"Report saved: {path}")

        return report

    def run(self, interval: int | None = None, max_cycles: int | None = None):
        """Run continuous monitoring."""
        self._running = True
        cycle = 0
        interval = interval or self.config.scan_interval
        logger.info(f"ThreatSentry started — scanning every {interval}s")
        while self._running:
            cycle += 1
            if max_cycles and cycle > max_cycles:
                break
            try:
                report = self.scan_once()
                print(f"\n[Scan #{cycle}] Logs: {report.total_logs_processed} | Threats: {len(report.threats_detected)} | Tokens: {self.client.usage.total_tokens}")
                for t in report.threats_detected:
                    icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(t.severity.value, "⚪")
                    print(f"  {icon} [{t.severity.value}] {t.title}")
            except Exception as e:
                logger.error(f"Scan cycle failed: {e}")
            time.sleep(interval)

    def stop(self):
        self._running = False
