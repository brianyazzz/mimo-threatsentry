"""Multi-source log collector with parsing and normalization."""
from __future__ import annotations
import re
import subprocess
import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterator

from ..models import LogEntry
from ..config import CollectorConfig

logger = logging.getLogger(__name__)

# Common log patterns
PATTERNS = {
    "sshd": re.compile(
        r"(?P<ts>\w{3}\s+\d+\s+[\d:]+)\s+(?P<host>\S+)\s+(?P<proc>sshd\[\d+\]):\s+(?P<msg>.*)"
    ),
    "syslog": re.compile(
        r"(?P<ts>\w{3}\s+\d+\s+[\d:]+)\s+(?P<host>\S+)\s+(?P<proc>\S+?):\s+(?P<msg>.*)"
    ),
    "nginx": re.compile(
        r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+-\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<req>[^"]+)"\s+(?P<status>\d+)\s+(?P<size>\d+)'
    ),
    "auth_fail": re.compile(
        r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    ),
    "brute": re.compile(r"(?P<count>\d+) (?:invalid|failed) login attempts", re.I),
}


class LogCollector:
    """Collects and normalizes logs from multiple sources."""

    def __init__(self, config: CollectorConfig):
        self.config = config
        self._file_positions: dict[str, int] = {}

    def collect_files(self) -> Iterator[LogEntry]:
        for path in self.config.file_paths:
            p = Path(path)
            if not p.exists():
                continue
            try:
                pos = self._file_positions.get(path, 0)
                with open(p, "r", errors="replace") as f:
                    f.seek(pos)
                    for line in f:
                        line = line.strip()
                        if line:
                            entry = self._parse_line(line, source=path)
                            if entry:
                                yield entry
                    self._file_positions[path] = f.tell()
            except Exception as e:
                logger.error(f"Error reading {path}: {e}")

    def collect_journal(self, since_minutes: int = 5) -> Iterator[LogEntry]:
        if not self.config.journal_enabled:
            return
        try:
            since = f"{since_minutes}min ago"
            result = subprocess.run(
                ["journalctl", "--since", since, "--no-pager", "-o", "short-iso"],
                capture_output=True, text=True, timeout=30,
            )
            for line in result.stdout.splitlines():
                entry = self._parse_line(line, source="journal")
                if entry:
                    yield entry
        except Exception as e:
            logger.error(f"journalctl error: {e}")

    def _parse_line(self, line: str, source: str) -> LogEntry | None:
        for name, pattern in PATTERNS.items():
            m = pattern.search(line)
            if m:
                d = m.groupdict()
                ip = d.get("ip")
                user = d.get("user")
                return LogEntry(
                    timestamp=datetime.now(),
                    source=source,
                    level="warning" if any(k in line.lower() for k in ["fail", "error", "denied"]) else "info",
                    message=d.get("msg", line[:200]),
                    raw=line,
                    ip=ip,
                    user=user,
                    metadata={"pattern": name},
                )
        return LogEntry(
            timestamp=datetime.now(),
            source=source,
            level="info",
            message=line[:200],
            raw=line,
        )

    def collect_all(self, since_minutes: int = 5) -> list[LogEntry]:
        entries = list(self.collect_files())
        entries.extend(self.collect_journal(since_minutes))
        logger.info(f"Collected {len(entries)} log entries")
        return entries
