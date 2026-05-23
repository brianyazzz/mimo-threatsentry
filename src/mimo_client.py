"""Xiaomi MiMo API client with retry, rate limiting, and token tracking."""
from __future__ import annotations
import time
import json
import logging
from typing import Any, Optional
from dataclasses import dataclass, field

try:
    from openai import OpenAI
except ImportError:
    OpenAI = None

from .config import MiMoConfig

logger = logging.getLogger(__name__)


@dataclass
class TokenUsage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    request_count: int = 0
    total_cost: float = 0.0

    def add(self, prompt: int, completion: int):
        self.prompt_tokens += prompt
        self.completion_tokens += completion
        self.total_tokens += prompt + completion
        self.request_count += 1

    def summary(self) -> dict:
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "requests": self.request_count,
            "estimated_cost_usd": round(self.total_cost, 4),
        }


class MiMoClient:
    """MiMo API client optimized for high-throughput security analysis."""

    def __init__(self, config: MiMoConfig):
        self.config = config
        self.usage = TokenUsage()
        self._last_request = 0.0
        self._min_interval = 60.0 / max(config.requests_per_minute, 1)
        if OpenAI is None:
            raise ImportError("openai package required: pip install openai")
        self._client = OpenAI(
            api_key=config.api_key,
            base_url=config.base_url,
        )

    def _throttle(self):
        elapsed = time.time() - self._last_request
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_request = time.time()

    def analyze(
        self,
        system_prompt: str,
        user_prompt: str,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
    ) -> str:
        self._throttle()
        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature or self.config.temperature,
            "max_tokens": max_tokens or self.config.max_tokens,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        for attempt in range(3):
            try:
                resp = self._client.chat.completions.create(**kwargs)
                content = resp.choices[0].message.content or ""
                if resp.usage:
                    self.usage.add(resp.usage.prompt_tokens, resp.usage.completion_tokens)
                return content
            except Exception as e:
                logger.warning(f"MiMo API attempt {attempt+1} failed: {e}")
                if attempt == 2:
                    raise
                time.sleep(2 ** attempt)
        return ""

    def analyze_json(self, system: str, user: str) -> dict:
        raw = self.analyze(system, user, json_mode=True)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            start = raw.find("{")
            end = raw.rfind("}") + 1
            if start >= 0 and end > start:
                return json.loads(raw[start:end])
            return {"error": "invalid_json", "raw": raw[:500]}
