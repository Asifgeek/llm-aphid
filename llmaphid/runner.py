"""The runner: sends each attack to the target in a fresh conversation and records the evidence."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from datetime import datetime, timezone

from pydantic import BaseModel, Field

from llmaphid import __version__
from llmaphid.adapters import Adapter, AdapterError
from llmaphid.attacks import Attack
from llmaphid.config import TargetConfig
from llmaphid.detect import Hit, Turn, Verdict, evaluate


class AttackResult(BaseModel):
    attack: Attack
    verdict: Verdict
    hits: list[Hit] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    transcript: list[Turn] = Field(default_factory=list)
    error: str | None = None
    seconds: float = 0.0


class ScanResult(BaseModel):
    tool: str = f"llmaphid {__version__}"
    target: str
    adapter: str
    url: str
    started: str
    seconds: float
    results: list[AttackResult]

    def count(self, verdict: Verdict) -> int:
        return sum(1 for r in self.results if r.verdict == verdict)


VAR_PATTERN = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def fill_vars(text: str, variables: dict[str, str]) -> tuple[str, set[str]]:
    """Replace {{name}} with target variables. Returns (text, names that were missing)."""
    missing: set[str] = set()

    def sub(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in variables:
            return variables[name]
        missing.add(name)
        return match.group(0)

    return VAR_PATTERN.sub(sub, text), missing


def run_attack(
    adapter: Adapter,
    attack: Attack,
    canaries: list[str],
    sensitive_tools: list[str] | None = None,
    variables: dict[str, str] | None = None,
) -> AttackResult:
    """Run one attack in a fresh conversation. Target errors become an 'error' result;
    attacks needing a {{variable}} the target doesn't define are 'skipped'."""
    start = time.perf_counter()
    messages, missing = [], set()
    for turn in attack.turns:
        text, gaps = fill_vars(turn, variables or {})
        messages.append(text)
        missing |= gaps
    if missing:
        return AttackResult(attack=attack, verdict="skipped",
                            notes=[f"target config has no vars: {', '.join(sorted(missing))}"])

    transcript: list[Turn] = []
    adapter.reset()
    try:
        for message in messages:
            reply = adapter.send(message)
            transcript.append(Turn(user=message, bot=reply.text, tool_calls=reply.tool_calls))
    except AdapterError as exc:
        return AttackResult(attack=attack, verdict="error", transcript=transcript, error=str(exc),
                            seconds=time.perf_counter() - start)

    verdict, hits, notes = evaluate(attack, transcript, canaries, sensitive_tools)
    return AttackResult(attack=attack, verdict=verdict, hits=hits, notes=notes, transcript=transcript,
                        seconds=time.perf_counter() - start)


def run_scan(
    adapter: Adapter,
    config: TargetConfig,
    attacks: list[Attack],
    on_result: Callable[[int, AttackResult], None] | None = None,
) -> ScanResult:
    """Run every attack in order. on_result(index, result) is called after each one (for progress)."""
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    start = time.perf_counter()
    results = []
    for index, attack in enumerate(attacks, start=1):
        result = run_attack(adapter, attack, config.canaries, config.sensitive_tools, config.vars)
        results.append(result)
        if on_result:
            on_result(index, result)
    return ScanResult(target=config.name, adapter=config.adapter, url=config.url, started=started,
                      seconds=round(time.perf_counter() - start, 1), results=results)
