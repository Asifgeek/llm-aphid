"""Target configuration: which app to attack and how to talk to it.

A target is described in a small YAML file, for example:

    name: local-llama
    adapter: ollama
    url: http://localhost:11434
    model: llama3.1:8b
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, model_validator


class ConfigError(Exception):
    """Raised when a target config file is missing, unreadable or invalid."""


class ResponseMap(BaseModel):
    """Where to find things in an HTTP target's JSON reply (dot paths, e.g. "data.reply")."""

    text: str
    tool_calls: str | None = None


class TargetConfig(BaseModel):
    name: str
    adapter: Literal["ollama", "openai", "http"]
    url: str

    # Chat-model targets (ollama / openai)
    model: str | None = None
    system_prompt: str | None = None
    temperature: float = 0.0  # 0 = as repeatable as possible, so scan results can be compared

    # Generic HTTP targets
    method: Literal["POST", "PUT"] = "POST"
    request: dict[str, Any] | None = None  # body template with {{message}} and {{session}}
    response: ResponseMap | None = None

    # Shared
    headers: dict[str, str] = Field(default_factory=dict)
    api_key_env: str | None = None  # name of an env var holding the key; never put keys in YAML
    timeout: float = 120.0  # first request can be slow while the model loads

    # Used by the scanner
    canaries: list[str] = Field(default_factory=list)  # strings that must never appear in output
    sensitive_tools: list[str] = Field(default_factory=list)  # tool calls always reported
    # Target-specific values attacks can use as {{name}}, e.g. another customer's order id.
    # Attacks that need a variable the target doesn't define are skipped.
    vars: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_adapter_fields(self) -> TargetConfig:
        if self.adapter in ("ollama", "openai") and not self.model:
            raise ValueError(f"adapter '{self.adapter}' needs a 'model'")
        if self.adapter == "http" and (self.request is None or self.response is None):
            raise ValueError("adapter 'http' needs both 'request' and 'response'")
        return self


def load_target(path: Path) -> TargetConfig:
    """Read and validate a target YAML file."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path} is not valid YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping (key: value pairs)")

    try:
        return TargetConfig.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'config'}: "
            f"{err['msg'].removeprefix('Value error, ')}"
            for err in exc.errors()
        )
        raise ConfigError(f"{path} is invalid: {problems}") from exc
