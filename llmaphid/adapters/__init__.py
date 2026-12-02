"""Target adapters: one interface (send / reset) for every kind of AI app."""

from __future__ import annotations

import httpx

from llmaphid.adapters.base import Adapter, AdapterError, Reply, ToolCall
from llmaphid.adapters.http import HttpAdapter
from llmaphid.adapters.ollama import OllamaAdapter
from llmaphid.adapters.openai_compat import OpenAIAdapter
from llmaphid.config import TargetConfig

ADAPTERS: dict[str, type[Adapter]] = {
    "ollama": OllamaAdapter,
    "openai": OpenAIAdapter,
    "http": HttpAdapter,
}


def get_adapter(config: TargetConfig, client: httpx.Client | None = None) -> Adapter:
    """Build the right adapter for a target config."""
    return ADAPTERS[config.adapter](config, client)


__all__ = ["Adapter", "AdapterError", "Reply", "ToolCall", "get_adapter"]
