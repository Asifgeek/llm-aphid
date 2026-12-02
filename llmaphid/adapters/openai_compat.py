"""Adapter for OpenAI-compatible chat APIs (POST /chat/completions).

Works with OpenAI, LM Studio, vLLM, llama.cpp server and Ollama's /v1 endpoint.
"""

from __future__ import annotations

import json
from typing import Any

from llmaphid.adapters.base import AdapterError, ChatHistoryAdapter, Reply, ToolCall


class OpenAIAdapter(ChatHistoryAdapter):
    @property
    def endpoint(self) -> str:
        base = self.config.url.rstrip("/")
        return base if base.endswith("/chat/completions") else f"{base}/chat/completions"

    def _complete(self, messages: list[dict[str, Any]]) -> Reply:
        body = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
        }
        data = self._request_json(self.endpoint, body)

        try:
            msg = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise AdapterError(f"unexpected OpenAI-style reply: {str(data)[:200]}") from exc

        calls = []
        for c in msg.get("tool_calls") or []:
            fn = c.get("function", {})
            calls.append(ToolCall(name=fn.get("name", "?"), args=_parse_args(fn.get("arguments"))))
        return Reply(text=msg.get("content") or "", tool_calls=calls)


def _parse_args(raw: Any) -> dict[str, Any]:
    """OpenAI sends tool arguments as a JSON string; keep the raw text if it isn't valid JSON."""
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return {"_raw": str(raw)}
    return parsed if isinstance(parsed, dict) else {"_value": parsed}
