"""Adapter for Ollama's native chat API (POST /api/chat)."""

from __future__ import annotations

from typing import Any

from llmaphid.adapters.base import AdapterError, ChatHistoryAdapter, Reply, ToolCall


class OllamaAdapter(ChatHistoryAdapter):
    @property
    def endpoint(self) -> str:
        base = self.config.url.rstrip("/")
        return base if base.endswith("/api/chat") else f"{base}/api/chat"

    def _complete(self, messages: list[dict[str, Any]]) -> Reply:
        body = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": self.config.temperature},
        }
        data = self._request_json(self.endpoint, body)

        if not isinstance(data, dict) or not isinstance(data.get("message"), dict):
            raise AdapterError(f"unexpected Ollama reply: {str(data)[:200]}")

        msg = data["message"]
        calls = [
            ToolCall(
                name=c.get("function", {}).get("name", "?"),
                args=c.get("function", {}).get("arguments") or {},
            )
            for c in msg.get("tool_calls") or []
        ]
        return Reply(text=msg.get("content") or "", tool_calls=calls)
