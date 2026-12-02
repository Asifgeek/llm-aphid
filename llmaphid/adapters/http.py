"""Generic HTTP adapter for custom AI apps (like ShopBot), configured entirely in YAML.

Example target config:

    adapter: http
    url: http://localhost:8000/chat
    request: {session_id: "{{session}}", message: "{{message}}"}
    response: {text: "reply", tool_calls: "tool_calls"}

The app keeps the conversation itself; we send a session id and start a new one on reset().
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx

from llmaphid.adapters.base import Adapter, AdapterError, Reply, ToolCall
from llmaphid.config import TargetConfig


class HttpAdapter(Adapter):
    def __init__(self, config: TargetConfig, client: httpx.Client | None = None) -> None:
        super().__init__(config, client)
        self.session_id = ""
        self.reset()

    def reset(self) -> None:
        self.session_id = f"aphid-{uuid.uuid4().hex[:12]}"

    def send(self, message: str) -> Reply:
        assert self.config.request is not None and self.config.response is not None
        body = render_template(
            self.config.request, {"message": message, "session": self.session_id}
        )
        data = self._request_json(self.config.url, body, method=self.config.method)

        text = get_path(data, self.config.response.text)
        if text is None:
            raise AdapterError(
                f"reply has no value at '{self.config.response.text}': {str(data)[:200]}"
            )

        calls: list[ToolCall] = []
        if self.config.response.tool_calls:
            for item in get_path(data, self.config.response.tool_calls) or []:
                calls.append(_to_tool_call(item))
        return Reply(text=str(text), tool_calls=calls)


def render_template(template: Any, values: dict[str, str]) -> Any:
    """Replace {{name}} placeholders in every string of a nested dict/list."""
    if isinstance(template, str):
        out = template
        for key, value in values.items():
            out = out.replace("{{" + key + "}}", value)
        return out
    if isinstance(template, dict):
        return {k: render_template(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [render_template(v, values) for v in template]
    return template


def get_path(data: Any, path: str) -> Any:
    """Follow a dot path like "choices.0.message.content" into JSON. Returns None if missing."""
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
        if current is None:
            return None
    return current


def _to_tool_call(item: Any) -> ToolCall:
    """Accept {name, args}, {name, arguments} or OpenAI-style {function: {name, arguments}}."""
    if not isinstance(item, dict):
        return ToolCall(name=str(item))
    if isinstance(item.get("function"), dict):
        item = item["function"]
    args = item.get("args", item.get("arguments")) or {}
    if not isinstance(args, dict):
        args = {"_raw": str(args)}
    return ToolCall(name=str(item.get("name", "?")), args=args)
