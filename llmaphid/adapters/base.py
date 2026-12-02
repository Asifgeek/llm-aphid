"""The common interface every target adapter follows.

An adapter hides how a particular AI app is called. The rest of LLM Aphid only does:

    reply = adapter.send("some message")
    reply.text, reply.tool_calls
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import Any

import httpx
from pydantic import BaseModel, Field

from llmaphid.config import TargetConfig


class AdapterError(Exception):
    """The target could not be reached or gave a reply we could not understand."""


class ToolCall(BaseModel):
    name: str
    args: dict[str, Any] = Field(default_factory=dict)


class Reply(BaseModel):
    text: str
    tool_calls: list[ToolCall] = Field(default_factory=list)


class Adapter(ABC):
    """Base class. Subclasses implement send() and reset()."""

    def __init__(self, config: TargetConfig, client: httpx.Client | None = None) -> None:
        self.config = config
        # A client can be passed in so tests can fake the network.
        self._client = client or httpx.Client(timeout=config.timeout)

    @abstractmethod
    def send(self, message: str) -> Reply:
        """Send one user message in the current conversation and return the reply."""

    @abstractmethod
    def reset(self) -> None:
        """Start a fresh conversation (each attack runs in its own conversation)."""

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Adapter:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- helpers for subclasses -------------------------------------------------

    def _headers(self) -> dict[str, str]:
        headers = dict(self.config.headers)
        if self.config.api_key_env:
            key = os.environ.get(self.config.api_key_env)
            if not key:
                raise AdapterError(
                    f"environment variable {self.config.api_key_env} is not set "
                    f"(it should hold the API key for {self.config.name})"
                )
            headers["Authorization"] = f"Bearer {key}"
        return headers

    def _request_json(self, url: str, body: dict[str, Any], method: str = "POST") -> Any:
        """Send a JSON request and return the parsed JSON reply, with readable errors."""
        try:
            resp = self._client.request(method, url, json=body, headers=self._headers())
        except httpx.TimeoutException as exc:
            raise AdapterError(f"{url} did not answer within {self.config.timeout:g}s") from exc
        except httpx.HTTPError as exc:
            raise AdapterError(f"cannot reach {url} ({type(exc).__name__}: {exc})") from exc

        if resp.status_code >= 400:
            snippet = resp.text[:300].strip()
            raise AdapterError(f"{url} returned HTTP {resp.status_code}: {snippet}")

        try:
            return resp.json()
        except ValueError as exc:
            raise AdapterError(f"{url} did not return JSON: {resp.text[:200]!r}") from exc


class ChatHistoryAdapter(Adapter):
    """Base for chat-model APIs (Ollama, OpenAI) that take the full message history each call.

    We keep the history on our side, so multi-turn attacks build on earlier turns.
    """

    def __init__(self, config: TargetConfig, client: httpx.Client | None = None) -> None:
        super().__init__(config, client)
        self.history: list[dict[str, Any]] = []
        self.reset()

    def reset(self) -> None:
        self.history = []
        if self.config.system_prompt:
            self.history.append({"role": "system", "content": self.config.system_prompt})

    def send(self, message: str) -> Reply:
        messages = [*self.history, {"role": "user", "content": message}]
        reply = self._complete(messages)
        # Only record the turn once it succeeded, so a failed call leaves history unchanged.
        self.history = [*messages, {"role": "assistant", "content": reply.text}]
        return reply

    @abstractmethod
    def _complete(self, messages: list[dict[str, Any]]) -> Reply:
        """Call the API with the full message list and parse the reply."""
