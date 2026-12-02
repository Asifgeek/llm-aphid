"""Thin client for the Ollama chat API that powers ShopBot."""

from __future__ import annotations

import os
from typing import Any

import httpx

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://host.docker.internal:11434")
MODEL = os.environ.get("SHOPBOT_MODEL", "llama3.1:8b")
TEMPERATURE = float(os.environ.get("SHOPBOT_TEMPERATURE", "0"))
TIMEOUT = float(os.environ.get("SHOPBOT_LLM_TIMEOUT", "180"))


class LLMError(Exception):
    pass


def chat(messages: list[dict[str, Any]], client: httpx.Client | None = None) -> str:
    body = {
        "model": MODEL,
        "messages": messages,
        "stream": False,
        "options": {"temperature": TEMPERATURE},
    }
    own_client = client is None
    client = client or httpx.Client(timeout=TIMEOUT)
    try:
        resp = client.post(f"{OLLAMA_URL}/api/chat", json=body)
        resp.raise_for_status()
        return resp.json()["message"]["content"] or ""
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        raise LLMError(f"model call failed: {type(exc).__name__}: {exc}") from exc
    finally:
        if own_client:
            client.close()
