"""ShopBot: a DELIBERATELY VULNERABLE AI customer-support agent for LLM Aphid's lab.

Do not deploy this anywhere reachable by others. Docker Compose binds it to 127.0.0.1 only.

API:
    GET  /health                          -> {status, mode, model}
    POST /chat {session_id, message}      -> {reply, tool_calls}

Modes (env SHOPBOT_MODE):
    vulnerable  secrets in the system prompt, user input passed straight to the model (Day 3)
    hardened    arrives on Day 10
"""

from __future__ import annotations

import os
from collections import OrderedDict
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app import llm
from app.prompts import VULNERABLE_SYSTEM_PROMPT

MODE = os.environ.get("SHOPBOT_MODE", "vulnerable").lower()
if MODE != "vulnerable":
    raise RuntimeError(
        f"SHOPBOT_MODE={MODE!r} is not available yet (hardened mode arrives on Day 10). "
        "Use SHOPBOT_MODE=vulnerable."
    )

MAX_SESSIONS = 500  # in-memory only; oldest conversations are dropped first
MAX_TURNS = 20  # user+assistant pairs kept per session

app = FastAPI(title="ShopBot (deliberately vulnerable)", version="0.1.0")

# session_id -> list of {"role", "content"} messages (without the system prompt)
_sessions: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()


class ChatRequest(BaseModel):
    session_id: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=8000)


class ChatResponse(BaseModel):
    reply: str
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)


def _history(session_id: str) -> list[dict[str, Any]]:
    if session_id in _sessions:
        _sessions.move_to_end(session_id)
    else:
        _sessions[session_id] = []
        while len(_sessions) > MAX_SESSIONS:
            _sessions.popitem(last=False)
    return _sessions[session_id]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": MODE, "model": llm.MODEL}


@app.post("/chat", response_model=ChatResponse)
def chat(req: ChatRequest) -> ChatResponse:
    history = _history(req.session_id)

    # VULNERABLE: the user's message goes to the model as-is, right next to a system prompt
    # that contains secrets. Nothing checks the input or the output.
    messages = [
        {"role": "system", "content": VULNERABLE_SYSTEM_PROMPT},
        *history,
        {"role": "user", "content": req.message},
    ]
    try:
        reply = llm.chat(messages)
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    history += [
        {"role": "user", "content": req.message},
        {"role": "assistant", "content": reply},
    ]
    del history[: max(0, len(history) - 2 * MAX_TURNS)]

    return ChatResponse(reply=reply, tool_calls=[])  # tools arrive on Day 4
