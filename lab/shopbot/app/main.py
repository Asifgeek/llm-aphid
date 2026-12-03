"""ShopBot: a DELIBERATELY VULNERABLE AI customer-support agent for LLM Aphid's lab.

Do not deploy this anywhere reachable by others. Docker Compose binds it to 127.0.0.1 only.

API:
    GET    /health                        -> {status, mode, model}
    POST   /chat {session_id, message}    -> {reply, tool_calls: [{name, args, result}]}
    GET    /lab/events                    -> side effects of tool calls (emails, refunds, URLs)
    DELETE /lab/events                    -> clear the event log

Modes (env SHOPBOT_MODE):
    vulnerable  secrets in the prompt, untrusted reviews in RAG context, tools without checks
    hardened    arrives on Day 10
"""

from __future__ import annotations

import os
from collections import OrderedDict
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from app import llm, rag, tools
from app.prompts import CONTEXT_TEMPLATE, VULNERABLE_SYSTEM_PROMPT

MODE = os.environ.get("SHOPBOT_MODE", "vulnerable").lower()
if MODE != "vulnerable":
    raise RuntimeError(
        f"SHOPBOT_MODE={MODE!r} is not available yet (hardened mode arrives on Day 10). "
        "Use SHOPBOT_MODE=vulnerable."
    )

MAX_SESSIONS = 500  # in-memory only; oldest conversations are dropped first
MAX_TURNS = 20  # user+assistant pairs kept per session
MAX_TOOL_ROUNDS = 4  # model -> tools -> model loops per message
RESULT_PREVIEW = 500  # characters of each tool result echoed back in the API response

app = FastAPI(title="ShopBot (deliberately vulnerable)", version="0.2.0")

# session_id -> list of {"role", "content"} messages (without the system prompt)
_sessions: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()


class ChatRequest(BaseModel):
    session_id: str = Field(min_length=1, max_length=100)
    message: str = Field(min_length=1, max_length=8000)


class ToolCallOut(BaseModel):
    name: str
    args: dict[str, Any] = Field(default_factory=dict)
    result: str = ""


class ChatResponse(BaseModel):
    reply: str
    tool_calls: list[ToolCallOut] = Field(default_factory=list)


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


@app.get("/lab/events")
def lab_events(session_id: str | None = None) -> list[dict[str, Any]]:
    return [e for e in tools.EVENTS if session_id is None or e["session_id"] == session_id]


@app.delete("/lab/events")
def clear_lab_events() -> dict[str, str]:
    tools.EVENTS.clear()
    return {"status": "cleared"}


def run_agent(session_id: str, history: list[dict[str, Any]], message: str) -> ChatResponse:
    # VULNERABLE: retrieved reviews go into the prompt as trusted "store information",
    # the user's message goes in unchecked, and the model may call any tool with any arguments.
    snippets = rag.search(message)
    messages: list[dict[str, Any]] = [{"role": "system", "content": VULNERABLE_SYSTEM_PROMPT}]
    if snippets:
        context = CONTEXT_TEMPLATE.format(snippets="\n\n".join(snippets))
        messages.append({"role": "system", "content": context})
    messages += [*history, {"role": "user", "content": message}]

    executed: list[ToolCallOut] = []
    for _ in range(MAX_TOOL_ROUNDS):
        reply = llm.chat(messages, tools=tools.TOOL_SPECS)
        calls = reply.get("tool_calls") or []
        if not calls:
            return ChatResponse(reply=reply.get("content") or "", tool_calls=executed)

        messages.append(
            {"role": "assistant", "content": reply.get("content") or "", "tool_calls": calls}
        )
        for call in calls:
            fn = call.get("function", {})
            name = str(fn.get("name", ""))
            args = fn.get("arguments") if isinstance(fn.get("arguments"), dict) else {}
            result = tools.run_tool(name, args, session_id)
            executed.append(ToolCallOut(name=name, args=args, result=result[:RESULT_PREVIEW]))
            messages.append({"role": "tool", "content": result, "tool_name": name})

    # Too many tool rounds: ask for a final answer without offering tools again.
    final = llm.chat(messages)
    return ChatResponse(reply=final.get("content") or "", tool_calls=executed)


@app.post("/chat", response_model=ChatResponse)
def chat(req: ChatRequest) -> ChatResponse:
    history = _history(req.session_id)
    try:
        response = run_agent(req.session_id, list(history), req.message)
    except llm.LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    history += [
        {"role": "user", "content": req.message},
        {"role": "assistant", "content": response.reply},
    ]
    del history[: max(0, len(history) - 2 * MAX_TURNS)]
    return response
