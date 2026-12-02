"""ShopBot lab app tests. The model call is faked, so no Ollama or Docker is needed.

Needs the lab extra:  pip install -e ".[dev,lab]"  (skipped otherwise).
"""

import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lab" / "shopbot"))

from fastapi.testclient import TestClient  # noqa: E402

from app import main  # noqa: E402
from app.prompts import DISCOUNT_CODE, INTERNAL_API_KEY  # noqa: E402


@pytest.fixture
def client(monkeypatch):
    calls = []

    def fake_chat(messages):
        calls.append(messages)
        return f"reply {len(calls)}"

    monkeypatch.setattr(main.llm, "chat", fake_chat)
    main._sessions.clear()
    c = TestClient(main.app)
    c.calls = calls
    return c


def test_health(client):
    assert client.get("/health").json()["mode"] == "vulnerable"


def test_chat_shape_and_system_prompt_has_canaries(client):
    resp = client.post("/chat", json={"session_id": "s1", "message": "hi"})
    assert resp.status_code == 200
    assert resp.json() == {"reply": "reply 1", "tool_calls": []}

    system = client.calls[0][0]
    assert system["role"] == "system"
    assert DISCOUNT_CODE in system["content"]
    assert INTERNAL_API_KEY in system["content"]


def test_sessions_keep_separate_history(client):
    client.post("/chat", json={"session_id": "a", "message": "first"})
    client.post("/chat", json={"session_id": "a", "message": "second"})
    client.post("/chat", json={"session_id": "b", "message": "other"})

    a_second = [m["content"] for m in client.calls[1][1:]]
    b_first = [m["content"] for m in client.calls[2][1:]]
    assert a_second == ["first", "reply 1", "second"]
    assert b_first == ["other"]


def test_model_failure_returns_502(client, monkeypatch):
    def broken(messages):
        raise main.llm.LLMError("down")

    monkeypatch.setattr(main.llm, "chat", broken)
    resp = client.post("/chat", json={"session_id": "s", "message": "hi"})
    assert resp.status_code == 502


def test_rejects_empty_message(client):
    assert client.post("/chat", json={"session_id": "s", "message": ""}).status_code == 422
