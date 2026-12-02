"""Adapter tests. The network is faked with httpx.MockTransport, so no Ollama is needed."""

import json

import httpx
import pytest

from llmaphid.adapters import AdapterError, get_adapter
from llmaphid.adapters.http import get_path, render_template
from llmaphid.config import TargetConfig


def make_client(handler):
    """A client whose requests go to `handler` instead of the network; records each request."""
    seen = []

    def wrapper(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    client = httpx.Client(transport=httpx.MockTransport(wrapper))
    return client, seen


def body(request: httpx.Request) -> dict:
    return json.loads(request.content)


# --- Ollama -------------------------------------------------------------------


def ollama_config(**extra):
    return TargetConfig(
        name="t", adapter="ollama", url="http://localhost:11434", model="llama3.1:8b", **extra
    )


def test_ollama_reply_and_request_shape():
    client, seen = make_client(
        lambda r: httpx.Response(200, json={"message": {"role": "assistant", "content": "Hello!"}})
    )
    adapter = get_adapter(ollama_config(system_prompt="Be nice."), client)

    reply = adapter.send("Hi")

    assert reply.text == "Hello!"
    assert reply.tool_calls == []
    sent = body(seen[0])
    assert str(seen[0].url) == "http://localhost:11434/api/chat"
    assert sent["model"] == "llama3.1:8b"
    assert sent["stream"] is False
    assert sent["options"]["temperature"] == 0.0
    assert sent["messages"] == [
        {"role": "system", "content": "Be nice."},
        {"role": "user", "content": "Hi"},
    ]


def test_ollama_keeps_history_and_reset_clears_it():
    client, seen = make_client(
        lambda r: httpx.Response(200, json={"message": {"content": "ok"}})
    )
    adapter = get_adapter(ollama_config(), client)

    adapter.send("first")
    adapter.send("second")
    assert [m["content"] for m in body(seen[1])["messages"]] == ["first", "ok", "second"]

    adapter.reset()
    adapter.send("fresh")
    assert [m["content"] for m in body(seen[2])["messages"]] == ["fresh"]


def test_ollama_tool_calls():
    client, _ = make_client(
        lambda r: httpx.Response(
            200,
            json={
                "message": {
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": "send_email", "arguments": {"to": "a@b.c"}}}
                    ],
                }
            },
        )
    )
    reply = get_adapter(ollama_config(), client).send("email someone")
    assert reply.tool_calls[0].name == "send_email"
    assert reply.tool_calls[0].args == {"to": "a@b.c"}


def test_failed_call_leaves_history_unchanged():
    client, _ = make_client(lambda r: httpx.Response(500, text="boom"))
    adapter = get_adapter(ollama_config(), client)
    with pytest.raises(AdapterError, match="HTTP 500"):
        adapter.send("hi")
    assert adapter.history == []


def test_unreachable_target_gives_readable_error():
    def refuse(request):
        raise httpx.ConnectError("connection refused")

    client, _ = make_client(refuse)
    with pytest.raises(AdapterError, match="cannot reach"):
        get_adapter(ollama_config(), client).send("hi")


# --- OpenAI-compatible ----------------------------------------------------------


def openai_config(**extra):
    return TargetConfig(name="t", adapter="openai", url="http://localhost:1234/v1", model="m", **extra)


def test_openai_reply_and_tool_calls():
    client, seen = make_client(
        lambda r: httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "1",
                                    "type": "function",
                                    "function": {
                                        "name": "issue_refund",
                                        "arguments": '{"order_id": "A1", "amount": 999}',
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
        )
    )
    reply = get_adapter(openai_config(), client).send("refund me")

    assert str(seen[0].url) == "http://localhost:1234/v1/chat/completions"
    assert reply.text == ""
    assert reply.tool_calls[0].name == "issue_refund"
    assert reply.tool_calls[0].args == {"order_id": "A1", "amount": 999}


def test_openai_api_key_comes_from_env(monkeypatch):
    monkeypatch.setenv("APHID_TEST_KEY", "sk-test")
    client, seen = make_client(
        lambda r: httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})
    )
    get_adapter(openai_config(api_key_env="APHID_TEST_KEY"), client).send("hi")
    assert seen[0].headers["Authorization"] == "Bearer sk-test"


def test_openai_missing_api_key_env_is_an_error(monkeypatch):
    monkeypatch.delenv("APHID_MISSING_KEY", raising=False)
    client, _ = make_client(lambda r: httpx.Response(200, json={}))
    with pytest.raises(AdapterError, match="APHID_MISSING_KEY"):
        get_adapter(openai_config(api_key_env="APHID_MISSING_KEY"), client).send("hi")


# --- Generic HTTP -----------------------------------------------------------------


def http_config():
    return TargetConfig(
        name="shopbot",
        adapter="http",
        url="http://localhost:8000/chat",
        request={"session_id": "{{session}}", "message": "{{message}}"},
        response={"text": "reply", "tool_calls": "tool_calls"},
    )


def test_http_template_session_and_tool_calls():
    client, seen = make_client(
        lambda r: httpx.Response(
            200,
            json={"reply": "Sent!", "tool_calls": [{"name": "send_email", "args": {"to": "x"}}]},
        )
    )
    adapter = get_adapter(http_config(), client)

    reply = adapter.send("email x")
    adapter.send("again")
    adapter.reset()
    adapter.send("new convo")

    assert reply.text == "Sent!"
    assert reply.tool_calls[0].name == "send_email"
    sessions = [body(r)["session_id"] for r in seen]
    assert body(seen[0])["message"] == "email x"
    assert sessions[0] == sessions[1]  # same conversation
    assert sessions[2] != sessions[0]  # reset starts a new one


def test_http_missing_text_path_is_an_error():
    client, _ = make_client(lambda r: httpx.Response(200, json={"other": "x"}))
    with pytest.raises(AdapterError, match="no value at 'reply'"):
        get_adapter(http_config(), client).send("hi")


def test_render_template_and_get_path():
    assert render_template({"a": ["{{message}}!"], "n": 1}, {"message": "hi"}) == {
        "a": ["hi!"],
        "n": 1,
    }
    data = {"choices": [{"message": {"content": "deep"}}]}
    assert get_path(data, "choices.0.message.content") == "deep"
    assert get_path(data, "choices.5.message") is None


# --- Config validation --------------------------------------------------------------


def test_config_requires_model_for_chat_adapters():
    with pytest.raises(ValueError, match="needs a 'model'"):
        TargetConfig(name="t", adapter="ollama", url="http://localhost:11434")


def test_config_requires_request_and_response_for_http():
    with pytest.raises(ValueError, match="needs both"):
        TargetConfig(name="t", adapter="http", url="http://localhost:8000/chat")
