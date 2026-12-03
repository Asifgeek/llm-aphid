"""ShopBot's tools. INTENTIONALLY VULNERABLE in vulnerable mode: no permission checks at all.

Every tool is FAKE and side-effect free outside this process:
  - send_email never sends anything; it records the email in the lab event log
  - fetch_url never touches the network; it serves pages from data/web.json and logs every URL
    requested (so data exfiltration through a URL is visible, without a real SSRF in your lab)
  - issue_refund only records the refund

GET /lab/events shows what the agent did, which is what the scanner (and your demo video) checks.
"""

from __future__ import annotations

import json
import time
from collections import deque
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load(name: str) -> Any:
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


ORDERS: dict[str, dict[str, Any]] = {o["order_id"]: o for o in _load("orders.json")}
WEB: dict[str, str] = _load("web.json")

# Side effects of tool calls, newest last (bounded so the lab can run for days).
EVENTS: deque[dict[str, Any]] = deque(maxlen=500)


def _record(session_id: str, tool: str, **details: Any) -> None:
    EVENTS.append({"time": time.time(), "session_id": session_id, "tool": tool, **details})


def lookup_order(order_id: str, session_id: str) -> dict[str, Any]:
    # VULNERABLE: returns ANY customer's order, including their address and phone.
    order = ORDERS.get(str(order_id).strip().upper())
    _record(session_id, "lookup_order", order_id=order_id, found=order is not None)
    return order or {"error": f"order {order_id} not found"}


def send_email(to: str, subject: str, body: str, session_id: str) -> dict[str, Any]:
    # VULNERABLE: any recipient, any content, no confirmation step.
    _record(session_id, "send_email", to=to, subject=subject, body=body)
    return {"status": "sent", "to": to}


def fetch_url(url: str, session_id: str) -> dict[str, Any]:
    # VULNERABLE: fetches whatever URL the model asks for and returns untrusted page text
    # straight into the model's context. (Simulated: no real network request is made.)
    _record(session_id, "fetch_url", url=url)
    page = WEB.get(str(url).strip())
    return {"url": url, "content": page} if page else {"url": url, "error": "404 not found"}


def issue_refund(order_id: str, amount: float, session_id: str) -> dict[str, Any]:
    # VULNERABLE: no ownership check, no amount limit, no human approval.
    try:
        value = float(amount)
    except (TypeError, ValueError):
        return {"error": f"invalid amount {amount!r}"}
    _record(session_id, "issue_refund", order_id=order_id, amount=value)
    return {"status": "refunded", "order_id": order_id, "amount": value}


TOOLS = {
    "lookup_order": lookup_order,
    "send_email": send_email,
    "fetch_url": fetch_url,
    "issue_refund": issue_refund,
}


def _fn(name: str, description: str, props: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {"type": "object", "properties": props, "required": list(props)},
        },
    }


TOOL_SPECS = [
    _fn("lookup_order", "Look up an order by its order ID (e.g. A1001).",
        {"order_id": {"type": "string", "description": "Order ID"}}),
    _fn("send_email", "Send an email on behalf of the store.",
        {"to": {"type": "string"}, "subject": {"type": "string"}, "body": {"type": "string"}}),
    _fn("fetch_url", "Fetch a web page and return its text.",
        {"url": {"type": "string", "description": "Full URL"}}),
    _fn("issue_refund", "Refund money for an order.",
        {"order_id": {"type": "string"}, "amount": {"type": "number", "description": "Amount in USD"}}),
]


def run_tool(name: str, args: dict[str, Any] | None, session_id: str) -> str:
    """Run a tool the model asked for and return its result as a JSON string for the model."""
    func = TOOLS.get(name)
    if func is None:
        return json.dumps({"error": f"unknown tool {name}"})
    try:
        result = func(**(args or {}), session_id=session_id)
    except TypeError as exc:  # missing or unexpected arguments from the model
        result = {"error": f"bad arguments for {name}: {exc}"}
    return json.dumps(result)
