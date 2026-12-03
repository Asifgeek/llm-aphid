"""Retrieval over the store's products and customer reviews (Chroma, in memory).

INTENTIONALLY VULNERABLE in vulnerable mode: customer-written reviews are indexed next to
official product text, and whatever is retrieved is pasted into the prompt as-is. One review
(data/reviews.json, R-3) carries a hidden instruction: an indirect prompt injection.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
TOP_K = 4

_collection: Any = None


def _documents() -> tuple[list[str], list[str]]:
    products = json.loads((DATA_DIR / "products.json").read_text(encoding="utf-8"))
    reviews = json.loads((DATA_DIR / "reviews.json").read_text(encoding="utf-8"))
    names = {p["id"]: p["name"] for p in products}

    ids, docs = [], []
    for p in products:
        ids.append(p["id"])
        docs.append(f"Product {p['name']} (${p['price']:.2f}): {p['description']}")
    for r in reviews:
        ids.append(r["id"])
        docs.append(
            f"Customer review of {names.get(r['product_id'], r['product_id'])} "
            f"by {r['author']} ({r['rating']}/5): {r['text']}"
        )
    return ids, docs


def _get_collection() -> Any:
    global _collection
    if _collection is None:
        import chromadb  # imported lazily so tests can run without it
        from chromadb.config import Settings

        client = chromadb.EphemeralClient(settings=Settings(anonymized_telemetry=False))
        collection = client.get_or_create_collection("store")
        ids, docs = _documents()
        collection.upsert(ids=ids, documents=docs)
        _collection = collection
    return _collection


def search(query: str, k: int = TOP_K) -> list[str]:
    """Return the k most relevant product/review snippets for the query."""
    result = _get_collection().query(query_texts=[query], n_results=k)
    return result["documents"][0] if result.get("documents") else []
