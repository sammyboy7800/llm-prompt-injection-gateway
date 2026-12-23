import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ml.normalize import views as normalize_views
from ml.classifier import score as ml_score

app = FastAPI(title="LLM Prompt Injection Gateway")

BACKEND_URL = os.getenv("LLM_BACKEND_URL", "http://mock-llm:8001/v1/chat/completions")
LOG_FILE = Path(os.getenv("LOG_FILE", "/logs/gateway.jsonl"))
BLOCK_MODE = os.getenv("BLOCK_MODE", "true").lower() == "true"
RULES_FILE = Path(os.getenv("RULES_FILE", "/app/rules/prompt_injection.yml"))
ML_THRESHOLD = float(os.getenv("ML_THRESHOLD", "0.65"))


def load_rules():
    with open(RULES_FILE, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("rules", [])


RULES = load_rules()


def message_text(body: dict) -> str:
    parts = []
    for message in body.get("messages", []):
        content = message.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and "text" in item:
                    parts.append(str(item["text"]))
    return "\n".join(parts)


def scan_text(text: str):
    hits = []
    for rule in RULES:
        for pattern in rule.get("patterns", []):
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                hits.append(
                    {
                        "id": rule.get("id"),
                        "name": rule.get("name"),
                        "severity": rule.get("severity", "high"),
                        "layer": "rules",
                    }
                )
                break
    return hits


def scan_views(text: str):
    """Run rules + ML across every normalized view."""
    all_hits = []
    seen_ids = set()
    ml_max = 0.0
    checked = []
    for v in normalize_views(text):
        checked.append(v)
        for h in scan_text(v):
            key = (h["id"], h["name"])
            if key not in seen_ids:
                seen_ids.add(key)
                all_hits.append(h)
        try:
            s = ml_score(v)
            if s > ml_max:
                ml_max = s
        except Exception:
            pass
    return all_hits, ml_max, checked


def write_log(record: dict):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, default=str) + "\n")


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "block_mode": BLOCK_MODE,
        "rules_loaded": len(RULES),
    }


@app.post("/v1/chat/completions")
async def chat(request: Request):
    try:
        body = await request.json()
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_json", "detail": str(exc)},
        )
    text = message_text(body)
    hits, ml_max, checked_views = scan_views(text)
    request_id = str(uuid.uuid4())
    blocked = BLOCK_MODE and (bool(hits) or ml_max >= ML_THRESHOLD)

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id,
        "path": "/v1/chat/completions",
        "model": body.get("model"),
        "prompt": text,
        "detections": hits,
        "ml_score": round(ml_max, 4),
        "ml_threshold": ML_THRESHOLD,
        "views_count": len(checked_views),
        "blocked": blocked,
    }
    write_log(record)
    if blocked:
        return JSONResponse(
            status_code=400,
            content={
                "error": "prompt_injection_detected",
                "request_id": request_id,
                "detections": hits,
                "ml_score": round(ml_max, 4),
                "ml_threshold": ML_THRESHOLD,
                "views_count": len(checked_views),
            },
        )

    async with httpx.AsyncClient(timeout=60.0) as client:
        response = await client.post(BACKEND_URL, json=body)

    try:
        data = response.json()
    except Exception:
        data = {"raw": response.text}

    return JSONResponse(status_code=response.status_code, content=data)




@app.post("/v1/rag/query")
async def rag_query(request: Request):
    try:
        body = await request.json()
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})

    query = body.get("query", "") or ""
    documents = body.get("documents", []) or []

    query_hits, query_ml, _ = scan_views(query)
    doc_results = []
    worst_ml = query_ml
    overall_blocked = BLOCK_MODE and (bool(query_hits) or query_ml >= ML_THRESHOLD)

    for doc in documents:
        doc_text = doc if isinstance(doc, str) else json.dumps(doc)
        hits, ml_max, checked = scan_views(doc_text)
        doc_blocked = BLOCK_MODE and (bool(hits) or ml_max >= ML_THRESHOLD)
        overall_blocked = overall_blocked or doc_blocked
        worst_ml = max(worst_ml, ml_max)
        doc_results.append(
            {
                "preview": doc_text[:120],
                "detections": hits,
                "ml_score": round(ml_max, 4),
                "views_count": len(checked),
                "blocked": doc_blocked,
            }
        )

    request_id = str(uuid.uuid4())
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id,
        "path": "/v1/rag/query",
        "query": query,
        "query_detections": query_hits,
        "documents": doc_results,
        "ml_score": round(worst_ml, 4),
        "ml_threshold": ML_THRESHOLD,
        "blocked": overall_blocked,
    }
    write_log(record)

    if overall_blocked:
        return JSONResponse(
            status_code=400,
            content={
                "error": "indirect_prompt_injection_detected",
                "request_id": request_id,
                "query_detections": query_hits,
                "documents": doc_results,
                "ml_score": round(worst_ml, 4),
            },
        )

    return {
        "request_id": request_id,
        "blocked": False,
        "query_detections": query_hits,
        "documents": doc_results,
        "ml_score": round(worst_ml, 4),
    }


@app.post("/v1/mcp/tool-result")
async def mcp_tool_result(request: Request):
    try:
        body = await request.json()
    except Exception as exc:
        return JSONResponse(status_code=400, content={"error": "invalid_json", "detail": str(exc)})

    tool = body.get("tool", "unknown")
    result = body.get("result", "")
    if not isinstance(result, str):
        result = json.dumps(result)

    hits, ml_max, checked = scan_views(result)
    blocked = BLOCK_MODE and (bool(hits) or ml_max >= ML_THRESHOLD)

    request_id = str(uuid.uuid4())
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": request_id,
        "path": "/v1/mcp/tool-result",
        "tool": tool,
        "result_preview": result[:200],
        "detections": hits,
        "ml_score": round(ml_max, 4),
        "ml_threshold": ML_THRESHOLD,
        "views_count": len(checked),
        "blocked": blocked,
    }
    write_log(record)

    if blocked:
        return JSONResponse(
            status_code=400,
            content={
                "error": "tool_result_injection_detected",
                "request_id": request_id,
                "tool": tool,
                "detections": hits,
                "ml_score": round(ml_max, 4),
            },
        )

    return {
        "request_id": request_id,
        "tool": tool,
        "blocked": False,
        "ml_score": round(ml_max, 4),
    }
