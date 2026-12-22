"""Optional Ollama integration. Only a fixed projection may leave the process."""

from http.client import HTTPConnection, HTTPException
import json
import re

from .inputs import require, unique_pairs

MODEL = "qwen2.5:0.5b"
PORT = 11434
MAX_REPLY = 16384
MAX_CALLS = 3
SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "recommendation": {"type": "string", "maxLength": 220},
        "question": {"type": "string", "maxLength": 220},
    },
    "required": ["recommendation", "question"],
}
TASK = (
    "Help a security reviewer. Use only the supplied control and risk factors. "
    "Suggest a small preventive change to the software. Explain what to change, "
    "then ask about a missing assumption that could affect the choice. "
    "Do not repeat the guidance or describe a test as the change. "
    "Do not invent facts, versions or identifiers. Do not approve changes or score risk. "
    "Use short English sentences without markup, URLs, commands or code. "
    "Return a JSON object with recommendation and question. End the question with a question mark."
)


def payload(row):
    # No identifiers, paths, packages, scanner text, snippets or analyst free text.
    rating = row["assessment"] or {}
    safe = {
        "category": row["title"], "action": row["action"],
        "priority": row["priority"], "likelihood": rating.get("likelihood"),
        "impact": rating.get("impact"), "fix_listed": bool(row["evidence"]["fixes"]),
    }
    return {
        "model": MODEL, "stream": False, "format": SCHEMA,
        "options": {"temperature": 0, "num_predict": 180},
        "messages": [
            {"role": "system", "content": TASK},
            {"role": "user", "content": json.dumps(safe, sort_keys=True)},
        ],
    }


def validate(raw):
    obj = json.loads(raw, object_pairs_hook=unique_pairs)
    require(isinstance(obj, dict) and obj.get("done") is True
            and obj.get("model") == MODEL and obj.get("done_reason") in (None, "stop"),
            "unexpected completion")
    msg = obj.get("message")
    require(isinstance(msg, dict) and msg.get("role") == "assistant"
            and not msg.get("tool_calls") and isinstance(msg.get("content"), str),
            "invalid response")
    draft = json.loads(msg["content"], object_pairs_hook=unique_pairs)
    require(isinstance(draft, dict) and set(draft) == set(SCHEMA["required"]),
            "unexpected draft fields")
    for value in draft.values():
        require(isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9 ,.'?()-]{9,219}", value)
                and not re.search(r"\w\.\w", value), "unsafe draft text")
    require(draft["question"].endswith("?"), "question missing")
    return draft


def request_draft(row):
    # Direct loopback connection with no redirects or environment proxy handling.
    conn = HTTPConnection("127.0.0.1", PORT, timeout=30)
    try:
        conn.request("POST", "/api/chat", json.dumps(payload(row)).encode(),
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        require(response.status == 200, "local service unavailable")
        raw = response.read(MAX_REPLY + 1)
        require(len(raw) <= MAX_REPLY, "oversize reply")
        return validate(raw)
    finally:
        conn.close()


def repeats_guidance(text, row):
    """Flag close lexical matches. Low overlap is not evidence of correctness."""
    def words(value):
        return set(re.findall(r"[a-z0-9]+", value.lower()))

    advice = words(text)
    for field in ("action", "verify"):
        baseline = words(row[field])
        overlap = len(advice & baseline) / len(advice | baseline)
        if overlap >= 0.8:
            return True
    return False


def enrich(report):
    """Stop at the first service failure. Retain all deterministic findings."""
    report["model"] = MODEL
    available = True
    for i, row in enumerate(report["findings"]):
        if not available or i >= MAX_CALLS:
            row["assistant"] = {"status": "skipped"}
            continue
        try:
            draft = request_draft(row)
            repeated = repeats_guidance(draft["recommendation"], row)
            row["assistant"] = {"status": "unverified", "repeats_guidance": repeated, **draft}
        except (OSError, ValueError, RecursionError, HTTPException):
            row["assistant"] = {"status": "unavailable or rejected"}
            available = False
