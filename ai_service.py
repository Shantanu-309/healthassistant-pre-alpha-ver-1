import json
import re
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import requests

import key_store

PROMPT_DIR = Path(__file__).parent / "prompts"
INTERVIEW_PROMPT = (PROMPT_DIR / "interview.txt").read_text(encoding="utf-8")
_REPORT_TEMPLATE = (PROMPT_DIR / "report.txt").read_text(encoding="utf-8")
REPORT_PROMPTS = {
    depth: _REPORT_TEMPLATE.replace("{{DEPTH_RULES}}", (PROMPT_DIR / f"depth_{depth}.txt").read_text(encoding="utf-8").strip())
    for depth in ("brief", "standard", "full")
}

TRIAGE_LEVELS = ("low", "moderate", "high", "emergency")
# Low-risk cases get a shorter report from the faster model; anything serious (or unknown) gets full depth.
TRIAGE_TO_DEPTH = {"low": "brief", "moderate": "standard", "high": "full", "emergency": "full"}
MAX_TOKENS = {"interview": 2048, "brief": 4096, "standard": 6144, "full": 8192}

# Reports can take a while to generate; (connect timeout, read timeout) in seconds.
CONNECT_TIMEOUT = 8
# Seconds one model may take to answer, then the whole fallback chain's budget, per mode.
# Without these, one overloaded model can keep the user waiting for minutes.
ATTEMPT_TIMEOUT = {"interview": 25, "brief": 45, "standard": 75, "full": 100}
CHAIN_BUDGET = {"interview": 60, "brief": 90, "standard": 150, "full": 170}
BUSY_COOLDOWN = 45
SHORT_COOLDOWN = 60          # per-minute limit hit
LONG_COOLDOWN = 60 * 60      # daily limit hit

# Last few provider failures, shown in the admin portal for troubleshooting.
recent_errors = deque(maxlen=50)
# (key_id, model) -> unix time when that key may be tried again on that model.
cooldowns = {}
busy_models = {}


class ProviderError(Exception):
    def __init__(self, message, status=None, body=""):
        super().__init__(message)
        self.status = status
        self.body = body or ""


class AllProvidersFailed(Exception):
    def __init__(self, details):
        super().__init__("All AI providers failed.")
        self.details = details


def _short(text, limit=200):
    text = str(text)
    return text if len(text) <= limit else f"{text[:limit]}…"


def _http_error(response):
    return ProviderError(f"HTTP {response.status_code}: {_short(response.text)}", response.status_code, response.text)


def _gemini(api_key, model, system_prompt, conversation, thinking_level=None, max_output_tokens=16384, timeout=60):
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}

    def send(use_thinking):
        generation_config = {"responseMimeType": "application/json", "maxOutputTokens": max_output_tokens}
        if use_thinking:
            generation_config["thinkingConfig"] = {"thinkingLevel": thinking_level}
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": conversation,
            "generationConfig": generation_config,
        }
        return requests.post(url, headers=headers, json=body, timeout=(CONNECT_TIMEOUT, timeout))

    response = send(bool(thinking_level))
    # Models without adjustable thinking reject thinkingConfig with a 400.
    if not response.ok and thinking_level and response.status_code == 400 and "thinking" in response.text.lower():
        response = send(False)
    if not response.ok:
        raise _http_error(response)
    try:
        return response.json()["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, ValueError):
        raise ProviderError("Empty response from Gemini.")


def _to_openai_messages(system_prompt, conversation):
    messages = [{"role": "system", "content": system_prompt}]
    for entry in conversation:
        role = "assistant" if entry.get("role") == "model" else "user"
        parts = []
        for part in entry.get("parts", []):
            if part.get("text"):
                parts.append({"type": "text", "text": part["text"]})
            elif part.get("inlineData"):
                data = part["inlineData"]
                parts.append({"type": "image_url", "image_url": {"url": f"data:{data['mimeType']};base64,{data['data']}"}})
        if len(parts) == 1 and parts[0]["type"] == "text":
            messages.append({"role": role, "content": parts[0]["text"]})
        else:
            messages.append({"role": role, "content": parts})
    return messages


def _openai_compatible(url, api_key, model, system_prompt, conversation, max_tokens, extra_headers=None, timeout=60):
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}", **(extra_headers or {})}
    body = {
        "model": model,
        "messages": _to_openai_messages(system_prompt, conversation),
        "response_format": {"type": "json_object"},
        "max_tokens": max_tokens,
    }
    response = requests.post(url, headers=headers, json=body, timeout=(CONNECT_TIMEOUT, timeout))
    if not response.ok:
        raise _http_error(response)
    try:
        text = response.json()["choices"][0]["message"]["content"]
    except (KeyError, IndexError, ValueError):
        text = None
    if not text:
        raise ProviderError("Empty response from AI provider.")
    return text


FLASH_LITE = ("Gemini 3.5 Flash-Lite", "gemini-3.5-flash-lite")
FLASH = ("Gemini 3.8 Flash", "gemini-3.8-flash")

# Models per provider, in the order they are tried. "mode" is "interview" or the report depth.
MODELS = {
    "gemini": {
        "interview": [FLASH_LITE, FLASH],
        "brief": [FLASH_LITE, FLASH],
        "standard": [FLASH, FLASH_LITE],
        "full": [FLASH, FLASH_LITE],
    },
    "openrouter": [("OpenRouter Gemma 4 31B", "google/gemma-4-31b-it:free"),
                   ("OpenRouter Nemotron 3.5 Super VL", "nvidia/nemotron-3.5-super-vl:free")],
    "groq": [("Groq Qwen 3.8 27B", "qwen/qwen3.8-27b")],
}


def build_attempts(active_keys, stage, site_url, depth="full"):
    """Every (model, key) pair to try, best model first; each model is tried with every key before moving on."""
    mode = "interview" if stage == "interview" else depth
    max_tokens = MAX_TOKENS[mode]
    system_prompt = INTERVIEW_PROMPT if stage == "interview" else REPORT_PROMPTS[depth]
    # Quick turns (questions and low-risk reports) use light thinking; serious reports think fully.
    thinking = "low" if mode in ("interview", "brief") else None
    gemini_cap = 8192 if mode in ("interview", "brief") else 16384
    attempts = []

    for model_label, model in MODELS["gemini"][mode]:
        for entry in active_keys.get("gemini", []):
            attempts.append((model_label, model, entry, lambda conv, t, k=entry["key"], m=model: _gemini(
                k, m, system_prompt, conv, thinking, gemini_cap, t)))

    headers = {"HTTP-Referer": site_url, "X-Title": "AI Health Diagnosis Assistant"}
    for model_label, model in MODELS["openrouter"]:
        for entry in active_keys.get("openrouter", []):
            attempts.append((model_label, model, entry, lambda conv, t, k=entry["key"], m=model: _openai_compatible(
                "https://openrouter.ai/api/v1/chat/completions", k, m, system_prompt, conv, max_tokens, headers, t)))

    for model_label, model in MODELS["groq"]:
        for entry in active_keys.get("groq", []):
            attempts.append((model_label, model, entry, lambda conv, t, k=entry["key"], m=model: _openai_compatible(
                "https://api.groq.com/openai/v1/chat/completions", k, m, system_prompt, conv, max_tokens, None, t)))

    return attempts


def _normalize(parsed):
    """Some models put the whole report inside the "question" string instead of returning it directly."""
    payload = parsed.get("payload")
    inner = payload.get("question") if isinstance(payload, dict) else None
    if parsed.get("status") == "needs_more_info" and isinstance(inner, str) and inner.strip().startswith("{"):
        try:
            nested = json.loads(inner)
            if isinstance(nested, dict) and nested.get("status"):
                return nested
        except ValueError:
            pass
    return parsed


def parse_reply(raw_text):
    """Returns (kind, data) where kind is 'question', 'ready' or 'diagnosis'; raises ProviderError otherwise."""
    cleaned = re.sub(r"^```(?:json)?\s*", "", raw_text.strip(), flags=re.I)
    cleaned = re.sub(r"\s*```$", "", cleaned).strip()
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        raise ProviderError(f"Reply was not valid JSON: {_short(cleaned, 120)}")
    if not isinstance(parsed, dict):
        raise ProviderError("Reply was not a JSON object.")
    parsed = _normalize(parsed)

    payload = parsed.get("payload") if isinstance(parsed.get("payload"), dict) else {}
    question = payload.get("question")
    explanation = payload.get("detailed_explanation")
    status = parsed.get("status")

    triage = str(parsed.get("triage") or "").strip().lower()
    parsed["triage"] = triage if triage in TRIAGE_LEVELS else None

    if status == "needs_more_info" and isinstance(question, str) and question.strip() and not question.strip().startswith("{"):
        return "question", parsed
    if status == "ready_for_report":
        return "ready", parsed
    has_explanation = isinstance(explanation, str) or (isinstance(explanation, dict) and isinstance(explanation.get("overview"), str))
    conditions = payload.get("potential_conditions")
    if status == "diagnosis_ready" and has_explanation and isinstance(conditions, list) and conditions:
        return "diagnosis", parsed
    raise ProviderError(f"Invalid schema returned: {_short(cleaned, 120)}")


def _is_invalid_key(err):
    body = err.body.lower()
    return err.status in (401, 403) or (err.status == 400 and ("api_key_invalid" in body or "api key not valid" in body))


def _cooldown_seconds(err):
    body = err.body.lower()
    daily = any(marker in body for marker in ("perday", "per day", "per-day", "daily"))
    return LONG_COOLDOWN if daily else SHORT_COOLDOWN


def get_cooldowns():
    """Returns {key_id: [{"model", "seconds_left"}]} for keys currently paused after hitting a limit."""
    now = time.time()
    active = {}
    for (key_id, model), until in list(cooldowns.items()):
        if until <= now:
            cooldowns.pop((key_id, model), None)
            continue
        active.setdefault(key_id, []).append({"model": model, "seconds_left": int(until - now)})
    return active


def _log_failure(model_label, entry, stage, message):
    recent_errors.appendleft({
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "provider": f"{model_label} [{entry['label']}]",
        "stage": stage,
        "message": message,
    })
    print(f"[AI] {model_label} [{entry['label']}] failed ({stage}): {message}")


def run_chain(active_keys, stage, conversation, site_url, depth="full"):
    allowed = {"interview": {"question", "ready", "diagnosis"}, "report": {"diagnosis", "question"}}[stage]
    details = []
    invalid_keys = set()
    mode = "interview" if stage == "interview" else depth
    started = time.time()
    deadline = started + CHAIN_BUDGET[mode]

    attempts = [a for a in build_attempts(active_keys, stage, site_url, depth)
                if cooldowns.get((a[2]["id"], a[1]), 0) <= started]
    # Busy models go last rather than being skipped, so a brief overload never fails a request outright.
    attempts.sort(key=lambda a: busy_models.get(a[1], 0) > started)

    for model_label, model, entry, call in attempts:
        now = time.time()
        if entry["id"] in invalid_keys:
            continue
        remaining = deadline - now
        if remaining < 5:
            details.append("Time budget used up.")
            break
        attempt_started = now
        try:
            kind, data = parse_reply(call(conversation, min(ATTEMPT_TIMEOUT[mode], remaining)))
            if kind not in allowed:
                raise ProviderError(f"Unexpected reply type: {kind}")
            key_store.record_result(entry["id"], ok=True)
            print(f"[AI] {model_label} answered {mode} in {time.time() - attempt_started:.1f}s "
                  f"(total {time.time() - started:.1f}s)")
            return kind, data
        except (ProviderError, requests.RequestException) as err:
            message = "Timed out." if isinstance(err, requests.Timeout) else _short(err, 160)
            invalid = isinstance(err, ProviderError) and _is_invalid_key(err)
            if invalid:
                invalid_keys.add(entry["id"])
            elif isinstance(err, ProviderError) and err.status == 429:
                cooldowns[(entry["id"], model)] = time.time() + _cooldown_seconds(err)
            elif isinstance(err, requests.Timeout) or (isinstance(err, ProviderError) and err.status in (500, 502, 503, 504)):
                # Overload is model-wide, so skip this model for every key for a while.
                busy_models[model] = time.time() + BUSY_COOLDOWN
            key_store.record_result(entry["id"], ok=False, error=message, invalid=invalid)
            details.append(f"{model_label} [{entry['label']}]: {message}")
            _log_failure(model_label, entry, stage, message)
    raise AllProvidersFailed(details)


KEY_CHECKS = {
    "gemini": lambda key: requests.get("https://generativelanguage.googleapis.com/v1beta/models",
                                       headers={"x-goog-api-key": key}, timeout=(10, 20)),
    "openrouter": lambda key: requests.get("https://openrouter.ai/api/v1/key",
                                           headers={"Authorization": f"Bearer {key}"}, timeout=(10, 20)),
    "groq": lambda key: requests.get("https://api.groq.com/openai/v1/models",
                                     headers={"Authorization": f"Bearer {key}"}, timeout=(10, 20)),
}


def test_key(provider, key):
    """Checks a key against a free metadata endpoint, so testing never uses generation quota."""
    try:
        response = KEY_CHECKS[provider](key)
    except requests.RequestException as err:
        return False, f"Could not reach the provider: {_short(err, 120)}"
    if response.ok:
        return True, "Key is valid."
    if response.status_code in (401, 403) or "api_key_invalid" in response.text.lower():
        return False, "Key was rejected (invalid or revoked)."
    return False, f"Provider returned HTTP {response.status_code}: {_short(response.text, 120)}"
