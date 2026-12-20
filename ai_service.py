import itertools
import json
import re
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter

import key_store
from monitoring import log

PROMPT_DIR = Path(__file__).parent / "prompts"
INTERVIEW_PROMPT = (PROMPT_DIR / "interview.txt").read_text(encoding="utf-8")
LAB_PROMPT = (PROMPT_DIR / "lab.txt").read_text(encoding="utf-8")
PILL_PROMPT = (PROMPT_DIR / "pill.txt").read_text(encoding="utf-8")
STAGE_PROMPTS = {"interview": INTERVIEW_PROMPT, "lab": LAB_PROMPT, "pill": PILL_PROMPT}
_REPORT_TEMPLATE = (PROMPT_DIR / "report.txt").read_text(encoding="utf-8")
REPORT_PROMPTS = {
    depth: _REPORT_TEMPLATE.replace("{{DEPTH_RULES}}", (PROMPT_DIR / f"depth_{depth}.txt").read_text(encoding="utf-8").strip())
    for depth in ("brief", "standard", "full")
}

TRIAGE_LEVELS = ("low", "moderate", "high", "emergency")
# Low-risk cases get a shorter report from the faster model; anything serious (or unknown) gets full depth.
TRIAGE_TO_DEPTH = {"low": "brief", "moderate": "standard", "high": "full", "emergency": "full"}
MAX_TOKENS = {"interview": 2048, "brief": 4096, "standard": 6144, "full": 8192, "lab": 8192, "pill": 2048}

# Reports can take a while to generate; (connect timeout, read timeout) in seconds.
CONNECT_TIMEOUT = 8
# Seconds one model may take to answer, then the whole fallback chain's budget, per mode.
# Without these, one overloaded model can keep the user waiting for minutes.
ATTEMPT_TIMEOUT = {"interview": 25, "brief": 45, "standard": 60, "full": 75, "lab": 80, "pill": 45}
CHAIN_BUDGET = {"interview": 45, "brief": 60, "standard": 75, "full": 90, "lab": 120, "pill": 60}
# Reading an attached image or PDF takes much longer, especially when the provider is busy.
FILE_ATTEMPT_TIMEOUT = 75
FILE_CHAIN_BUDGET = 120
# After every model failed, one more round of Gemini attempts is made if at least this much time is left.
RETRY_MIN_SECONDS = 20
RETRY_PAUSE = 2
# If the current model hasn't answered after this many seconds, a backup model starts in parallel
# and the first valid answer wins. Typical answers arrive well within these times.
HEDGE_DELAY = {"interview": 5, "brief": 8, "standard": 12, "full": 15, "lab": 12, "pill": 5}
FILE_HEDGE_EXTRA = 5
MAX_IN_FLIGHT = 3
THINKING = {"interview": "low", "brief": "low", "standard": "low", "full": "medium", "lab": "low", "pill": "low"}
BUSY_COOLDOWN = 45
MAX_BUSY_COOLDOWN = 10 * 60
SHORT_COOLDOWN = 60          # per-minute limit hit
LONG_COOLDOWN = 60 * 60      # daily limit hit

# Last few provider failures, shown in the admin portal for troubleshooting.
recent_errors = deque(maxlen=50)
# (key_id, model) -> unix time when that key may be tried again on that model.
cooldowns = {}
# model -> unix time until which it goes to the back of the queue; strikes double the wait.
busy_models = {}
busy_strikes = {}

# Reusing TLS connections skips a handshake on every request.
_http = requests.Session()
_http.mount("https://", HTTPAdapter(pool_connections=8, pool_maxsize=32))
_pool = ThreadPoolExecutor(max_workers=24, thread_name_prefix="ai")
_key_turn = itertools.count()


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
        return _http.post(url, headers=headers, json=body, timeout=(CONNECT_TIMEOUT, timeout))

    response = send(bool(thinking_level))
    # Models without adjustable thinking reject thinkingConfig with a 400.
    if not response.ok and thinking_level and response.status_code == 400 and "thinking" in response.text.lower():
        response = send(False)
    if not response.ok:
        raise _http_error(response)
    try:
        candidate = response.json()["candidates"][0]
        # Long replies can arrive split over several parts; thought summaries are not part of the answer.
        text = "".join(p.get("text", "") for p in candidate["content"]["parts"] if not p.get("thought"))
    except (KeyError, IndexError, ValueError):
        raise ProviderError(f"Empty response from Gemini (finish reason: {_finish_reason(response)}).")
    if candidate.get("finishReason") == "MAX_TOKENS":
        raise ProviderError("Gemini reply was cut off (output limit reached).")
    if not text.strip():
        raise ProviderError(f"Empty response from Gemini (finish reason: {candidate.get('finishReason')}).")
    return text


def _finish_reason(response):
    try:
        data = response.json()
        return data["candidates"][0].get("finishReason") or data.get("promptFeedback", {}).get("blockReason")
    except (KeyError, IndexError, ValueError):
        return "unknown"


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
    response = _http.post(url, headers=headers, json=body, timeout=(CONNECT_TIMEOUT, timeout))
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
GEMINI_MODEL_IDS = {FLASH_LITE[1], FLASH[1]}

# Models per provider, in the order they are tried. "mode" is "interview" or the report depth.
MODELS = {
    "gemini": {
        "interview": [FLASH_LITE, FLASH],
        "brief": [FLASH_LITE, FLASH],
        "standard": [FLASH, FLASH_LITE],
        "full": [FLASH, FLASH_LITE],
        "lab": [FLASH, FLASH_LITE],
        "pill": [FLASH_LITE, FLASH],
    },
    "openrouter": [("OpenRouter Gemma 4 31B", "google/gemma-4-31b-it:free"),
                   ("OpenRouter Nemotron 3.5 Super VL", "nvidia/nemotron-3.5-super-vl:free")],
    "groq": [("Groq Qwen 3.8 27B", "qwen/qwen3.8-27b")],
}


def _mode(stage, depth):
    return stage if stage in STAGE_PROMPTS else depth


def _file_types(conversation):
    return {part["inlineData"].get("mimeType", "")
            for entry in conversation for part in entry.get("parts", []) if isinstance(part.get("inlineData"), dict)}


def build_attempts(active_keys, stage, site_url, depth="full"):
    """Every (model, key) pair to try, best model first; each model is tried with every key before moving on."""
    mode = _mode(stage, depth)
    max_tokens = MAX_TOKENS[mode]
    system_prompt = STAGE_PROMPTS.get(stage) or REPORT_PROMPTS[depth]
    thinking = THINKING[mode]
    # Thinking tokens count against this limit, so long reports need plenty of room or they get cut off.
    gemini_cap = 8192 if mode in ("interview", "pill") else 16384 if mode == "brief" else 32768
    attempts = []

    # Start each request on the next key so the per-minute limits are shared across all keys, and alternate
    # models so the backup for a slow model is a different model rather than the same one on another key.
    keys = active_keys.get("gemini", [])
    if keys:
        start = next(_key_turn) % len(keys)
        keys = keys[start:] + keys[:start]
    for entry in keys:
        for model_label, model in MODELS["gemini"][mode]:
            attempts.append((model_label, model, entry, lambda conv, t, k=entry["key"], m=model: _gemini(
                k, m, system_prompt, conv, thinking, gemini_cap, t)))

    headers = {"HTTP-Referer": site_url, "X-Title": "AI Health Diagnosis Assistant"}
    for model_label, model in MODELS["openrouter"]:
        for entry in active_keys.get("openrouter", []):
            attempts.append((model_label, model, entry, lambda conv, t, k=entry["key"], m=model: _openai_compatible(
                "https://openrouter.ai/api/v1/chat/completions", k, m, system_prompt, conv, max_tokens, headers, t)))

    # Groq's model is excellent for short questions but fails JSON validation on long reports.
    if stage != "report":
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
        # Some models wrap the JSON in a sentence or two; keep the object itself.
        start, end = cleaned.find("{"), cleaned.rfind("}")
        try:
            parsed = json.loads(cleaned[start:end + 1]) if 0 <= start < end else None
        except ValueError:
            parsed = None
        if parsed is None:
            raise ProviderError(f"Reply was not valid JSON ({len(cleaned)} characters): {_short(cleaned, 120)}")
    if not isinstance(parsed, dict):
        raise ProviderError("Reply was not a JSON object.")
    parsed = _normalize(parsed)

    payload = parsed.get("payload") if isinstance(parsed.get("payload"), dict) else {}
    question = payload.get("question")
    explanation = payload.get("detailed_explanation")
    status = parsed.get("status")

    triage = str(parsed.get("triage") or "").strip().lower()
    parsed["triage"] = triage if triage in TRIAGE_LEVELS else None
    parsed["crisis"] = parsed.get("crisis") is True

    if status == "needs_more_info" and isinstance(question, str) and question.strip() and not question.strip().startswith("{"):
        return "question", parsed
    if status == "ready_for_report":
        return "ready", parsed
    if status == "lab_explained" and isinstance(payload.get("results"), list) and isinstance(payload.get("summary"), str):
        return "lab", parsed
    if status == "answer" and isinstance(payload.get("answer"), str) and payload["answer"].strip():
        return "answer", parsed
    if status == "pill_identified" and isinstance(payload.get("medicines"), list) and payload["medicines"]:
        return "pill", parsed
    if status == "pill_unclear" and isinstance(payload.get("reason"), str):
        return "pill", parsed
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
    log.warning("[AI] %s [%s] failed (%s): %s", model_label, entry["label"], stage, message)


def run_chain(active_keys, stage, conversation, site_url, depth="full", urgent=False):
    """Asks the best available model; slow or failed attempts are backed up by the next one in parallel.
    `urgent` (possible emergency) starts two models at once."""
    allowed = {"interview": {"question", "ready", "diagnosis"}, "report": {"diagnosis", "question"},
               "lab": {"lab", "answer"}, "pill": {"pill"}}[stage]
    details = []
    invalid_keys = set()
    mode = _mode(stage, depth)
    file_types = _file_types(conversation)
    # A photo check always carries one image, so its own limits already allow for reading it.
    slow_files = bool(file_types) and mode != "pill"
    attempt_timeout = max(ATTEMPT_TIMEOUT[mode], FILE_ATTEMPT_TIMEOUT) if slow_files else ATTEMPT_TIMEOUT[mode]
    started = time.time()
    deadline = started + (max(CHAIN_BUDGET[mode], FILE_CHAIN_BUDGET) if slow_files else CHAIN_BUDGET[mode])

    attempts = [a for a in build_attempts(active_keys, stage, site_url, depth)
                if cooldowns.get((a[2]["id"], a[1]), 0) <= started]
    # Only Gemini reads PDFs; the other providers reject them, so don't waste time trying.
    if any(not t.startswith("image/") for t in file_types):
        attempts = [a for a in attempts if a[1] in GEMINI_MODEL_IDS]
    # Busy models go last rather than being skipped, so a brief overload never fails a request outright.
    attempts.sort(key=lambda a: busy_models.get(a[1], 0) > started)
    queue = deque(attempts)
    hedge_delay = HEDGE_DELAY[mode] + (FILE_HEDGE_EXTRA if slow_files else 0)
    running = {}  # future -> (attempt, launched_at)

    def launch():
        while queue:
            attempt = queue.popleft()
            if attempt[2]["id"] in invalid_keys:
                continue
            remaining = deadline - time.time()
            if remaining < 5:
                queue.clear()
                break
            running[_pool.submit(attempt[3], conversation, min(attempt_timeout, remaining))] = (attempt, time.time())
            return

    launch()
    if urgent:
        launch()
    next_hedge = time.time() + hedge_delay
    retry_later = []  # Gemini attempts that failed for a reason that may clear up in seconds
    retried = False
    try:
        while True:
            while running:
                done, _ = wait(list(running), timeout=max(0, min(next_hedge, deadline) - time.time()),
                               return_when=FIRST_COMPLETED)
                for future in done:
                    attempt, launched = running.pop(future)
                    try:
                        kind, data = parse_reply(future.result())
                        if kind not in allowed:
                            raise ProviderError(f"Unexpected reply type: {kind}")
                    except (ProviderError, requests.RequestException) as err:
                        details.append(_record_failure(attempt, err, stage, invalid_keys))
                        if attempt[1] in GEMINI_MODEL_IDS and _is_transient(err):
                            retry_later.append(attempt)
                        launch()  # a failure frees its slot straight away
                        next_hedge = time.time() + hedge_delay
                        continue
                    elapsed = time.time() - launched
                    _record_success(attempt, elapsed, hedge_delay)
                    # Models overtaken by a later backup are slow right now; send other users elsewhere first.
                    for other, other_launched in running.values():
                        if other_launched < launched and other[1] != attempt[1]:
                            busy_models[other[1]] = max(busy_models.get(other[1], 0), time.time() + BUSY_COOLDOWN)
                    log.info(f"[AI] {attempt[0]} answered {mode} in {elapsed:.1f}s (total {time.time() - started:.1f}s)"
                             + (f", {len(running)} backup(s) dropped" if running else "")
                             + (" after a retry round" if retried else ""))
                    return kind, data
                if time.time() >= deadline:
                    details.append("Time budget used up.")
                    break
                if not done and time.time() >= next_hedge:
                    if len(running) < MAX_IN_FLIGHT:
                        launch()
                    next_hedge = time.time() + hedge_delay
            # Everything failed. Overload and cut-off replies often clear within seconds, so try Gemini once more.
            if running or retried or not retry_later or deadline - time.time() < RETRY_MIN_SECONDS:
                break
            retried = True
            log.warning(f"[AI] Every model failed ({mode}); retrying {len(retry_later)} Gemini attempt(s) once")
            time.sleep(RETRY_PAUSE)
            queue.extend(retry_later)
            retry_later.clear()
            launch()
            next_hedge = time.time() + hedge_delay
    finally:
        # Requests still in flight finish in the background; their outcome still updates key health.
        for future, (attempt, launched) in running.items():
            future.add_done_callback(lambda f, a=attempt, t=launched: _settle_late(f, a, t, stage, hedge_delay))
    raise AllProvidersFailed(details)


def _is_transient(err):
    """Timeouts, overload and malformed or cut-off replies; not bad keys, quotas or rejected requests."""
    if isinstance(err, requests.RequestException):
        return True
    return err.status is None or err.status >= 500


def _mark_busy(model):
    strikes = busy_strikes.get(model, 0) + 1
    busy_strikes[model] = strikes
    busy_models[model] = time.time() + min(BUSY_COOLDOWN * 2 ** (strikes - 1), MAX_BUSY_COOLDOWN)


def _record_success(attempt, elapsed, hedge_delay):
    model, entry = attempt[1], attempt[2]
    key_store.record_result(entry["id"], ok=True)
    if elapsed > 2 * hedge_delay:
        # Answered, but slowly: let faster models go first for a while.
        busy_models[model] = time.time() + BUSY_COOLDOWN
    else:
        busy_strikes.pop(model, None)


def _record_failure(attempt, err, stage, invalid_keys):
    model_label, model, entry, _ = attempt
    message = "Timed out." if isinstance(err, requests.Timeout) else _short(err, 160)
    invalid = isinstance(err, ProviderError) and _is_invalid_key(err)
    if invalid:
        invalid_keys.add(entry["id"])
    elif isinstance(err, ProviderError) and err.status == 429:
        cooldowns[(entry["id"], model)] = time.time() + _cooldown_seconds(err)
    elif isinstance(err, requests.Timeout) or (isinstance(err, ProviderError) and err.status in (500, 502, 503, 504)):
        # Overload is model-wide, so skip this model for every key for a while.
        _mark_busy(model)
    key_store.record_result(entry["id"], ok=False, error=message, invalid=invalid)
    _log_failure(model_label, entry, stage, message)
    return f"{model_label} [{entry['label']}]: {message}"


def _settle_late(future, attempt, launched, stage, hedge_delay):
    try:
        err = future.exception()
        if err is None:
            _record_success(attempt, time.time() - launched, hedge_delay)
        elif isinstance(err, (ProviderError, requests.RequestException)):
            _record_failure(attempt, err, f"{stage}, backup", set())
    except Exception as err:  # bookkeeping must never crash a worker thread
        log.warning("Could not record a late AI result: %s", err)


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
