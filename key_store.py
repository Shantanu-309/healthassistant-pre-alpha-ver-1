import os

from cryptography.fernet import Fernet, InvalidToken

from db import query

PROVIDERS = {
    "gemini": "Google AI Studio (Gemini)",
    "openrouter": "OpenRouter",
    "groq": "Groq",
}


def _fernet():
    return Fernet(os.environ["ENCRYPTION_KEY"].encode())


def encrypt(text):
    return _fernet().encrypt(text.encode()).decode()


def decrypt(token):
    """Returns the plaintext, or None if the token can't be decrypted (for example ENCRYPTION_KEY changed)."""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except (InvalidToken, ValueError):
        return None


# ==========================================
# API keys
# ==========================================

def _iso(value):
    return value.isoformat() if value else None


def list_keys():
    """Safe summary for the admin portal: never the full key, only its last 4 characters."""
    rows = query("SELECT * FROM api_keys ORDER BY provider, priority, id")
    keys = []
    for row in rows:
        plain = decrypt(row["key_encrypted"])
        keys.append({
            "id": row["id"],
            "provider": row["provider"],
            "label": row["label"],
            "hint": f"••••{plain[-4:]}" if plain else None,
            "unreadable": plain is None,
            "is_enabled": bool(row["is_enabled"]),
            "priority": row["priority"],
            "status": row["status"],
            "success_count": row["success_count"],
            "failure_count": row["failure_count"],
            "last_used_at": _iso(row["last_used_at"]),
            "last_error": row["last_error"],
            "last_error_at": _iso(row["last_error_at"]),
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        })
    return keys


def get_active_keys():
    """Returns {provider: [{"id", "label", "key"}, ...]} in priority order, skipping disabled and invalid keys."""
    rows = query("SELECT id, provider, label, key_encrypted FROM api_keys "
                 "WHERE is_enabled = 1 AND status <> 'invalid' ORDER BY priority, id")
    active = {}
    for row in rows:
        plain = decrypt(row["key_encrypted"])
        if plain and row["provider"] in PROVIDERS:
            active.setdefault(row["provider"], []).append({"id": row["id"], "label": row["label"], "key": plain})
    return active


def get_key(key_id):
    row = query("SELECT id, provider, label, key_encrypted FROM api_keys WHERE id = %s", (key_id,), one=True)
    if not row:
        return None
    return {"id": row["id"], "provider": row["provider"], "label": row["label"], "key": decrypt(row["key_encrypted"])}


def add_key(provider, label, key):
    row = query("SELECT COALESCE(MAX(priority), 0) AS top FROM api_keys WHERE provider = %s", (provider,), one=True)
    return query("INSERT INTO api_keys (provider, label, key_encrypted, priority) VALUES (%s, %s, %s, %s)",
                 (provider, label, encrypt(key), row["top"] + 1), commit=True)


def update_key(key_id, *, label=None, key=None, is_enabled=None):
    if label is not None:
        query("UPDATE api_keys SET label = %s WHERE id = %s", (label, key_id), commit=True)
    if key is not None:
        query("UPDATE api_keys SET key_encrypted = %s, status = 'ok', last_error = NULL, last_error_at = NULL "
              "WHERE id = %s", (encrypt(key), key_id), commit=True)
    if is_enabled is not None:
        query("UPDATE api_keys SET is_enabled = %s WHERE id = %s", (1 if is_enabled else 0, key_id), commit=True)


def delete_key(key_id):
    query("DELETE FROM api_keys WHERE id = %s", (key_id,), commit=True)


def move_key(key_id, direction):
    """Swaps a key's priority with its neighbour in the same provider list."""
    current = query("SELECT id, provider, priority FROM api_keys WHERE id = %s", (key_id,), one=True)
    if not current:
        return False
    siblings = query("SELECT id, priority FROM api_keys WHERE provider = %s ORDER BY priority, id", (current["provider"],))
    ids = [s["id"] for s in siblings]
    index = ids.index(key_id)
    target = index - 1 if direction == "up" else index + 1
    if target < 0 or target >= len(ids):
        return False
    ids[index], ids[target] = ids[target], ids[index]
    for position, sibling_id in enumerate(ids, start=1):
        query("UPDATE api_keys SET priority = %s WHERE id = %s", (position, sibling_id), commit=True)
    return True


def record_result(key_id, ok, error=None, invalid=False):
    if ok:
        query("UPDATE api_keys SET success_count = success_count + 1, last_used_at = NOW(), status = 'ok' "
              "WHERE id = %s", (key_id,), commit=True)
    else:
        query("UPDATE api_keys SET failure_count = failure_count + 1, last_used_at = NOW(), last_error = %s, "
              "last_error_at = NOW(), status = %s WHERE id = %s",
              ((error or "")[:500], "invalid" if invalid else "ok", key_id), commit=True)


def mark_status(key_id, status):
    query("UPDATE api_keys SET status = %s WHERE id = %s", (status, key_id), commit=True)


# ==========================================
# App settings (plain values, not secrets)
# ==========================================

SETTING_DEFAULTS = {
    "maintenance_mode": "0",
    "maintenance_message": "The assistant is undergoing scheduled maintenance. Please check back soon.",
    "signups_enabled": "1",
    "daily_ai_limit": "60",
}


def get_settings():
    rows = query("SELECT setting_key, setting_value FROM app_settings")
    settings = dict(SETTING_DEFAULTS)
    settings.update({r["setting_key"]: r["setting_value"] for r in rows if r["setting_key"] in SETTING_DEFAULTS})
    return settings


def set_setting(name, value):
    query("INSERT INTO app_settings (setting_key, setting_value) VALUES (%s, %s) "
          "ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)", (name, str(value)), commit=True)
