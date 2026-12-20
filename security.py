import io
import json
import os
import secrets
import threading
import time

import pyotp
import qrcode
import requests
import qrcode.image.svg
from werkzeug.security import generate_password_hash, check_password_hash

from db import query

# ==========================================
# Audit log (permanent record of admin actions and sign-in attempts)
# ==========================================

def audit(action, actor=None, details=None, ip=None, success=True):
    try:
        query("INSERT INTO audit_log (actor, action, details, ip, success) VALUES (%s, %s, %s, %s, %s)",
              (actor, action, (details or "")[:1000] or None, ip, 1 if success else 0), commit=True)
    except Exception as err:  # never let logging break the request itself
        print(f"WARNING: audit log write failed: {err}")


def recent_audit(limit=200, action_filter=None):
    sql = "SELECT id, created_at, actor, action, details, ip, success FROM audit_log"
    params = []
    if action_filter:
        sql += " WHERE action LIKE %s"
        params.append(f"{action_filter}%")
    sql += " ORDER BY id DESC LIMIT %s"
    params.append(limit)
    rows = query(sql, tuple(params))
    for row in rows:
        row["created_at"] = row["created_at"].isoformat() if row["created_at"] else None
        row["success"] = bool(row["success"])
    return rows


# ==========================================
# Brute-force lockout (in memory; resets when the server restarts)
# ==========================================

class Lockout:
    def __init__(self, max_failures, window_seconds):
        self.max_failures = max_failures
        self.window = window_seconds
        self._failures = {}  # key -> list of failure timestamps

    def _recent(self, key):
        cutoff = time.time() - self.window
        recent = [t for t in self._failures.get(key, []) if t > cutoff]
        self._failures[key] = recent
        return recent

    def is_locked(self, key):
        return len(self._recent(key)) >= self.max_failures

    def fail(self, key):
        self._recent(key).append(time.time())

    def reset(self, key):
        self._failures.pop(key, None)


admin_lockout = Lockout(max_failures=5, window_seconds=15 * 60)
user_lockout = Lockout(max_failures=10, window_seconds=15 * 60)


# ==========================================
# Rate limits (in memory, per server process)
# ==========================================

class RateLimiter:
    """Allows `limit` hits per `window` seconds for each key (an IP address or a user)."""

    def __init__(self, limit, window_seconds):
        self.limit = limit
        self.window = window_seconds
        self._hits = {}
        self._lock = threading.Lock()

    def hit(self, key):
        """Counts one hit. Returns 0 if allowed, otherwise the seconds until the next hit is allowed."""
        now = time.time()
        with self._lock:
            recent = [t for t in self._hits.get(key, ()) if t > now - self.window]
            if len(recent) >= self.limit:
                self._hits[key] = recent
                return int(recent[0] + self.window - now) + 1
            recent.append(now)
            self._hits[key] = recent
            if len(self._hits) > 50000:  # forget idle keys so memory can't grow without bound
                self._hits = {k: v for k, v in self._hits.items() if v and v[-1] > now - self.window}
            return 0


# (path prefix, methods, limiter, "ip" or "user"). The first matching rule applies.
RATE_LIMITS = [
    ("/signup", ("POST",), RateLimiter(5, 60 * 60), "ip"),
    ("/login", ("POST",), RateLimiter(30, 10 * 60), "ip"),
    ("/admin/api/login", ("POST",), RateLimiter(20, 10 * 60), "ip"),
    ("/api/ai", ("POST",), RateLimiter(20, 60), "user"),
    ("/api/medicine/identify", ("POST",), RateLimiter(10, 60), "user"),
    ("/api/medicine", ("GET",), RateLimiter(40, 60), "user"),
    ("/api/account/export", ("GET",), RateLimiter(5, 60 * 60), "user"),
    ("/api/", ("GET", "POST", "PUT", "PATCH", "DELETE"), RateLimiter(300, 60), "ip"),
]


def rate_limit_wait(path, method, ip, user_id):
    """Seconds the caller must wait, or 0 if the request may go ahead."""
    for prefix, methods, limiter, scope in RATE_LIMITS:
        if path.startswith(prefix) and method in methods:
            return limiter.hit(f"user:{user_id}" if scope == "user" and user_id else f"ip:{ip}")
    return 0


# ==========================================
# CAPTCHA (Cloudflare Turnstile, optional)
# ==========================================

def captcha_site_key():
    return os.environ.get("TURNSTILE_SITE_KEY") or None


def verify_captcha(token, ip):
    """True when Turnstile isn't configured, or when the token is valid."""
    secret = os.environ.get("TURNSTILE_SECRET_KEY")
    if not secret or not captcha_site_key():
        return True
    if not token:
        return False
    try:
        response = requests.post("https://challenges.cloudflare.com/turnstile/v0/siteverify",
                                 data={"secret": secret, "response": token, "remoteip": ip}, timeout=10)
        return bool(response.json().get("success"))
    except (requests.RequestException, ValueError):
        # If Cloudflare is unreachable, don't lock everyone out of signing up; other limits still apply.
        return True


# ==========================================
# Two-factor authentication (TOTP authenticator apps)
# ==========================================

ISSUER = "AI Health Assistant"
_last_totp_step = {}  # admin_id -> last accepted time step, blocks reusing the same code


def new_totp_secret():
    return pyotp.random_base32()


def totp_qr_svg(secret, username):
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buffer = io.BytesIO()
    image.save(buffer)
    return buffer.getvalue().decode()


def verify_totp(secret, code, admin_id=None):
    code = (code or "").replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return False
    totp = pyotp.TOTP(secret)
    now = time.time()
    for offset in (-1, 0, 1):  # allow 30 seconds of clock drift either way
        step = int(now // 30) + offset
        if totp.at(step * 30) == code:
            if admin_id is not None and _last_totp_step.get(admin_id, -1) >= step:
                return False
            if admin_id is not None:
                _last_totp_step[admin_id] = step
            return True
    return False


def new_backup_codes(count=10):
    """Returns (plain codes to show once, JSON of their hashes to store)."""
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(count)]
    return codes, json.dumps([generate_password_hash(c) for c in codes])


def use_backup_code(stored_json, code):
    """Returns the updated JSON with the code removed if it matched, or None if it didn't."""
    code = (code or "").strip().lower()
    hashes = json.loads(stored_json or "[]")
    for index, hashed in enumerate(hashes):
        if check_password_hash(hashed, code):
            del hashes[index]
            return json.dumps(hashes)
    return None


def backup_codes_left(stored_json):
    return len(json.loads(stored_json or "[]"))
