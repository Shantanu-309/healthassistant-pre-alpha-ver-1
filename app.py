import json
import os
import re
import secrets
import sys
import time
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

import mysql.connector
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, request, jsonify, send_file, redirect, session, url_for
from flask_compress import Compress
from markupsafe import escape
from mysql.connector import errorcode
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).parent
ENV_PATH = BASE_DIR / ".env"
load_dotenv(ENV_PATH)


# Azure App Service sets WEBSITE_SITE_NAME; there, settings come from App Settings instead of .env.
ON_AZURE = bool(os.environ.get("WEBSITE_SITE_NAME"))


def ensure_secret(name, generator):
    """Creates a missing secret once and saves it to .env so it stays the same across restarts."""
    if os.environ.get(name):
        return
    if ON_AZURE:
        # A new ENCRYPTION_KEY would make every saved API key unreadable, so never invent one in production.
        raise SystemExit(f"ERROR: {name} is not set. Add it under Azure App Service > Settings > Environment variables.")
    value = generator()
    with ENV_PATH.open("a", encoding="utf-8") as env_file:
        env_file.write(f"\n{name}={value}\n")
    os.environ[name] = value
    print(f"Generated a new {name} and saved it to .env")


ensure_secret("SECRET_KEY", lambda: secrets.token_hex(32))
ensure_secret("ENCRYPTION_KEY", lambda: Fernet.generate_key().decode())

# These imports read the environment, so they come after .env is loaded.
import ai_service  # noqa: E402
import key_store  # noqa: E402
import medicine  # noqa: E402
import monitoring  # noqa: E402
import security  # noqa: E402
from db import init_db, query  # noqa: E402
from db_session import DatabaseSessionInterface  # noqa: E402

monitoring.setup()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Set SESSION_COOKIE_SECURE=1 once the site runs on HTTPS (Azure), so cookies are never sent over plain HTTP.
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SESSION_COOKIE_SECURE") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # uploaded images travel inside the conversation
# Pages and CSS shrink about 4x with gzip. JSON stays uncompressed so secrets in responses can't leak via BREACH.
app.config["COMPRESS_MIMETYPES"] = ["text/html", "text/css", "application/javascript"]
app.config["COMPRESS_ALGORITHM"] = ["br", "gzip"]
app.session_interface = DatabaseSessionInterface()
Compress(app)
# Behind Azure's front end every request comes from the proxy; trust its one X-Forwarded-For hop for the real IP.
if ON_AZURE or os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

ADMIN_IDLE_TIMEOUT = 30 * 60
PENDING_2FA_TIMEOUT = 5 * 60
STARTED_AT = time.time()

for required in ("login.html", "index.html", "admin.html", "legal.html"):
    if not (BASE_DIR / required).exists():
        raise SystemExit(f"ERROR: Missing {required}. It must be in the same folder as app.py.")

init_db()
try:
    # The privacy policy promises security records are kept for at most a year.
    query("DELETE FROM audit_log WHERE created_at < NOW() - INTERVAL 365 DAY", commit=True)
except RuntimeError:
    pass


# ==========================================
# Helpers
# ==========================================

def ok(**data):
    return jsonify({"success": True, **data})


def fail(message, status=400, **data):
    return jsonify({"success": False, "message": message, **data}), status


def body():
    return request.get_json(silent=True) or {}


def client_ip():
    ip = request.remote_addr or "unknown"
    # Azure's proxy can report IPv4 addresses with the client port attached ("1.2.3.4:55123").
    return ip.rsplit(":", 1)[0] if ip.count(":") == 1 else ip


def is_local_request():
    return client_ip() in ("127.0.0.1", "::1")


_settings_cache = {"at": 0, "value": None}


def settings(fresh=False):
    """App settings, cached for a few seconds so every request doesn't hit the database."""
    if fresh or not _settings_cache["value"] or time.time() - _settings_cache["at"] > 5:
        try:
            _settings_cache["value"] = key_store.get_settings()
            _settings_cache["at"] = time.time()
        except RuntimeError:
            return _settings_cache["value"] or dict(key_store.SETTING_DEFAULTS)
    return _settings_cache["value"]


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            return fail("Please log in again.", 401)
        user = query("SELECT is_disabled FROM users WHERE id = %s", (user_id,), one=True)
        if not user or user["is_disabled"]:
            for key in ("logged_in", "username", "user_id"):
                session.pop(key, None)
            return fail("This account is not available. Please contact support.", 401)
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("admin_id"):
            return fail("Admin login required.", 401)
        if time.time() - session.get("admin_last_seen", 0) > ADMIN_IDLE_TIMEOUT:
            security.audit("admin_session_expired", session.get("admin_username"), ip=client_ip())
            end_admin_session()
            return fail("Your admin session expired after 30 minutes of inactivity. Please log in again.", 401)
        session["admin_last_seen"] = time.time()
        return view(*args, **kwargs)
    return wrapper


def end_admin_session():
    for key in ("admin_id", "admin_username", "admin_last_seen", "pending_admin", "pending_totp_secret"):
        session.pop(key, None)


def admin_name():
    return session.get("admin_username")


@app.before_request
def guard_requests():
    path = request.path
    if path.startswith("/static/"):
        return None
    # Admin and API calls that change data must come from our own pages (a simple CSRF defence).
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and (path.startswith("/admin/api/") or path.startswith("/api/")):
        if request.headers.get("X-Requested-With") != "fetch":
            return fail("Request blocked.", 403)

    wait_seconds = security.rate_limit_wait(path, request.method, client_ip(), session.get("user_id"))
    if wait_seconds:
        response, status = fail(f"Too many requests. Please wait {wait_seconds} seconds and try again.", 429)
        response.headers["Retry-After"] = str(wait_seconds)
        return response, status

    if path.startswith("/admin") or settings().get("maintenance_mode") != "1":
        return None
    message = settings().get("maintenance_message")
    if path == "/":
        return MAINTENANCE_PAGE.replace("{message}", str(escape(message))), 503
    if path.startswith("/api/") or path in ("/login", "/signup"):
        return fail(message, 503)
    return None


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(self), camera=(), microphone=()"
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/admin") or request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.errorhandler(Exception)
def handle_error(error):
    if isinstance(error, HTTPException):
        if request.path.startswith("/api/") or request.path.startswith("/admin/api/"):
            return fail(error.description or error.name, error.code)
        return error
    monitoring.log.exception("Unhandled error on %s %s (user %s)", request.method, request.path,
                             session.get("user_id") or session.get("admin_username") or "-")
    if request.path.startswith("/api/") or request.path.startswith("/admin/api/"):
        return fail("Something went wrong on our side. Please try again.", 500)
    return "Something went wrong on our side. Please refresh the page.", 500


MAINTENANCE_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Under maintenance</title>
<style>body{font-family:Inter,system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;
justify-content:center;min-height:100vh;margin:0;padding:1rem}div{max-width:28rem;text-align:center;background:#1e293b;
padding:2.5rem;border-radius:.75rem}h1{margin:0 0 .75rem}p{color:#94a3b8;line-height:1.6}</style></head>
<body><div><h1>We'll be right back</h1><p>{message}</p></div></body></html>"""


# ==========================================
# Pages and user accounts
# ==========================================

@app.route("/")
def main_app():
    if session.get("logged_in") and not session.get("user_id"):
        session.clear()  # logged in before accounts had ids; ask them to log in once more
    if not session.get("user_id"):
        return send_file("login.html")
    return send_file("index.html")


@app.route("/logout")
def logout():
    for key in ("logged_in", "username", "user_id"):
        session.pop(key, None)
    return redirect(url_for("main_app"))


@app.route("/api/public-config", methods=["GET"])
def public_config():
    return ok(captcha_site_key=security.captcha_site_key(), signups_enabled=settings().get("signups_enabled") == "1")


LEGAL_UPDATED = "December 20, 2026"


@app.route("/privacy")
@app.route("/terms")
def legal_page():
    contact = os.environ.get("CONTACT_EMAIL")
    contact_html = f'<a href="mailto:{escape(contact)}" class="text-indigo-600">{escape(contact)}</a>' if contact \
        else "use Account → Download my data or Delete my account in the app."
    page = (BASE_DIR / "legal.html").read_text(encoding="utf-8")
    return page.replace("{{UPDATED}}", LEGAL_UPDATED).replace("{{CONTACT}}", contact_html)


@app.route("/signup", methods=["POST"])
def signup():
    if settings().get("signups_enabled") != "1":
        return fail("New sign-ups are currently closed.", 403)
    data = body()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return fail("Username and password are required.")
    if not data.get("accept_terms"):
        return fail("Please agree to the Terms of Use and Privacy Policy.")
    if not security.verify_captcha(data.get("captcha"), client_ip()):
        return fail("Please complete the \"I'm not a robot\" check.", 400, captcha_failed=True)
    if len(username) > 50:
        return fail("Username must be 50 characters or fewer.")
    if len(password) < 8:
        return fail("Password must be at least 8 characters.")

    try:
        query("INSERT INTO users (username, password) VALUES (%s, %s)",
              (username, generate_password_hash(password)), commit=True)
    except mysql.connector.Error as err:
        if err.errno == errorcode.ER_DUP_ENTRY:
            return fail("Username already exists.", 409)
        print(f"Database error: {err}")
        return fail("An error occurred.", 500)
    except RuntimeError:
        return fail("Database connection error.", 500)
    print(f"New user created: {username}")
    return ok()


@app.route("/login", methods=["POST"])
def login():
    data = body()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or not password:
        return fail("Username and password are required.")

    lock_key = f"{client_ip()}|{username.lower()}"
    if security.user_lockout.is_locked(lock_key):
        return fail("Too many failed attempts. Please wait 15 minutes and try again.", 429)

    try:
        user = query("SELECT id, username, password, is_disabled FROM users WHERE username = %s", (username,), one=True)
    except RuntimeError:
        return fail("Database connection error.", 500)

    if not user or not check_password_hash(user["password"], password):
        security.user_lockout.fail(lock_key)
        return fail("Invalid username or password.", 401)
    if user["is_disabled"]:
        return fail("This account has been disabled. Please contact support.", 403)

    security.user_lockout.reset(lock_key)
    query("UPDATE users SET last_login_at = NOW() WHERE id = %s", (user["id"],), commit=True)
    session["logged_in"] = True
    session["username"] = user["username"]
    session["user_id"] = user["id"]
    print(f"User logged in: {username}")
    return ok()


# ==========================================
# Account: consent, data export and self-service deletion
# ==========================================

# Bump this when the terms change; everyone is asked to accept again.
CONSENT_VERSION = "1"


def needs_consent():
    row = query("SELECT consent_version FROM users WHERE id = %s", (session["user_id"],), one=True)
    return not row or row["consent_version"] != CONSENT_VERSION


@app.route("/api/me", methods=["GET"])
@login_required
def account_info():
    row = query("SELECT username, created_at, consent_at FROM users WHERE id = %s", (session["user_id"],), one=True)
    return ok(username=row["username"],
              created_at=row["created_at"].isoformat() if row["created_at"] else None,
              consent_at=row["consent_at"].isoformat() if row["consent_at"] else None,
              consent_required=needs_consent(), consent_version=CONSENT_VERSION)


@app.route("/api/consent", methods=["POST"])
@login_required
def accept_consent():
    if body().get("version") != CONSENT_VERSION:
        return fail("Please reload the page and review the latest terms.")
    query("UPDATE users SET consent_version = %s, consent_at = NOW() WHERE id = %s",
          (CONSENT_VERSION, session["user_id"]), commit=True)
    security.audit("user_consent", session.get("username"), f"version {CONSENT_VERSION}", client_ip())
    return ok()


def _json_value(text):
    return json.loads(text) if text else None


@app.route("/api/account/export", methods=["GET"])
@login_required
def export_account():
    uid = session["user_id"]
    user = query("SELECT username, created_at, last_login_at, consent_version, consent_at FROM users WHERE id = %s",
                 (uid,), one=True)
    my_profile = query("SELECT profile FROM user_profiles WHERE user_id = %s", (uid,), one=True)
    members = query("SELECT id, name, relation, profile, created_at FROM family_members WHERE user_id = %s ORDER BY id", (uid,))
    sessions = query("SELECT client_id, title, mode, member_id, conversation, diagnosis, created_at, updated_at, "
                     "followup_status FROM chat_sessions WHERE user_id = %s ORDER BY client_id", (uid,))
    usage = query("SELECT usage_date, requests FROM ai_usage_daily WHERE user_id = %s ORDER BY usage_date", (uid,))

    def stamp(value):
        return value.isoformat() if hasattr(value, "isoformat") else value

    export = {
        "exported_at": datetime.now().isoformat(timespec="seconds"),
        "account": {k: stamp(v) for k, v in user.items()},
        "health_profile": _json_value(my_profile["profile"]) if my_profile else None,
        "family_members": [{**{k: stamp(v) for k, v in m.items() if k != "profile"}, "health_profile": _json_value(m["profile"])}
                           for m in members],
        "sessions": [{"id": s["client_id"], "title": s["title"], "mode": s["mode"], "family_member_id": s["member_id"],
                      "created_at": stamp(s["created_at"]), "updated_at": stamp(s["updated_at"]),
                      "follow_up_answer": s["followup_status"], "conversation": _json_value(s["conversation"]),
                      "report": _json_value(s["diagnosis"])} for s in sessions],
        "ai_usage": [{"date": stamp(u["usage_date"]), "requests": u["requests"]} for u in usage],
    }
    security.audit("user_data_export", user["username"], ip=client_ip())
    response = app.response_class(json.dumps(export, indent=2, ensure_ascii=False), mimetype="application/json")
    filename = f"healthassistant-data-{datetime.now():%Y-%m-%d}.json"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@app.route("/api/account/delete", methods=["POST"])
@login_required
def delete_account():
    data = body()
    uid = session["user_id"]
    lock_key = f"delete|{uid}"
    if security.user_lockout.is_locked(lock_key):
        return fail("Too many wrong passwords. Please wait 15 minutes.", 429)
    if data.get("confirm") != "DELETE":
        return fail('Type DELETE to confirm.')
    user = query("SELECT username, password FROM users WHERE id = %s", (uid,), one=True)
    if not check_password_hash(user["password"], data.get("password") or ""):
        security.user_lockout.fail(lock_key)
        return fail("That password is not correct.", 403)

    # Profiles, family members, sessions and usage are removed by ON DELETE CASCADE.
    query("DELETE FROM users WHERE id = %s", (uid,), commit=True)
    security.audit("user_self_delete", user["username"], ip=client_ip())
    session.clear()
    return ok()


# ==========================================
# AI (keys never leave the server)
# ==========================================

def start_ai_request():
    """Checks consent and the daily limit, counts the request, and returns (error_response, active_keys)."""
    if needs_consent():
        return fail("Please accept the terms of use first.", 403, consent_required=True), None

    query("INSERT INTO ai_usage_daily (user_id, usage_date, requests) VALUES (%s, CURDATE(), 1) "
          "ON DUPLICATE KEY UPDATE requests = requests + 1", (session["user_id"],), commit=True)
    limit = int(settings().get("daily_ai_limit") or 0)
    if limit > 0:
        used = query("SELECT requests FROM ai_usage_daily WHERE user_id = %s AND usage_date = CURDATE()",
                     (session["user_id"],), one=True)["requests"]
        if used > limit:
            return fail(f"You've reached today's limit of {limit} AI requests. It resets tomorrow.", 429), None

    active_keys = key_store.get_active_keys()
    if not active_keys:
        return fail("The AI service is not set up yet. Please try again later.", 503), None
    return None, active_keys


@app.route("/api/ai", methods=["POST"])
@login_required
def ai_turn():
    data = body()
    stage = data.get("stage")
    conversation = data.get("conversation")
    if stage not in ("interview", "report", "lab") or not isinstance(conversation, list) or not conversation:
        return fail("Invalid request.")

    blocked, active_keys = start_ai_request()
    if blocked:
        return blocked

    depth = ai_service.TRIAGE_TO_DEPTH.get(data.get("triage"), "full")
    # Possible emergencies race two models from the start, so a slow provider never delays them.
    urgent = data.get("urgent") is True or data.get("triage") == "emergency"
    try:
        kind, reply = ai_service.run_chain(active_keys, stage, conversation, request.host_url.rstrip("/"), depth, urgent)
    except ai_service.AllProvidersFailed:
        return fail("The AI service is busy right now. Please wait a minute and send your message again.", 503)
    return ok(kind=kind, data=reply, depth=depth if stage == "report" else None)


# ==========================================
# Family members ("Who is this for?")
# ==========================================

MAX_FAMILY_MEMBERS = 10
RELATIONS = ("Father", "Mother", "Spouse or partner", "Son", "Daughter", "Brother", "Sister",
             "Grandfather", "Grandmother", "Friend", "Other")


def resolve_member(value):
    """Maps a member id from the client to (ok, member_id). None means the account owner themself."""
    if value in (None, "", "me", 0, "0"):
        return True, None
    try:
        member_id = int(value)
    except (TypeError, ValueError):
        return False, None
    row = query("SELECT id FROM family_members WHERE id = %s AND user_id = %s", (member_id, session["user_id"]), one=True)
    return (True, member_id) if row else (False, None)


def clean_member_fields(data):
    name = str(data.get("name") or "").strip()[:40]
    relation = str(data.get("relation") or "").strip()
    if not name:
        return None, "Please enter a name."
    if relation not in RELATIONS:
        return None, "Please choose a relation."
    return {"name": name, "relation": relation}, None


@app.route("/api/members", methods=["GET"])
@login_required
def list_members():
    rows = query("SELECT id, name, relation FROM family_members WHERE user_id = %s ORDER BY id", (session["user_id"],))
    return ok(members=rows, relations=RELATIONS)


@app.route("/api/members", methods=["POST"])
@login_required
def add_member():
    fields, error = clean_member_fields(body())
    if error:
        return fail(error)
    count = query("SELECT COUNT(*) AS n FROM family_members WHERE user_id = %s", (session["user_id"],), one=True)["n"]
    if count >= MAX_FAMILY_MEMBERS:
        return fail(f"You can add up to {MAX_FAMILY_MEMBERS} family members.")
    member_id = query("INSERT INTO family_members (user_id, name, relation) VALUES (%s, %s, %s)",
                      (session["user_id"], fields["name"], fields["relation"]), commit=True)
    return ok(member={"id": member_id, **fields})


@app.route("/api/members/<int:member_id>", methods=["PATCH"])
@login_required
def update_member(member_id):
    fields, error = clean_member_fields(body())
    if error:
        return fail(error)
    if not resolve_member(member_id)[1]:
        return fail("Family member not found.", 404)
    query("UPDATE family_members SET name = %s, relation = %s WHERE id = %s AND user_id = %s",
          (fields["name"], fields["relation"], member_id, session["user_id"]), commit=True)
    return ok(member={"id": member_id, **fields})


@app.route("/api/members/<int:member_id>", methods=["DELETE"])
@login_required
def delete_member(member_id):
    if not resolve_member(member_id)[1]:
        return fail("Family member not found.", 404)
    query("DELETE FROM chat_sessions WHERE user_id = %s AND member_id = %s", (session["user_id"], member_id), commit=True)
    query("DELETE FROM family_members WHERE id = %s AND user_id = %s", (member_id, session["user_id"]), commit=True)
    return ok()


# ==========================================
# Health profile (optional intake sheet, one per person)
# ==========================================

PROFILE_MAX_BYTES = 8000


def load_profile(member_id):
    if member_id is None:
        row = query("SELECT profile FROM user_profiles WHERE user_id = %s", (session["user_id"],), one=True)
    else:
        row = query("SELECT profile FROM family_members WHERE id = %s AND user_id = %s",
                    (member_id, session["user_id"]), one=True)
    return json.loads(row["profile"]) if row and row["profile"] else None


@app.route("/api/profile", methods=["GET"])
@login_required
def get_profile():
    valid, member_id = resolve_member(request.args.get("member"))
    if not valid:
        return fail("Family member not found.", 404)
    return ok(profile=load_profile(member_id))


@app.route("/api/profile", methods=["PUT"])
@login_required
def save_profile():
    data = body()
    valid, member_id = resolve_member(data.get("member_id"))
    if not valid:
        return fail("Family member not found.", 404)
    profile = data.get("profile")
    if not isinstance(profile, dict):
        return fail("Invalid profile.")
    encoded = json.dumps(profile)
    if len(encoded) > PROFILE_MAX_BYTES:
        return fail("Profile is too large.")
    if member_id is None:
        query("INSERT INTO user_profiles (user_id, profile) VALUES (%s, %s) "
              "ON DUPLICATE KEY UPDATE profile = VALUES(profile)", (session["user_id"], encoded), commit=True)
    else:
        query("UPDATE family_members SET profile = %s WHERE id = %s AND user_id = %s",
              (encoded, member_id, session["user_id"]), commit=True)
    return ok()


# ==========================================
# Session history (stored per user in MySQL)
# ==========================================

SESSION_MODES = ("symptom", "lab")
# Hours after a symptom report before asking "How are you feeling now?", by report severity.
FOLLOWUP_HOURS = {"low": 48, "medium": 24, "high": 12}


def session_row_to_dict(row, include_conversation):
    item = {
        "id": row["client_id"],
        "title": row["title"],
        "diagnosis": json.loads(row["diagnosis"]) if row["diagnosis"] else None,
        "member_id": row["member_id"],
        "mode": row["mode"],
    }
    if include_conversation:
        item["conversation"] = json.loads(row["conversation"])
    return item


SESSION_COLUMNS = "client_id, title, diagnosis, member_id, mode"


@app.route("/api/sessions", methods=["GET"])
@login_required
def list_sessions():
    rows = query(f"SELECT {SESSION_COLUMNS} FROM chat_sessions WHERE user_id = %s ORDER BY client_id DESC",
                 (session["user_id"],))
    return ok(sessions=[session_row_to_dict(r, False) for r in rows])


@app.route("/api/sessions/<int:client_id>", methods=["GET"])
@login_required
def get_session(client_id):
    row = query(f"SELECT {SESSION_COLUMNS}, conversation FROM chat_sessions WHERE user_id = %s AND client_id = %s",
                (session["user_id"], client_id), one=True)
    if not row:
        return fail("Session not found.", 404)
    return ok(session=session_row_to_dict(row, True))


@app.route("/api/sessions/<int:client_id>", methods=["PUT"])
@login_required
def save_session(client_id):
    data = body()
    conversation = data.get("conversation")
    if not isinstance(conversation, list):
        return fail("Invalid session data.")
    valid, member_id = resolve_member(data.get("member_id"))
    if not valid:
        return fail("Family member not found.", 404)
    mode = data.get("mode") if data.get("mode") in SESSION_MODES else "symptom"
    title = str(data.get("title") or "Medical Inquiry")[:120]
    diagnosis = data.get("diagnosis")
    encoded_diagnosis = json.dumps(diagnosis) if diagnosis else None
    # member_id and mode are fixed when the session is created, so a later save can't move it to someone else.
    query("INSERT INTO chat_sessions (user_id, client_id, title, conversation, diagnosis, member_id, mode) "
          "VALUES (%s, %s, %s, %s, %s, %s, %s) "
          "ON DUPLICATE KEY UPDATE title = VALUES(title), conversation = VALUES(conversation), diagnosis = VALUES(diagnosis)",
          (session["user_id"], client_id, title, json.dumps(conversation), encoded_diagnosis, member_id, mode),
          commit=True)

    # A fresh symptom report schedules (or re-schedules) a check-in.
    if data.get("schedule_followup") and isinstance(diagnosis, dict):
        row = query("SELECT mode FROM chat_sessions WHERE user_id = %s AND client_id = %s",
                    (session["user_id"], client_id), one=True)
        if row and row["mode"] == "symptom":
            hours = FOLLOWUP_HOURS.get(str(diagnosis.get("severity", "")).lower(), 24)
            query("UPDATE chat_sessions SET followup_due_at = DATE_ADD(NOW(), INTERVAL %s HOUR), followup_status = NULL "
                  "WHERE user_id = %s AND client_id = %s", (hours, session["user_id"], client_id), commit=True)
    return ok()


# ==========================================
# Follow-up check-ins ("How are you feeling now?")
# ==========================================

FOLLOWUP_ANSWERS = ("better", "same", "worse", "dismissed")


@app.route("/api/followups", methods=["GET"])
@login_required
def due_followups():
    rows = query(
        "SELECT client_id, title, diagnosis, member_id, TIMESTAMPDIFF(HOUR, updated_at, NOW()) AS hours_ago "
        "FROM chat_sessions WHERE user_id = %s AND mode = 'symptom' AND followup_status IS NULL "
        "AND followup_due_at IS NOT NULL AND followup_due_at <= NOW() ORDER BY followup_due_at LIMIT 5",
        (session["user_id"],))
    items = []
    for row in rows:
        diagnosis = json.loads(row["diagnosis"]) if row["diagnosis"] else {}
        conditions = diagnosis.get("potential_conditions") or []
        top = conditions[0].get("name") if conditions and isinstance(conditions[0], dict) else None
        items.append({"id": row["client_id"], "title": row["title"], "member_id": row["member_id"],
                      "top_condition": top, "severity": diagnosis.get("severity"), "hours_ago": row["hours_ago"]})
    return ok(followups=items)


@app.route("/api/sessions/<int:client_id>/followup", methods=["POST"])
@login_required
def answer_followup(client_id):
    answer = body().get("status")
    if answer not in FOLLOWUP_ANSWERS:
        return fail("Invalid answer.")
    query("UPDATE chat_sessions SET followup_status = %s, followup_answered_at = NOW() WHERE user_id = %s AND client_id = %s",
          (answer, session["user_id"], client_id), commit=True)
    return ok()


# ==========================================
# Medicine checker (openFDA labels and recalls)
# ==========================================

@app.route("/api/medicine", methods=["GET"])
@login_required
def check_medicine():
    name = (request.args.get("name") or "").strip()
    if not 2 <= len(name) <= 60 or not re.fullmatch(r"[A-Za-z0-9 \-().,/]+", name):
        return fail("Please enter a medicine name (letters and numbers only).")
    valid, member_id = resolve_member(request.args.get("member"))
    if not valid:
        return fail("Family member not found.", 404)
    try:
        info = medicine.lookup(re.sub(r"\(.*?\)|\d+(\.\d+)?\s*(mg|mcg|g|ml|iu)\b", "", name, flags=re.I).strip() or name)
    except medicine.MedicineServiceError as err:
        return fail(str(err), 503)
    if not info:
        return ok(found=False)

    who = "You"
    if member_id is not None:
        who = query("SELECT name FROM family_members WHERE id = %s", (member_id,), one=True)["name"]
    alerts = medicine.personal_alerts(info, load_profile(member_id), who)
    result = {k: v for k, v in info.items() if k != "full_text"}
    return ok(found=True, medicine=result, alerts=alerts, checked_for=who)


PHOTO_TYPES = ("image/jpeg", "image/png", "image/webp")
MAX_PHOTO_BASE64 = 8 * 1024 * 1024


@app.route("/api/medicine/identify", methods=["POST"])
@login_required
def identify_medicine():
    photo = body().get("image")
    if not isinstance(photo, dict) or photo.get("mimeType") not in PHOTO_TYPES or not isinstance(photo.get("data"), str):
        return fail("Please upload a JPG, PNG or WebP photo.")
    if not photo["data"] or len(photo["data"]) > MAX_PHOTO_BASE64:
        return fail("That photo is too large. Please use a smaller one.")

    blocked, active_keys = start_ai_request()
    if blocked:
        return blocked
    conversation = [{"role": "user", "parts": [
        {"text": "Identify the medicine in this photo."},
        {"inlineData": {"mimeType": photo["mimeType"], "data": photo["data"]}},
    ]}]
    try:
        _, reply = ai_service.run_chain(active_keys, "pill", conversation, request.host_url.rstrip("/"))
    except ai_service.AllProvidersFailed:
        return fail("The AI service is busy right now. Please wait a minute and try the photo again.", 503)

    payload = reply.get("payload") or {}
    medicines = []
    for item in payload.get("medicines") or []:
        name = str(item.get("name") or "").strip() if isinstance(item, dict) else ""
        if not re.fullmatch(r"[A-Za-z0-9 \-().,/]{2,60}", name):
            continue
        medicines.append({
            "name": name,
            "brand": str(item.get("brand") or "").strip()[:60],
            "strength": str(item.get("strength") or "").strip()[:40],
            "form": str(item.get("form") or "").strip()[:20],
            "source": "imprint" if item.get("source") == "imprint" else "packaging",
            "confidence": item.get("confidence") if item.get("confidence") in ("high", "medium", "low") else "low",
        })
    return ok(identified=bool(medicines), medicines=medicines[:3],
              description=str(payload.get("description") or "")[:300],
              imprint=str(payload.get("imprint") or "")[:40],
              reason=str(payload.get("reason") or "")[:300])


@app.route("/api/sessions/<int:client_id>", methods=["DELETE"])
@login_required
def delete_session(client_id):
    query("DELETE FROM chat_sessions WHERE user_id = %s AND client_id = %s", (session["user_id"], client_id), commit=True)
    return ok()


@app.route("/api/sessions", methods=["DELETE"])
@login_required
def clear_sessions():
    query("DELETE FROM chat_sessions WHERE user_id = %s", (session["user_id"],), commit=True)
    return ok()


# ==========================================
# Admin: sign-in, setup and two-factor
# ==========================================

def admin_count():
    try:
        return query("SELECT COUNT(*) AS n FROM admins", one=True)["n"]
    except RuntimeError:
        return None


def start_admin_session(admin):
    session.pop("pending_admin", None)
    session["admin_id"] = admin["id"]
    session["admin_username"] = admin["username"]
    session["admin_last_seen"] = time.time()
    query("UPDATE admins SET last_login_at = NOW() WHERE id = %s", (admin["id"],), commit=True)


@app.route("/admin")
def admin_page():
    return send_file("admin.html")


@app.route("/admin/api/status")
def admin_status():
    count = admin_count()
    if count is None:
        return fail("Database connection error.", 500)
    logged_in = bool(session.get("admin_id")) and time.time() - session.get("admin_last_seen", 0) <= ADMIN_IDLE_TIMEOUT
    pending = session.get("pending_admin")
    return ok(
        setup_needed=count == 0,
        setup_allowed=count == 0 and is_local_request(),
        logged_in=logged_in,
        username=admin_name() if logged_in else None,
        pending_2fa=bool(pending and time.time() - pending["at"] < PENDING_2FA_TIMEOUT),
        idle_timeout_minutes=ADMIN_IDLE_TIMEOUT // 60,
    )


@app.route("/admin/api/setup", methods=["POST"])
def admin_setup():
    if not is_local_request():
        return fail("Admin setup is only allowed from the server computer.", 403)
    if admin_count() != 0:
        return fail("An admin account already exists.", 409)
    data = body()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or len(username) > 50:
        return fail("Choose a username (up to 50 characters).")
    if len(password) < 10:
        return fail("Admin password must be at least 10 characters.")
    admin_id = query("INSERT INTO admins (username, password_hash) VALUES (%s, %s)",
                     (username, generate_password_hash(password)), commit=True)
    start_admin_session({"id": admin_id, "username": username})
    security.audit("admin_setup", username, "First admin account created", client_ip())
    return ok()


@app.route("/admin/api/login", methods=["POST"])
def admin_login():
    ip = client_ip()
    if security.admin_lockout.is_locked(ip):
        security.audit("admin_login_blocked", None, "Locked out after repeated failures", ip, success=False)
        return fail("Too many failed attempts. Try again in 15 minutes.", 429)

    data = body()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    admin = query("SELECT id, username, password_hash, totp_enabled FROM admins WHERE username = %s", (username,), one=True)

    if not admin or not check_password_hash(admin["password_hash"], password):
        security.admin_lockout.fail(ip)
        security.audit("admin_login_failed", username or None, "Wrong username or password", ip, success=False)
        return fail("Invalid admin username or password.", 401)

    if admin["totp_enabled"]:
        session["pending_admin"] = {"id": admin["id"], "username": admin["username"], "at": time.time()}
        return ok(need_2fa=True)

    security.admin_lockout.reset(ip)
    start_admin_session(admin)
    security.audit("admin_login", admin["username"], "Signed in with password", ip)
    return ok()


@app.route("/admin/api/login/2fa", methods=["POST"])
def admin_login_2fa():
    ip = client_ip()
    pending = session.get("pending_admin")
    if not pending or time.time() - pending["at"] > PENDING_2FA_TIMEOUT:
        session.pop("pending_admin", None)
        return fail("Sign-in timed out. Please enter your password again.", 401)
    if security.admin_lockout.is_locked(ip):
        return fail("Too many failed attempts. Try again in 15 minutes.", 429)

    code = (body().get("code") or "").strip()
    admin = query("SELECT id, username, totp_secret, backup_codes FROM admins WHERE id = %s", (pending["id"],), one=True)
    secret = key_store.decrypt(admin["totp_secret"]) if admin and admin["totp_secret"] else None

    method = None
    if secret and security.verify_totp(secret, code, admin["id"]):
        method = "authenticator code"
    elif admin:
        remaining = security.use_backup_code(admin["backup_codes"], code)
        if remaining is not None:
            query("UPDATE admins SET backup_codes = %s WHERE id = %s", (remaining, admin["id"]), commit=True)
            method = f"backup code ({security.backup_codes_left(remaining)} left)"

    if not method:
        security.admin_lockout.fail(ip)
        security.audit("admin_2fa_failed", pending["username"], "Wrong two-factor code", ip, success=False)
        return fail("That code is not valid.", 401)

    security.admin_lockout.reset(ip)
    start_admin_session(admin)
    security.audit("admin_login", admin["username"], f"Signed in with password + {method}", ip)
    return ok()


@app.route("/admin/api/logout", methods=["POST"])
def admin_logout():
    if session.get("admin_id"):
        security.audit("admin_logout", admin_name(), ip=client_ip())
    end_admin_session()
    return ok()


# ==========================================
# Admin: overview
# ==========================================

@app.route("/admin/api/overview")
@admin_required
def admin_overview():
    users = query("SELECT COUNT(*) AS total, COALESCE(SUM(is_disabled), 0) AS disabled, "
                  "COALESCE(SUM(last_login_at >= NOW() - INTERVAL 7 DAY), 0) AS active7 FROM users", one=True)
    chats = query("SELECT COUNT(*) AS total, COALESCE(SUM(diagnosis IS NOT NULL), 0) AS reports FROM chat_sessions", one=True)
    usage = query("SELECT usage_date, SUM(requests) AS requests FROM ai_usage_daily "
                  "WHERE usage_date >= CURDATE() - INTERVAL 6 DAY GROUP BY usage_date ORDER BY usage_date")
    usage_by_day = {row["usage_date"].isoformat(): int(row["requests"]) for row in usage}
    keys = key_store.list_keys()
    cooldowns = ai_service.get_cooldowns()
    current = settings(fresh=True)
    return ok(
        stats={
            "users": int(users["total"]),
            "active_users_7d": int(users["active7"]),
            "disabled_users": int(users["disabled"]),
            "sessions": int(chats["total"]),
            "reports": int(chats["reports"]),
            "ai_requests_today": usage_by_day.get(datetime.now().date().isoformat(), 0),
        },
        usage_by_day=usage_by_day,
        health={
            "database": "connected",
            "uptime_seconds": int(time.time() - STARTED_AT),
            "server_time": datetime.now().isoformat(timespec="seconds"),
            "python": sys.version.split()[0],
            "keys_total": len(keys),
            "keys_usable": sum(1 for k in keys if k["is_enabled"] and k["status"] != "invalid" and not k["unreadable"]),
            "keys_invalid": sum(1 for k in keys if k["status"] == "invalid" or k["unreadable"]),
            "keys_cooling_down": len(cooldowns),
            "maintenance_mode": current["maintenance_mode"] == "1",
            "signups_enabled": current["signups_enabled"] == "1",
            "https_cookies": app.config["SESSION_COOKIE_SECURE"],
        },
        recent_errors=list(ai_service.recent_errors),
    )


# ==========================================
# Admin: API keys (any number per provider)
# ==========================================

def clean_key(value):
    return (value or "").strip().strip("\"'").strip()


@app.route("/admin/api/keys")
@admin_required
def admin_list_keys():
    cooldowns = ai_service.get_cooldowns()
    keys = key_store.list_keys()
    for key in keys:
        key["cooldowns"] = cooldowns.get(key["id"], [])
    return ok(keys=keys, providers=key_store.PROVIDERS)


@app.route("/admin/api/keys", methods=["POST"])
@admin_required
def admin_add_key():
    data = body()
    provider = data.get("provider")
    key = clean_key(data.get("key"))
    if provider not in key_store.PROVIDERS:
        return fail("Unknown provider.", 404)
    if not key:
        return fail("Paste a key first.")
    label = (data.get("label") or "").strip()[:60]
    if not label:
        existing = sum(1 for k in key_store.list_keys() if k["provider"] == provider)
        label = f"Key {existing + 1}"
    key_id = key_store.add_key(provider, label, key)
    security.audit("api_key_added", admin_name(), f"{key_store.PROVIDERS[provider]}: '{label}' (••••{key[-4:]})", client_ip())
    return ok(id=key_id)


@app.route("/admin/api/keys/<int:key_id>", methods=["PATCH"])
@admin_required
def admin_update_key(key_id):
    existing = key_store.get_key(key_id)
    if not existing:
        return fail("Key not found.", 404)
    data = body()
    changes = []
    label = data.get("label")
    if label is not None:
        label = label.strip()[:60]
        if not label:
            return fail("Nickname can't be empty.")
        key_store.update_key(key_id, label=label)
        changes.append(f"renamed to '{label}'")
    if data.get("key") is not None:
        new_key = clean_key(data.get("key"))
        if not new_key:
            return fail("Paste a key first.")
        key_store.update_key(key_id, key=new_key)
        changes.append(f"key replaced (••••{new_key[-4:]})")
    if data.get("is_enabled") is not None:
        key_store.update_key(key_id, is_enabled=bool(data["is_enabled"]))
        changes.append("enabled" if data["is_enabled"] else "disabled")
    if changes:
        security.audit("api_key_updated", admin_name(),
                       f"{key_store.PROVIDERS[existing['provider']]}: '{existing['label']}' {', '.join(changes)}", client_ip())
    return ok()


@app.route("/admin/api/keys/<int:key_id>", methods=["DELETE"])
@admin_required
def admin_delete_key(key_id):
    existing = key_store.get_key(key_id)
    if not existing:
        return fail("Key not found.", 404)
    key_store.delete_key(key_id)
    security.audit("api_key_removed", admin_name(), f"{key_store.PROVIDERS[existing['provider']]}: '{existing['label']}'", client_ip())
    return ok()


@app.route("/admin/api/keys/<int:key_id>/move", methods=["POST"])
@admin_required
def admin_move_key(key_id):
    direction = body().get("direction")
    if direction not in ("up", "down"):
        return fail("Invalid direction.")
    key_store.move_key(key_id, direction)
    return ok()


@app.route("/admin/api/keys/<int:key_id>/test", methods=["POST"])
@admin_required
def admin_test_key(key_id):
    existing = key_store.get_key(key_id)
    if not existing:
        return fail("Key not found.", 404)
    if not existing["key"]:
        return fail("This key can't be decrypted. Replace it with the original key.")
    valid, message = ai_service.test_key(existing["provider"], existing["key"])
    if valid:
        key_store.mark_status(key_id, "ok")
    elif "rejected" in message:
        key_store.mark_status(key_id, "invalid")
    security.audit("api_key_tested", admin_name(), f"'{existing['label']}': {message}", client_ip(), success=valid)
    return jsonify({"success": valid, "message": message})


# ==========================================
# Admin: users
# ==========================================

@app.route("/admin/api/users")
@admin_required
def admin_list_users():
    search = (request.args.get("search") or "").strip()
    rows = query(
        "SELECT u.id, u.username, u.created_at, u.last_login_at, u.is_disabled, "
        "(SELECT COUNT(*) FROM chat_sessions c WHERE c.user_id = u.id) AS sessions, "
        "(SELECT COALESCE(SUM(requests), 0) FROM ai_usage_daily a WHERE a.user_id = u.id AND a.usage_date = CURDATE()) AS requests_today "
        "FROM users u WHERE u.username LIKE %s ORDER BY u.id DESC LIMIT 200",
        (f"%{search}%",))
    for row in rows:
        row["created_at"] = row["created_at"].isoformat() if row["created_at"] else None
        row["last_login_at"] = row["last_login_at"].isoformat() if row["last_login_at"] else None
        row["is_disabled"] = bool(row["is_disabled"])
        row["requests_today"] = int(row["requests_today"])
    return ok(users=rows)


def find_user(user_id):
    return query("SELECT id, username FROM users WHERE id = %s", (user_id,), one=True)


def confirm_admin_password(password):
    admin = query("SELECT password_hash FROM admins WHERE id = %s", (session["admin_id"],), one=True)
    return bool(admin and check_password_hash(admin["password_hash"], password or ""))


@app.route("/admin/api/users/<int:user_id>", methods=["PATCH"])
@admin_required
def admin_update_user(user_id):
    user = find_user(user_id)
    if not user:
        return fail("User not found.", 404)
    disabled = bool(body().get("is_disabled"))
    query("UPDATE users SET is_disabled = %s WHERE id = %s", (1 if disabled else 0, user_id), commit=True)
    security.audit("user_disabled" if disabled else "user_enabled", admin_name(), f"User '{user['username']}'", client_ip())
    return ok()


@app.route("/admin/api/users/<int:user_id>/password", methods=["POST"])
@admin_required
def admin_reset_user_password(user_id):
    user = find_user(user_id)
    if not user:
        return fail("User not found.", 404)
    new_password = body().get("new_password") or ""
    if len(new_password) < 8:
        return fail("New password must be at least 8 characters.")
    query("UPDATE users SET password = %s WHERE id = %s", (generate_password_hash(new_password), user_id), commit=True)
    security.audit("user_password_reset", admin_name(), f"User '{user['username']}'", client_ip())
    return ok()


@app.route("/admin/api/users/<int:user_id>", methods=["DELETE"])
@admin_required
def admin_delete_user(user_id):
    user = find_user(user_id)
    if not user:
        return fail("User not found.", 404)
    if not confirm_admin_password(body().get("admin_password")):
        security.audit("user_delete_denied", admin_name(), f"Wrong admin password for '{user['username']}'", client_ip(), success=False)
        return fail("Your admin password is incorrect.", 401)
    query("DELETE FROM users WHERE id = %s", (user_id,), commit=True)
    security.audit("user_deleted", admin_name(), f"User '{user['username']}' and all their sessions", client_ip())
    return ok()


# ==========================================
# Admin: app settings
# ==========================================

@app.route("/admin/api/settings")
@admin_required
def admin_get_settings():
    return ok(settings=settings(fresh=True))


@app.route("/admin/api/settings", methods=["PUT"])
@admin_required
def admin_update_settings():
    data = body()
    current = settings(fresh=True)
    changes = []
    for name in ("maintenance_mode", "signups_enabled"):
        if name in data:
            value = "1" if data[name] else "0"
            if value != current[name]:
                key_store.set_setting(name, value)
                changes.append(f"{name}={'on' if value == '1' else 'off'}")
    if "maintenance_message" in data:
        message = str(data["maintenance_message"]).strip()[:500] or key_store.SETTING_DEFAULTS["maintenance_message"]
        if message != current["maintenance_message"]:
            key_store.set_setting("maintenance_message", message)
            changes.append("maintenance message updated")
    if "daily_ai_limit" in data:
        try:
            limit = max(0, min(10000, int(data["daily_ai_limit"])))
        except (TypeError, ValueError):
            return fail("Daily limit must be a whole number (0 = unlimited).")
        if str(limit) != current["daily_ai_limit"]:
            key_store.set_setting("daily_ai_limit", limit)
            changes.append(f"daily_ai_limit={limit}")
    if changes:
        security.audit("settings_changed", admin_name(), ", ".join(changes), client_ip())
    return ok(settings=settings(fresh=True))


# ==========================================
# Admin: account security (password, two-factor, audit log)
# ==========================================

def current_admin():
    return query("SELECT id, username, password_hash, totp_enabled, totp_secret, backup_codes, last_login_at, created_at "
                 "FROM admins WHERE id = %s", (session["admin_id"],), one=True)


@app.route("/admin/api/security")
@admin_required
def admin_security():
    admin = current_admin()
    return ok(
        totp_enabled=bool(admin["totp_enabled"]),
        backup_codes_left=security.backup_codes_left(admin["backup_codes"]) if admin["totp_enabled"] else 0,
        last_login_at=admin["last_login_at"].isoformat() if admin["last_login_at"] else None,
        recent_logins=security.recent_audit(10, "admin_login"),
    )


@app.route("/admin/api/password", methods=["POST"])
@admin_required
def admin_change_password():
    data = body()
    new = data.get("new_password") or ""
    if len(new) < 10:
        return fail("New password must be at least 10 characters.")
    if not confirm_admin_password(data.get("current_password")):
        security.audit("admin_password_change_denied", admin_name(), "Wrong current password", client_ip(), success=False)
        return fail("Current password is incorrect.", 401)
    query("UPDATE admins SET password_hash = %s WHERE id = %s", (generate_password_hash(new), session["admin_id"]), commit=True)
    security.audit("admin_password_changed", admin_name(), ip=client_ip())
    return ok()


@app.route("/admin/api/2fa/setup", methods=["POST"])
@admin_required
def admin_2fa_setup():
    secret = security.new_totp_secret()
    session["pending_totp_secret"] = secret
    return ok(qr_svg=security.totp_qr_svg(secret, admin_name()), secret=secret)


@app.route("/admin/api/2fa/enable", methods=["POST"])
@admin_required
def admin_2fa_enable():
    secret = session.get("pending_totp_secret")
    if not secret:
        return fail("Start the setup again.")
    if not security.verify_totp(secret, body().get("code")):
        return fail("That code didn't match. Check your phone's time is correct and try the newest code.")
    codes, hashed = security.new_backup_codes()
    query("UPDATE admins SET totp_secret = %s, totp_enabled = 1, backup_codes = %s WHERE id = %s",
          (key_store.encrypt(secret), hashed, session["admin_id"]), commit=True)
    session.pop("pending_totp_secret", None)
    security.audit("admin_2fa_enabled", admin_name(), ip=client_ip())
    return ok(backup_codes=codes)


@app.route("/admin/api/2fa/disable", methods=["POST"])
@admin_required
def admin_2fa_disable():
    data = body()
    admin = current_admin()
    secret = key_store.decrypt(admin["totp_secret"]) if admin["totp_secret"] else None
    if not confirm_admin_password(data.get("password")) or not (secret and security.verify_totp(secret, data.get("code"), admin["id"])):
        security.audit("admin_2fa_disable_denied", admin_name(), "Wrong password or code", client_ip(), success=False)
        return fail("Password or authenticator code is incorrect.", 401)
    query("UPDATE admins SET totp_secret = NULL, totp_enabled = 0, backup_codes = NULL WHERE id = %s",
          (session["admin_id"],), commit=True)
    security.audit("admin_2fa_disabled", admin_name(), ip=client_ip())
    return ok()


@app.route("/admin/api/2fa/backup-codes", methods=["POST"])
@admin_required
def admin_2fa_new_backup_codes():
    if not confirm_admin_password(body().get("password")):
        return fail("Your admin password is incorrect.", 401)
    admin = current_admin()
    if not admin["totp_enabled"]:
        return fail("Turn on two-factor authentication first.")
    codes, hashed = security.new_backup_codes()
    query("UPDATE admins SET backup_codes = %s WHERE id = %s", (hashed, session["admin_id"]), commit=True)
    security.audit("admin_backup_codes_regenerated", admin_name(), ip=client_ip())
    return ok(backup_codes=codes)


@app.route("/admin/api/audit")
@admin_required
def admin_audit():
    action_filter = (request.args.get("filter") or "").strip() or None
    return ok(entries=security.recent_audit(200, action_filter))


if __name__ == "__main__":
    print("Starting Flask server...")
    print("Your app will be available at: http://127.0.0.1:5000")
    print("Admin portal: http://127.0.0.1:5000/admin")
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", port=5000)
