"""Server-side login sessions stored in MySQL.

The browser only holds a random session id. Keeping the data in the database means logins survive
restarts and redeploys, and work when Azure runs more than one copy of the app.
"""
import json
import random
import re
import secrets
from datetime import datetime

from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

from db import query

SESSION_ID = re.compile(r"[0-9a-f]{64}")
# Logins that change who is signed in get a brand-new id, so an id planted before login is useless.
IDENTITY_KEYS = ("user_id", "admin_id", "pending_admin")


class DatabaseSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None, new=False, expires_at=None):
        def on_update(session):
            session.modified = True

        super().__init__(initial, on_update)
        self.sid = sid
        self.new = new
        self.modified = False
        self.expires_at = expires_at
        self.identity = tuple(json.dumps((initial or {}).get(k), sort_keys=True) for k in IDENTITY_KEYS)


class DatabaseSessionInterface(SessionInterface):
    def open_session(self, app, request):
        sid = request.cookies.get(self.get_cookie_name(app)) or ""
        if SESSION_ID.fullmatch(sid) and not request.path.startswith("/static/"):
            row = query("SELECT data, expires_at FROM web_sessions WHERE id = %s AND expires_at > NOW()", (sid,), one=True)
            if row:
                try:
                    return DatabaseSession(json.loads(row["data"]), sid=sid, expires_at=row["expires_at"])
                except ValueError:
                    pass
        return DatabaseSession(sid=secrets.token_hex(32), new=True)

    def save_session(self, app, session, response):
        name = self.get_cookie_name(app)
        domain, path = self.get_cookie_domain(app), self.get_cookie_path(app)
        if not session:
            if not session.new:
                query("DELETE FROM web_sessions WHERE id = %s", (session.sid,), commit=True)
                response.delete_cookie(name, domain=domain, path=path)
            return

        lifetime = app.permanent_session_lifetime
        now = datetime.now()
        identity = tuple(json.dumps(session.get(k), sort_keys=True) for k in IDENTITY_KEYS)
        # Unchanged sessions are only re-saved once half their lifetime has passed (keeps busy users signed in).
        refresh_due = session.expires_at is None or session.expires_at - now < lifetime / 2
        if not (session.modified or session.new or refresh_due):
            return

        if identity != session.identity and not session.new:
            query("DELETE FROM web_sessions WHERE id = %s", (session.sid,), commit=True)
            session.sid = secrets.token_hex(32)
        expires_at = now + lifetime
        query("INSERT INTO web_sessions (id, data, expires_at) VALUES (%s, %s, %s) "
              "ON DUPLICATE KEY UPDATE data = VALUES(data), expires_at = VALUES(expires_at)",
              (session.sid, json.dumps(dict(session)), expires_at), commit=True)
        if random.random() < 0.01:
            query("DELETE FROM web_sessions WHERE expires_at < NOW()", commit=True)
        response.set_cookie(name, session.sid, expires=expires_at, httponly=self.get_cookie_httponly(app),
                            domain=domain, path=path, secure=self.get_cookie_secure(app),
                            samesite=self.get_cookie_samesite(app))

