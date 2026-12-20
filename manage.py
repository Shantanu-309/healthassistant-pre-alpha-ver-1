"""Emergency admin tools. Run on the server itself, for example:

    python manage.py create-admin        create an admin (e.g. on a fresh Azure database)
    python manage.py reset-password      set a new password for an admin
    python manage.py disable-2fa         turn off two-factor login if the phone is lost
    python manage.py list-admins         show admin accounts
    python manage.py maintenance on|off  switch maintenance mode
    python manage.py build-css           rebuild static/app.css after changing classes in the HTML pages
"""
import getpass
import platform
import subprocess
import sys
import urllib.request
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / ".env")

import key_store  # noqa: E402
import security  # noqa: E402
from db import init_db, query  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402


def ask_new_password():
    while True:
        password = getpass.getpass("New password (10+ characters): ")
        if len(password) < 10:
            print("Too short.")
        elif password != getpass.getpass("Confirm password: "):
            print("Passwords do not match.")
        else:
            return password


def find_admin(username):
    admin = query("SELECT id, username FROM admins WHERE username = %s", (username,), one=True)
    if not admin:
        sys.exit(f"No admin named '{username}'. Run 'python manage.py list-admins'.")
    return admin


def create_admin():
    username = input("Admin username: ").strip()
    if not username:
        sys.exit("Username is required.")
    query("INSERT INTO admins (username, password_hash) VALUES (%s, %s)",
          (username, generate_password_hash(ask_new_password())), commit=True)
    security.audit("admin_created_cli", username, "Created with manage.py")
    print(f"Admin '{username}' created.")


def reset_password():
    admin = find_admin(input("Admin username: ").strip())
    query("UPDATE admins SET password_hash = %s WHERE id = %s",
          (generate_password_hash(ask_new_password()), admin["id"]), commit=True)
    security.audit("admin_password_reset_cli", admin["username"], "Reset with manage.py")
    print("Password updated.")


def disable_2fa():
    admin = find_admin(input("Admin username: ").strip())
    query("UPDATE admins SET totp_secret = NULL, totp_enabled = 0, backup_codes = NULL WHERE id = %s",
          (admin["id"],), commit=True)
    security.audit("admin_2fa_disabled_cli", admin["username"], "Disabled with manage.py")
    print("Two-factor login turned off. Turn it back on from the admin portal.")


def list_admins():
    for row in query("SELECT username, totp_enabled, created_at, last_login_at FROM admins ORDER BY id"):
        print(f"- {row['username']}  2FA: {'on' if row['totp_enabled'] else 'off'}  "
              f"created: {row['created_at']}  last login: {row['last_login_at'] or 'never'}")


def maintenance(state):
    if state not in ("on", "off"):
        sys.exit("Use: python manage.py maintenance on|off")
    key_store.set_setting("maintenance_mode", "1" if state == "on" else "0")
    security.audit("settings_changed_cli", None, f"maintenance_mode={state}")
    print(f"Maintenance mode {state}.")


TAILWIND_VERSION = "v3.4.17"


def build_css():
    """Compiles only the Tailwind classes the pages use, so browsers don't build CSS on every page load."""
    root = Path(__file__).parent
    system = {"Windows": "windows", "Darwin": "macos", "Linux": "linux"}[platform.system()]
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    exe = root / "tools" / ("tailwindcss.exe" if system == "windows" else "tailwindcss")
    if not exe.exists():
        exe.parent.mkdir(exist_ok=True)
        name = f"tailwindcss-{system}-{arch}" + (".exe" if system == "windows" else "")
        print(f"Downloading Tailwind {TAILWIND_VERSION} ({name})...")
        urllib.request.urlretrieve(
            f"https://github.com/tailwindlabs/tailwindcss/releases/download/{TAILWIND_VERSION}/{name}", exe)
        exe.chmod(0o755)
    subprocess.run([str(exe), "-c", "tailwind.config.js", "-i", "static/tailwind.src.css", "-o", "static/app.css",
                    "--minify"], cwd=root, check=True)
    print("Built static/app.css")


COMMANDS = {
    "create-admin": create_admin,
    "reset-password": reset_password,
    "disable-2fa": disable_2fa,
    "list-admins": list_admins,
}

if __name__ == "__main__":
    if sys.argv[1:] == ["build-css"]:
        sys.exit(build_css())
    init_db()
    if len(sys.argv) >= 2 and sys.argv[1] == "maintenance":
        maintenance(sys.argv[2] if len(sys.argv) > 2 else "")
    elif len(sys.argv) == 2 and sys.argv[1] in COMMANDS:
        COMMANDS[sys.argv[1]]()
    else:
        print(__doc__)
