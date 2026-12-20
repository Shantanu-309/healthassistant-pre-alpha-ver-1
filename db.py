import os
import threading

import mysql.connector
from mysql.connector import pooling
from mysql.connector.errors import PoolError

_pool = None
_pool_lock = threading.Lock()


def _settings():
    return {
        "host": os.environ.get("MYSQL_HOST", "localhost"),
        "port": int(os.environ.get("MYSQL_PORT", "3306")),
        "user": os.environ.get("MYSQL_USER", "root"),
        "password": os.environ.get("MYSQL_PASSWORD", ""),
        "database": os.environ.get("MYSQL_DB", "ai_health_db"),
    }


def get_db_connection():
    """Returns a MySQL connection using the settings from the environment (.env locally, App Settings on Azure).
    Connections come from a shared pool, so most requests skip the connect and login round trips."""
    global _pool
    try:
        with _pool_lock:
            if _pool is None:
                _pool = pooling.MySQLConnectionPool(pool_name="app", pool_size=16, **_settings())
        return _pool.get_connection()
    except PoolError:
        # Every pooled connection is busy; a one-off connection is slower but never fails the request.
        pass
    except mysql.connector.Error as err:
        print(f"Error connecting to database: {err}")
        return None
    try:
        return mysql.connector.connect(**_settings())
    except mysql.connector.Error as err:
        print(f"Error connecting to database: {err}")
        return None


def query(sql, params=(), *, one=False, commit=False):
    """Runs one statement. Returns rows as dicts (or one row), or lastrowid when commit=True."""
    conn = get_db_connection()
    if conn is None:
        raise RuntimeError("Database connection error.")
    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(sql, params)
        if commit:
            conn.commit()
            result = cursor.lastrowid
        else:
            result = cursor.fetchone() if one else cursor.fetchall()
        cursor.close()
        return result
    finally:
        conn.close()


SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(50) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS admins (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(50) NOT NULL UNIQUE,
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS app_settings (
        setting_key VARCHAR(64) PRIMARY KEY,
        setting_value TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        id INT AUTO_INCREMENT PRIMARY KEY,
        provider VARCHAR(20) NOT NULL,
        label VARCHAR(60) NOT NULL,
        key_encrypted TEXT NOT NULL,
        is_enabled TINYINT(1) NOT NULL DEFAULT 1,
        priority INT NOT NULL DEFAULT 0,
        status VARCHAR(20) NOT NULL DEFAULT 'ok',
        success_count INT NOT NULL DEFAULT 0,
        failure_count INT NOT NULL DEFAULT 0,
        last_used_at DATETIME NULL,
        last_error TEXT NULL,
        last_error_at DATETIME NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX idx_api_keys_provider (provider, priority)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS chat_sessions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        client_id BIGINT NOT NULL,
        title VARCHAR(120) NOT NULL,
        conversation LONGTEXT NOT NULL,
        diagnosis LONGTEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY uniq_user_session (user_id, client_id),
        CONSTRAINT fk_chat_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ai_usage_daily (
        user_id INT NOT NULL,
        usage_date DATE NOT NULL,
        requests INT NOT NULL DEFAULT 0,
        PRIMARY KEY (user_id, usage_date),
        CONSTRAINT fk_ai_usage_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_profiles (
        user_id INT PRIMARY KEY,
        profile TEXT NOT NULL,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        CONSTRAINT fk_user_profiles_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS family_members (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        name VARCHAR(40) NOT NULL,
        relation VARCHAR(30) NOT NULL,
        profile TEXT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_family_user (user_id),
        CONSTRAINT fk_family_members_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS web_sessions (
        id CHAR(64) PRIMARY KEY,
        data MEDIUMTEXT NOT NULL,
        expires_at DATETIME NOT NULL,
        INDEX idx_web_sessions_expires (expires_at)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        actor VARCHAR(60) NULL,
        action VARCHAR(60) NOT NULL,
        details TEXT NULL,
        ip VARCHAR(64) NULL,
        success TINYINT(1) NOT NULL DEFAULT 1,
        INDEX idx_audit_created (created_at)
    )
    """,
]

# Columns added after the first release. MySQL has no "ADD COLUMN IF NOT EXISTS", so we check first.
ADDED_COLUMNS = {
    "users": {
        "created_at": "TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP",
        "last_login_at": "DATETIME NULL",
        "is_disabled": "TINYINT(1) NOT NULL DEFAULT 0",
        "consent_version": "VARCHAR(10) NULL",
        "consent_at": "DATETIME NULL",
    },
    "admins": {
        "last_login_at": "DATETIME NULL",
        "totp_secret": "TEXT NULL",
        "totp_enabled": "TINYINT(1) NOT NULL DEFAULT 0",
        "backup_codes": "TEXT NULL",
    },
    "chat_sessions": {
        "member_id": "INT NULL",
        "mode": "VARCHAR(20) NOT NULL DEFAULT 'symptom'",
        "followup_due_at": "DATETIME NULL",
        "followup_status": "VARCHAR(20) NULL",
        "followup_answered_at": "DATETIME NULL",
    },
}


def _add_missing_columns(cursor):
    for table, columns in ADDED_COLUMNS.items():
        cursor.execute(
            "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s",
            (table,))
        existing = {row[0] for row in cursor.fetchall()}
        for name, definition in columns.items():
            if name not in existing:
                cursor.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def _migrate_single_keys(cursor):
    """Moves keys saved by the first admin portal version (one per provider) into the api_keys table."""
    cursor.execute("SELECT COUNT(*) FROM api_keys")
    if cursor.fetchone()[0]:
        return
    cursor.execute("SELECT setting_key, setting_value FROM app_settings WHERE setting_key LIKE 'api\\_key\\_%'")
    old_keys = cursor.fetchall()
    for setting_key, token in old_keys:
        provider = setting_key[len("api_key_"):]
        cursor.execute(
            "INSERT INTO api_keys (provider, label, key_encrypted, priority) VALUES (%s, %s, %s, 1)",
            (provider, "Key 1", token))
    if old_keys:
        cursor.execute("DELETE FROM app_settings WHERE setting_key LIKE 'api\\_key\\_%'")
        print(f"Moved {len(old_keys)} saved API key(s) into the api_keys table.")


def init_db():
    """Creates any missing tables and columns. Safe to run on every start."""
    conn = get_db_connection()
    if conn is None:
        print("WARNING: Could not connect to MySQL, so tables were not checked.")
        return False
    try:
        cursor = conn.cursor()
        for statement in SCHEMA:
            cursor.execute(statement)
        _add_missing_columns(cursor)
        _migrate_single_keys(cursor)
        conn.commit()
        cursor.close()
        return True
    finally:
        conn.close()
