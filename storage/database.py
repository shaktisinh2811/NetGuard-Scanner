"""Database persistence layer (SQLite & PostgreSQL) for NetGuard scanner, auth, and audit logs."""

import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import sqlite3
import string
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # Optional unless DATABASE_URL is configured
    psycopg = None
    dict_row = None

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

from config import (
    DATABASE_URL,
    DB_PATH,
    DEFAULT_SETTINGS,
    MAX_TIMEOUT_SEC,
    MAX_WORKERS_LIMIT,
    MIN_TIMEOUT_SEC,
)
from scanner.insights import calculate_exposure_score
from scanner.totp import build_otpauth_uri, generate_totp_secret, verify_totp


MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60

_AUTOINC_RE = re.compile(r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b", re.IGNORECASE)
_PRAGMA_INFO_RE = re.compile(r"^\s*PRAGMA\s+table_info\(([^)]+)\)\s*;?\s*$", re.IGNORECASE)
_PRAGMA_ANY_RE = re.compile(r"^\s*PRAGMA\b", re.IGNORECASE)
_INSERT_TABLE_RE = re.compile(r"^\s*INSERT\s+INTO\s+([a-zA-Z_][a-zA-Z0-9_]*)", re.IGNORECASE)


def normalize_database_url(raw_url: str) -> str:
    """Normalize postgres:// URLs (used by some PaaS providers) to postgresql://."""
    url = (raw_url or "").strip()
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://") :]
    return url


def translate_sql_to_postgres(sql: str, *, allow_returning: bool = True) -> Tuple[str, bool]:
    """Convert internal SQLite-flavored SQL statements to PostgreSQL syntax."""
    translated = _AUTOINC_RE.sub("SERIAL PRIMARY KEY", sql)
    translated = translated.replace("?", "%s")
    upper = translated.upper()
    appended_returning = False
    if allow_returning:
        match = _INSERT_TABLE_RE.match(translated)
        if match and match.group(1).lower() not in ("settings", "scan_ports"):
            if "RETURNING" not in upper and "ON CONFLICT" not in upper:
                translated = translated.rstrip().rstrip(";") + " RETURNING id"
                appended_returning = True
    return translated, appended_returning


class _EmptyCursor:
    """No-op cursor returned for SQLite-only PRAGMAs on PostgreSQL."""

    rowcount = 0
    lastrowid = None

    def fetchone(self):
        return None

    def fetchall(self):
        return []


class _PgCursor:
    """Thin cursor wrapper exposing sqlite3-compatible attributes over psycopg."""

    def __init__(self, raw_cursor, lastrowid: Optional[int] = None) -> None:
        self._raw = raw_cursor
        self.lastrowid = lastrowid
        self.rowcount = raw_cursor.rowcount

    def fetchone(self):
        return self._raw.fetchone()

    def fetchall(self):
        return self._raw.fetchall()


class _PgConnection:
    """Connection wrapper adapting psycopg connections to the sqlite3 API used by Database."""

    def __init__(self, raw_conn) -> None:
        self._raw = raw_conn
        self.last_used = time.monotonic()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if getattr(self._raw, "closed", False):
            return
        if exc_type is not None:
            try:
                self._raw.rollback()
            except Exception:
                pass
        else:
            self._raw.commit()

    def close(self) -> None:
        self._raw.close()

    def execute(self, sql: str, params=()):
        pragma_info = _PRAGMA_INFO_RE.match(sql or "")
        if pragma_info:
            table_name = pragma_info.group(1).strip().strip('"\'`')
            cur = self._raw.execute(
                "SELECT column_name AS name FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND table_name = %s "
                "ORDER BY ordinal_position",
                (table_name,),
            )
            return _PgCursor(cur)
        if _PRAGMA_ANY_RE.match(sql or ""):
            return _EmptyCursor()

        pg_sql, appended_returning = translate_sql_to_postgres(sql, allow_returning=True)
        cur = self._raw.execute(pg_sql, params or ())
        lastrowid = None
        if appended_returning:
            row = cur.fetchone()
            if row is not None:
                lastrowid = int(row["id"])
        return _PgCursor(cur, lastrowid=lastrowid)

    def executemany(self, sql: str, seq_of_params) -> _EmptyCursor:
        rows = list(seq_of_params)
        if not rows:
            return _EmptyCursor()
        pg_sql, _ = translate_sql_to_postgres(sql, allow_returning=False)
        with self._raw.cursor() as cur:
            cur.executemany(pg_sql, rows)
        return _EmptyCursor()

    def executescript(self, script: str) -> None:
        if hasattr(self._raw, "pgconn"):
            pg_sql, _ = translate_sql_to_postgres(script or "", allow_returning=False)
            if pg_sql.strip():
                self._raw.execute(pg_sql)
            return
        for stmt in (script or "").split(";"):
            clean = stmt.strip()
            if clean:
                self.execute(clean)


class AccountLockedError(ValueError):
    """Raised when an account is temporarily locked due to failed login attempts."""

    def __init__(self, message: str, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


class Database:
    """Thread-safe SQLite / PostgreSQL repository for scanner persistence."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        database_url: Optional[str] = None,
        defer_init: bool = False,
        on_ready=None,
    ) -> None:
        resolved_url = ""
        if database_url is not None:
            resolved_url = normalize_database_url(database_url)
        elif db_path is None:
            resolved_url = normalize_database_url(os.environ.get("DATABASE_URL") or DATABASE_URL)

        if resolved_url.startswith("postgresql://"):
            if psycopg is None:
                raise RuntimeError(
                    "DATABASE_URL is set to PostgreSQL, but psycopg is not installed. "
                    "Run: pip install \"psycopg[binary]>=3.2.0\""
                )
            self.backend = "postgres"
            self.database_url = resolved_url
            self.db_path = Path(db_path) if db_path is not None else DB_PATH
            self._pg_pool: Optional[queue.LifoQueue] = queue.LifoQueue(maxsize=6)
        else:
            self.backend = "sqlite"
            self.database_url = ""
            self.db_path = Path(db_path) if db_path is not None else DB_PATH
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._pg_pool = None

        self._init_lock = threading.Lock()
        self._init_local = threading.local()
        self._schema_ready = False
        self._on_ready = on_ready
        self._init_error: Optional[Exception] = None
        if defer_init and self.backend == "postgres":
            threading.Thread(target=self._safe_bg_init, name="netguard-db-init", daemon=True).start()
        else:
            self.ensure_ready()

    def _safe_bg_init(self) -> None:
        try:
            self.ensure_ready()
        except Exception as exc:
            self._init_error = exc

    def ensure_ready(self) -> None:
        """Initialize schema and seed callback once; thread-safe when deferred."""
        if self._schema_ready:
            return
        with self._init_lock:
            if self._schema_ready:
                return
            self._init_local.active = True
            try:
                self.init_schema()
                if self._on_ready is not None:
                    self._on_ready(self)
                self._schema_ready = True
                self._init_error = None
            finally:
                self._init_local.active = False

    def _acquire_pg_conn(self) -> _PgConnection:
        while self._pg_pool is not None:
            try:
                conn = self._pg_pool.get_nowait()
            except queue.Empty:
                break
            if getattr(conn._raw, "closed", False):
                continue
            try:
                # Lightweight liveness check only if connection supports .broken
                if getattr(conn._raw, "broken", False):
                    conn.close()
                    continue
                if time.monotonic() - getattr(conn, "last_used", 0.0) > 25.0:
                    conn._raw.execute("SELECT 1")
                    if not getattr(conn._raw, "autocommit", False):
                        try:
                            conn._raw.rollback()
                        except Exception:
                            pass
                    conn.last_used = time.monotonic()
                return conn
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
        op_err = getattr(psycopg, "OperationalError", OSError)
        last_exc: Optional[Exception] = None
        for attempt in range(3):
            try:
                raw_conn = psycopg.connect(
                    self.database_url,
                    row_factory=dict_row,
                    connect_timeout=15,
                )
                return _PgConnection(raw_conn)
            except op_err as exc:
                last_exc = exc
                if attempt < 2:
                    time.sleep(0.5 * (attempt + 1))
        raise last_exc  # type: ignore[misc]

    def _release_pg_conn(self, conn: _PgConnection, keep: bool = True) -> None:
        if keep and self._pg_pool is not None and not getattr(conn._raw, "closed", False) and not getattr(conn._raw, "broken", False):
            try:
                conn.last_used = time.monotonic()
                self._pg_pool.put_nowait(conn)
                return
            except queue.Full:
                pass
        try:
            conn.close()
        except Exception:
            pass

    @contextmanager
    def _session(self) -> Iterator[object]:
        if not getattr(self._init_local, "active", False):
            self.ensure_ready()
        if self.backend == "postgres":
            conn = self._acquire_pg_conn()
            keep = True
            try:
                with conn:
                    yield conn
            except Exception:
                keep = False
                raise
            finally:
                self._release_pg_conn(conn, keep=keep)
            return

        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 10000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create tables if missing and seed default settings."""
        with self._session() as conn:
            if self.backend == "postgres":
                if hasattr(conn._raw, "pgconn"):
                    chk = conn.execute(
                        "SELECT COUNT(*) AS mig_ok FROM pg_attribute a "
                        "JOIN pg_class c ON a.attrelid = c.oid "
                        "JOIN pg_namespace n ON c.relnamespace = n.oid "
                        "WHERE n.nspname = current_schema() AND NOT a.attisdropped AND ("
                        "(c.relname = 'guest_requests' AND a.attname = 'request_token') OR "
                        "(c.relname = 'users' AND a.attname = 'daily_scan_limit') OR "
                        "(c.relname = 'users' AND a.attname = 'mobile_no') OR "
                        "(c.relname = 'users' AND a.attname = 'last_ip') OR "
                        "(c.relname = 'settings' AND a.attname = 'key'))"
                    ).fetchone()
                    if chk and int(chk["mig_ok"] or 0) == 5:
                        return
                conn.execute("SELECT pg_advisory_xact_lock(728194)")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER DEFAULT NULL,
                    scan_uuid TEXT UNIQUE NOT NULL,
                    input_target TEXT NOT NULL,
                    target_ip TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    port_spec TEXT NOT NULL,
                    speed TEXT NOT NULL,
                    timeout REAL NOT NULL,
                    max_workers INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    total_ports INTEGER NOT NULL,
                    scanned_ports INTEGER NOT NULL,
                    open_count INTEGER NOT NULL,
                    closed_count INTEGER NOT NULL,
                    filtered_count INTEGER NOT NULL,
                    unknown_count INTEGER NOT NULL,
                    duration_sec REAL NOT NULL,
                    insights_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    status TEXT NOT NULL,
                    service TEXT NOT NULL,
                    response_time_ms REAL NOT NULL,
                    info TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_scan_ports_scan_id ON scan_ports(scan_id);

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER DEFAULT NULL,
                    level TEXT NOT NULL,
                    action TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER DEFAULT NULL,
                    target TEXT NOT NULL,
                    port_spec TEXT NOT NULL,
                    protocol TEXT NOT NULL DEFAULT 'TCP',
                    speed TEXT NOT NULL DEFAULT 'normal',
                    interval_minutes INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_run_at TEXT,
                    next_run_at TEXT NOT NULL,
                    last_open_count INTEGER,
                    last_scan_db_id INTEGER,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    mobile_no TEXT NOT NULL DEFAULT '',
                    first_name TEXT NOT NULL,
                    last_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    security_question TEXT NOT NULL DEFAULT '',
                    security_answer_hash TEXT NOT NULL DEFAULT '',
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until INTEGER NOT NULL DEFAULT 0,
                    is_approved INTEGER NOT NULL DEFAULT 1,
                    is_blocked INTEGER NOT NULL DEFAULT 0,
                    totp_secret TEXT NOT NULL DEFAULT '',
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    last_seen_at TEXT,
                    allow_public_scan INTEGER NOT NULL DEFAULT 1,
                    max_ports_limit INTEGER NOT NULL DEFAULT 0,
                    daily_scan_limit INTEGER NOT NULL DEFAULT 0,
                    last_login_at TEXT,
                    last_ip TEXT NOT NULL DEFAULT '',
                    login_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ip_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_pattern TEXT NOT NULL,
                    rule_type TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS guest_codes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    code_label TEXT NOT NULL,
                    code_hash TEXT NOT NULL,
                    max_uses INTEGER NOT NULL DEFAULT 5,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS guest_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_token TEXT NOT NULL UNIQUE,
                    guest_name TEXT NOT NULL,
                    guest_email TEXT NOT NULL DEFAULT '',
                    reason TEXT NOT NULL DEFAULT '',
                    visitor_ip TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'pending',
                    guest_code_id INTEGER DEFAULT NULL,
                    approved_pin TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS visit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event TEXT NOT NULL,
                    visitor_ip TEXT NOT NULL,
                    user_email TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    details TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            # Safe schema migrations (single batched catalog check on Postgres)
            if self.backend == "postgres":
                cols_by_table: Dict[str, set] = {"scans": set(), "schedules": set(), "activity_logs": set(), "users": set()}
                for r in conn.execute(
                    "SELECT table_name, column_name FROM information_schema.columns "
                    "WHERE table_schema = current_schema() "
                    "AND table_name IN ('scans', 'schedules', 'activity_logs', 'users')"
                ).fetchall():
                    cols_by_table.setdefault(str(r["table_name"]), set()).add(str(r["column_name"]))
                existing_cols = cols_by_table["scans"]
                sched_cols = cols_by_table["schedules"]
                log_cols = cols_by_table["activity_logs"]
                user_cols = cols_by_table["users"]
            else:
                existing_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(scans)").fetchall()
                }
                sched_cols = {row["name"] for row in conn.execute("PRAGMA table_info(schedules)").fetchall()}
                log_cols = {row["name"] for row in conn.execute("PRAGMA table_info(activity_logs)").fetchall()}
                user_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(users)").fetchall()
                }

            if "protocol" not in existing_cols:
                conn.execute("ALTER TABLE scans ADD COLUMN protocol TEXT NOT NULL DEFAULT 'TCP'")
            if "note" not in existing_cols:
                conn.execute("ALTER TABLE scans ADD COLUMN note TEXT NOT NULL DEFAULT ''")
            if "user_id" not in existing_cols:
                conn.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER DEFAULT NULL")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id)")

            if "user_id" not in sched_cols:
                conn.execute("ALTER TABLE schedules ADD COLUMN user_id INTEGER DEFAULT NULL")

            if "user_id" not in log_cols:
                conn.execute("ALTER TABLE activity_logs ADD COLUMN user_id INTEGER DEFAULT NULL")
            if "last_login_at" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN last_login_at TEXT")
            if "login_count" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN login_count INTEGER NOT NULL DEFAULT 0")
            if "security_question" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN security_question TEXT NOT NULL DEFAULT ''")
            if "security_answer_hash" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN security_answer_hash TEXT NOT NULL DEFAULT ''")
            if "failed_attempts" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0")
            if "locked_until" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN locked_until INTEGER NOT NULL DEFAULT 0")
            if "is_approved" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN is_approved INTEGER NOT NULL DEFAULT 1")
            if "is_blocked" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN is_blocked INTEGER NOT NULL DEFAULT 0")
            if "totp_secret" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''")
            if "totp_enabled" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")
            if "last_seen_at" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN last_seen_at TEXT")
            if "allow_public_scan" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN allow_public_scan INTEGER NOT NULL DEFAULT 1")
            if "max_ports_limit" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN max_ports_limit INTEGER NOT NULL DEFAULT 0")
            if "daily_scan_limit" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN daily_scan_limit INTEGER NOT NULL DEFAULT 0")
            if "mobile_no" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN mobile_no TEXT NOT NULL DEFAULT ''")
            if "last_ip" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN last_ip TEXT NOT NULL DEFAULT ''")

            conn.executemany(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO NOTHING",
                [(key, json.dumps(val)) for key, val in DEFAULT_SETTINGS.items()],
            )

    @staticmethod
    def _parse_settings_rows(rows, include_secrets: bool = False) -> Dict[str, object]:
        result = dict(DEFAULT_SETTINGS)
        for row in rows:
            try:
                result[row["key"]] = json.loads(row["value"])
            except json.JSONDecodeError:
                result[row["key"]] = row["value"]
        if not include_secrets:
            for secret_key in (
                "auth_passcode_hash",
                "super_admin_hash",
                "super_admin_username",
                "admin_failed_attempts",
                "admin_locked_until",
                "admin_totp_secret",
                "admin_totp_enabled",
            ):
                result.pop(secret_key, None)
        return result

    def get_settings(self, include_secrets: bool = False) -> Dict[str, object]:
        """Return persisted settings merged with defaults (hiding passcode hash by default)."""
        with self._session() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return self._parse_settings_rows(rows, include_secrets=include_secrets)

    def get_auth_status_snapshot(
        self,
        user_id: Optional[int] = None,
        guest_code_id: Optional[int] = None,
    ) -> Dict[str, object]:
        """Fetch settings, user existence, and optional active user/guest in one session."""
        now_ts = int(time.time())
        with self._session() as conn:
            settings = self._parse_settings_rows(
                conn.execute("SELECT key, value FROM settings").fetchall(),
                include_secrets=True,
            )
            has_users = bool(conn.execute("SELECT 1 FROM users LIMIT 1").fetchone())
            user = None
            if has_users and user_id:
                row = conn.execute(
                    """
                    SELECT id, email, mobile_no, first_name, last_name, security_question,
                           is_approved, is_blocked, totp_enabled, last_seen_at,
                           allow_public_scan, max_ports_limit, daily_scan_limit,
                           last_login_at, last_ip, login_count, created_at
                    FROM users WHERE id = ?
                    """,
                    (int(user_id),),
                ).fetchone()
                if row:
                    user = dict(row)
                    user["has_security_question"] = bool(user.get("security_question"))
                    user["is_approved"] = bool(int(user.get("is_approved") if user.get("is_approved") is not None else 1))
                    user["is_blocked"] = bool(int(user.get("is_blocked") or 0))
                    user["totp_enabled"] = bool(int(user.get("totp_enabled") or 0))
                    user["allow_public_scan"] = bool(int(user.get("allow_public_scan") if user.get("allow_public_scan") is not None else 1))
                    user["max_ports_limit"] = int(user.get("max_ports_limit") or 0)
                    user["daily_scan_limit"] = int(user.get("daily_scan_limit") or 0)
                    user["is_online"] = self._is_online(user.get("last_seen_at"))
            guest_active = False
            if guest_code_id:
                g_row = conn.execute(
                    "SELECT active, expires_at FROM guest_codes WHERE id = ?",
                    (int(guest_code_id),),
                ).fetchone()
                guest_active = bool(g_row and int(g_row["active"] or 0) == 1 and int(g_row["expires_at"] or 0) > now_ts)
        return {
            "settings": settings,
            "has_users": has_users,
            "has_admin": bool(settings.get("super_admin_username")) and bool(settings.get("super_admin_hash")),
            "user": user,
            "guest_active": guest_active,
        }

    def update_settings(self, payload: Dict[str, object]) -> Dict[str, object]:
        """Validate and save user settings."""
        current = self.get_settings(include_secrets=True)

        if "default_timeout" in payload:
            try:
                timeout_val = float(payload["default_timeout"])
            except (TypeError, ValueError) as exc:
                raise ValueError("Default timeout must be a valid number.") from exc
            if timeout_val < MIN_TIMEOUT_SEC or timeout_val > MAX_TIMEOUT_SEC:
                raise ValueError(
                    f"Default timeout must be between {MIN_TIMEOUT_SEC}s and {MAX_TIMEOUT_SEC}s."
                )
            current["default_timeout"] = round(timeout_val, 2)

        if "max_workers" in payload:
            try:
                workers_val = int(payload["max_workers"])
            except (TypeError, ValueError) as exc:
                raise ValueError("Max concurrent connections must be an integer.") from exc
            if workers_val < 1 or workers_val > MAX_WORKERS_LIMIT:
                raise ValueError(
                    f"Max concurrent connections must be between 1 and {MAX_WORKERS_LIMIT}."
                )
            current["max_workers"] = workers_val

        if "default_port_range" in payload:
            port_range = str(payload["default_port_range"]).strip()
            if not port_range:
                raise ValueError("Default port range cannot be empty.")
            current["default_port_range"] = port_range

        if "default_export_format" in payload:
            fmt = str(payload["default_export_format"]).strip().lower()
            if fmt not in ("csv", "txt", "json", "pdf"):
                raise ValueError("Default export format must be csv, txt, json, or pdf.")
            current["default_export_format"] = fmt

        if "restrict_private_only" in payload:
            current["restrict_private_only"] = bool(payload["restrict_private_only"])

        if "webhook_url" in payload:
            url = str(payload["webhook_url"] or "").strip()
            if url and not (url.startswith("http://") or url.startswith("https://")):
                raise ValueError("Webhook URL must start with http:// or https://.")
            current["webhook_url"] = url[:400]

        if "sound_alerts" in payload:
            current["sound_alerts"] = bool(payload["sound_alerts"])

        if "auth_enabled" in payload:
            want_auth = bool(payload["auth_enabled"])
            new_passcode = str(payload.get("passcode", "")).strip()
            if want_auth:
                if new_passcode:
                    if len(new_passcode) < 4:
                        raise ValueError("Passcode must be at least 4 characters.")
                    current["auth_passcode_hash"] = self._hash_passcode(new_passcode)
                elif not current.get("auth_passcode_hash"):
                    raise ValueError("Enter a passcode (at least 4 characters) to enable login lock.")
            elif new_passcode:
                if len(new_passcode) < 4:
                    raise ValueError("Passcode must be at least 4 characters.")
                current["auth_passcode_hash"] = self._hash_passcode(new_passcode)
            current["auth_enabled"] = want_auth

        with self._session() as conn:
            for key, val in current.items():
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, json.dumps(val)),
                )

        for secret_key in (
            "auth_passcode_hash",
            "super_admin_hash",
            "super_admin_username",
            "admin_failed_attempts",
            "admin_locked_until",
            "admin_totp_secret",
            "admin_totp_enabled",
        ):
            current.pop(secret_key, None)
        return current

    @staticmethod
    def _hash_passcode(passcode: str) -> str:
        salt = os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, 120_000)
        return f"{salt.hex()}:{digest.hex()}"

    @staticmethod
    def _verify_hash(secret: str, stored: str) -> bool:
        if ":" not in stored:
            return False
        salt_hex, digest_hex = stored.split(":", 1)
        try:
            salt = bytes.fromhex(salt_hex)
            expected = bytes.fromhex(digest_hex)
        except ValueError:
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", (secret or "").encode("utf-8"), salt, 120_000)
        return hmac.compare_digest(candidate, expected)

    def verify_passcode(self, passcode: str) -> bool:
        """Check whether passcode matches the stored salted PBKDF2 hash."""
        settings = self.get_settings(include_secrets=True)
        return self._verify_hash(passcode, str(settings.get("auth_passcode_hash", "")))

    # User Accounts (Registration & Login)
    def has_users(self) -> bool:
        """Return True if at least one user account exists."""
        with self._session() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"]) > 0

    @staticmethod
    def _normalize_mobile(raw_mobile: str, required: bool = False) -> str:
        cleaned = re.sub(r"[\s\-().]+", "", str(raw_mobile or "").strip())
        if not cleaned:
            if required:
                raise ValueError("Please enter a valid mobile number (10–15 digits).")
            return ""
        if not re.match(r"^\+?\d{10,15}$", cleaned):
            raise ValueError("Mobile number must contain 10 to 15 digits (e.g. +91 9876543210 or 9876543210).")
        return cleaned

    def create_user(
        self,
        email: str,
        first_name: str,
        last_name: str,
        password: str,
        security_question: str = "",
        security_answer: str = "",
        mobile_no: str = "",
        last_ip: str = "",
    ) -> Dict[str, object]:
        """Validate and create a new user account with salted PBKDF2 password hash."""
        clean_email = (email or "").strip().lower()
        clean_mobile = self._normalize_mobile(mobile_no, required=False)
        clean_first = (first_name or "").strip()
        clean_last = (last_name or "").strip()
        raw_pw = password or ""
        clean_question = (security_question or "").strip()[:160]
        clean_answer = (security_answer or "").strip().lower()

        if not clean_email or not EMAIL_RE.match(clean_email):
            raise ValueError("Please enter a valid email address.")
        if not clean_first or not clean_last:
            raise ValueError("First name and last name are required.")
        if len(raw_pw) < 6:
            raise ValueError("Password must be at least 6 characters long.")
        if bool(clean_question) != bool(clean_answer):
            raise ValueError("Please provide both a security question and an answer.")
        if clean_answer and len(clean_answer) < 2:
            raise ValueError("Security answer must be at least 2 characters long.")

        pw_hash = self._hash_passcode(raw_pw)
        ans_hash = self._hash_passcode(clean_answer) if clean_answer else ""
        require_approval = bool(self.get_settings().get("require_admin_approval", False))
        approved_val = 0 if require_approval else 1
        now = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            if self.is_super_admin_username(clean_email):
                raise ValueError("This email address is reserved.")
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if existing is not None:
                raise ValueError("An account with this email already exists.")
            if clean_mobile:
                existing_mob = conn.execute(
                    "SELECT id FROM users WHERE mobile_no = ?",
                    (clean_mobile,),
                ).fetchone()
                if existing_mob is not None:
                    raise ValueError("An account with this mobile number already exists.")
            cur = conn.execute(
                """
                INSERT INTO users (
                    email, mobile_no, first_name, last_name, password_hash,
                    security_question, security_answer_hash, is_approved, last_ip, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_email,
                    clean_mobile,
                    clean_first[:60],
                    clean_last[:60],
                    pw_hash,
                    clean_question,
                    ans_hash,
                    approved_val,
                    str(last_ip or "")[:64],
                    now,
                ),
            )
            user_id = int(cur.lastrowid)
        return self.get_user(user_id)

    def authenticate_user(self, email_or_mobile: str, password: str, visitor_ip: str = "") -> Optional[Dict[str, object]]:
        """Verify email or mobile number and password with brute-force lockout, returning safe user dict on match."""
        raw_ident = (email_or_mobile or "").strip()
        if not raw_ident or not password:
            return None
        clean_email = raw_ident.lower()
        mob_candidate = ""
        if "@" not in raw_ident:
            stripped_mob = re.sub(r"[\s\-().]+", "", raw_ident)
            if re.match(r"^\+?\d{10,15}$", stripped_mob):
                mob_candidate = stripped_mob
        lock_error: Optional[AccountLockedError] = None
        now_ts = int(time.time())
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT id, email, mobile_no, first_name, last_name, password_hash,
                       failed_attempts, locked_until, is_approved, is_blocked,
                       totp_enabled, created_at
                FROM users WHERE email = ?
                """,
                (clean_email,),
            ).fetchone()
            if row is None and mob_candidate:
                row = conn.execute(
                    """
                    SELECT id, email, mobile_no, first_name, last_name, password_hash,
                           failed_attempts, locked_until, is_approved, is_blocked,
                           totp_enabled, created_at
                    FROM users WHERE mobile_no = ?
                    """,
                    (mob_candidate,),
                ).fetchone()
                if row is None and not mob_candidate.startswith("+") and len(mob_candidate) == 10:
                    candidates = conn.execute(
                        """
                        SELECT id, email, mobile_no, first_name, last_name, password_hash,
                               failed_attempts, locked_until, is_approved, is_blocked,
                               totp_enabled, created_at
                        FROM users WHERE mobile_no LIKE ?
                        """,
                        (f"%{mob_candidate}",),
                    ).fetchall()
                    matched = [c for c in candidates if str(c["mobile_no"]).endswith(mob_candidate)]
                    if len(matched) == 1:
                        row = matched[0]
            if row is None:
                return None

            locked_until = int(row["locked_until"] or 0)
            if locked_until > now_ts:
                remaining = locked_until - now_ts
                raise AccountLockedError(
                    f"Too many failed login attempts. Try again in {remaining}s.",
                    retry_after=remaining,
                )

            if not self._verify_hash(password, row["password_hash"]):
                attempts = int(row["failed_attempts"] or 0) + 1
                if attempts >= MAX_FAILED_ATTEMPTS:
                    lock_exp = now_ts + LOCKOUT_SECONDS
                    conn.execute(
                        "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                        (lock_exp, row["id"]),
                    )
                    lock_error = AccountLockedError(
                        f"Account temporarily locked after {MAX_FAILED_ATTEMPTS} failed attempts. Try again in {LOCKOUT_SECONDS}s.",
                        retry_after=LOCKOUT_SECONDS,
                    )
                else:
                    conn.execute(
                        "UPDATE users SET failed_attempts = ?, locked_until = 0 WHERE id = ?",
                        (attempts, row["id"]),
                    )
                    return None
            else:
                if int(row["is_blocked"] or 0) == 1:
                    raise PermissionError("Your account has been suspended by the Super Admin.")
                if (1 if row["is_approved"] is None else int(row["is_approved"])) == 0:
                    raise PermissionError("Your account is pending Super Admin approval.")
                # If 2FA is enabled, wait until TOTP verification before counting login
                if not int(row["totp_enabled"] or 0):
                    now_iso = datetime.now(timezone.utc).isoformat()
                    clean_ip = str(visitor_ip or "")[:64]
                    if clean_ip:
                        conn.execute(
                            """
                            UPDATE users
                            SET last_login_at = ?, last_seen_at = ?, last_ip = ?,
                                login_count = login_count + 1, failed_attempts = 0, locked_until = 0
                            WHERE id = ?
                            """,
                            (now_iso, now_iso, clean_ip, row["id"]),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE users
                            SET last_login_at = ?, last_seen_at = ?, login_count = login_count + 1,
                                failed_attempts = 0, locked_until = 0
                            WHERE id = ?
                            """,
                            (now_iso, now_iso, row["id"]),
                        )
        if lock_error is not None:
            raise lock_error
        return self.get_user(row["id"])

    def complete_user_2fa_login(self, user_id: int, visitor_ip: str = "") -> Optional[Dict[str, object]]:
        """Record successful login timestamps after 2FA code verification."""
        now_iso = datetime.now(timezone.utc).isoformat()
        clean_ip = str(visitor_ip or "")[:64]
        with self._session() as conn:
            if clean_ip:
                conn.execute(
                    """
                    UPDATE users
                    SET last_login_at = ?, last_seen_at = ?, last_ip = ?,
                        login_count = login_count + 1, failed_attempts = 0, locked_until = 0
                    WHERE id = ?
                    """,
                    (now_iso, now_iso, clean_ip, int(user_id)),
                )
            else:
                conn.execute(
                    """
                    UPDATE users
                    SET last_login_at = ?, last_seen_at = ?, login_count = login_count + 1,
                        failed_attempts = 0, locked_until = 0
                    WHERE id = ?
                    """,
                    (now_iso, now_iso, int(user_id)),
                )
        return self.get_user(user_id)

    def touch_user_seen(self, user_id: int, visitor_ip: str = "") -> None:
        """Update last_seen_at timestamp (and optional IP) for live online status."""
        now_iso = datetime.now(timezone.utc).isoformat()
        clean_ip = str(visitor_ip or "")[:64]
        with self._session() as conn:
            if clean_ip:
                conn.execute(
                    "UPDATE users SET last_seen_at = ?, last_ip = ? WHERE id = ?",
                    (now_iso, clean_ip, int(user_id)),
                )
            else:
                conn.execute("UPDATE users SET last_seen_at = ? WHERE id = ?", (now_iso, int(user_id)))

    @staticmethod
    def _is_online(last_seen_at: Optional[str]) -> bool:
        if not last_seen_at:
            return False
        try:
            dt = datetime.fromisoformat(str(last_seen_at))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return (datetime.now(timezone.utc) - dt).total_seconds() <= 120
        except ValueError:
            return False

    def get_user(self, user_id: Optional[int]) -> Optional[Dict[str, object]]:
        """Return safe user profile dict by ID without password, TOTP secret, or answer hashes."""
        if not user_id:
            return None
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT id, email, mobile_no, first_name, last_name, security_question,
                       is_approved, is_blocked, totp_enabled, last_seen_at,
                       allow_public_scan, max_ports_limit, daily_scan_limit,
                       last_login_at, last_ip, login_count, created_at
                FROM users WHERE id = ?
                """,
                (int(user_id),),
            ).fetchone()
            if not row:
                return None
            data = dict(row)
            data["has_security_question"] = bool(data.get("security_question"))
            data["is_approved"] = bool(int(data.get("is_approved") if data.get("is_approved") is not None else 1))
            data["is_blocked"] = bool(int(data.get("is_blocked") or 0))
            data["totp_enabled"] = bool(int(data.get("totp_enabled") or 0))
            data["allow_public_scan"] = bool(int(data.get("allow_public_scan") if data.get("allow_public_scan") is not None else 1))
            data["max_ports_limit"] = int(data.get("max_ports_limit") or 0)
            data["daily_scan_limit"] = int(data.get("daily_scan_limit") or 0)
            data["is_online"] = self._is_online(data.get("last_seen_at"))
            return data

    def get_user_security_question(self, email: str) -> Optional[Dict[str, object]]:
        """Look up a registered user's configured security question by email."""
        clean_email = (email or "").strip().lower()
        if not clean_email:
            return None
        with self._session() as conn:
            row = conn.execute(
                "SELECT email, security_question, security_answer_hash FROM users WHERE email = ?",
                (clean_email,),
            ).fetchone()
        if row is None:
            return None
        question = str(row["security_question"] or "")
        return {
            "email": row["email"],
            "has_question": bool(question and row["security_answer_hash"]),
            "security_question": question,
        }

    def reset_password_with_security_answer(
        self,
        email: str,
        security_answer: str,
        new_password: str,
    ) -> Dict[str, object]:
        """Reset a user's password after verifying their security question answer."""
        clean_email = (email or "").strip().lower()
        clean_answer = (security_answer or "").strip().lower()
        raw_pw = new_password or ""
        if len(raw_pw) < 6:
            raise ValueError("New password must be at least 6 characters long.")
        with self._session() as conn:
            row = conn.execute(
                "SELECT id, security_question, security_answer_hash FROM users WHERE email = ?",
                (clean_email,),
            ).fetchone()
            if row is None or not row["security_answer_hash"]:
                raise ValueError("Password recovery is not configured for this email. Contact Super Admin.")
            if not self._verify_hash(clean_answer, row["security_answer_hash"]):
                raise ValueError("Security answer does not match our records.")
            pw_hash = self._hash_passcode(raw_pw)
            conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (pw_hash, row["id"]),
            )
            user_id = int(row["id"])
        return self.get_user(user_id)

    def update_user_profile(
        self,
        user_id: int,
        first_name: str,
        last_name: str,
        security_question: Optional[str] = None,
        security_answer: Optional[str] = None,
        mobile_no: Optional[str] = None,
    ) -> Optional[Dict[str, object]]:
        """Update a logged-in user's name, optional mobile number, and security question/answer."""
        clean_first = (first_name or "").strip()[:60]
        clean_last = (last_name or "").strip()[:60]
        if not clean_first or not clean_last:
            raise ValueError("First name and last name are required.")

        clean_mobile = self._normalize_mobile(mobile_no, required=False) if mobile_no is not None else None
        q_clean = (security_question or "").strip()[:160]
        a_clean = (security_answer or "").strip().lower()
        if a_clean and len(a_clean) < 2:
            raise ValueError("Security answer must be at least 2 characters long.")
        if a_clean and not q_clean:
            raise ValueError("Please select or enter a security question.")

        with self._session() as conn:
            if clean_mobile:
                conflict = conn.execute(
                    "SELECT id FROM users WHERE mobile_no = ? AND id != ?",
                    (clean_mobile, int(user_id)),
                ).fetchone()
                if conflict is not None:
                    raise ValueError("Another account is already registered with this mobile number.")

            fields = ["first_name = ?", "last_name = ?"]
            vals: List[object] = [clean_first, clean_last]
            if clean_mobile is not None:
                fields.append("mobile_no = ?")
                vals.append(clean_mobile)
            if q_clean and a_clean:
                fields.extend(["security_question = ?", "security_answer_hash = ?"])
                vals.extend([q_clean, self._hash_passcode(a_clean)])
            vals.append(int(user_id))
            cur = conn.execute(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", tuple(vals))
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    def change_user_password(
        self,
        user_id: int,
        current_password: str,
        new_password: str,
    ) -> Dict[str, object]:
        """Verify current password and set a new password for the logged-in user."""
        if len(new_password or "") < 6:
            raise ValueError("New password must be at least 6 characters long.")
        with self._session() as conn:
            row = conn.execute(
                "SELECT id, password_hash FROM users WHERE id = ?",
                (int(user_id),),
            ).fetchone()
            if row is None:
                raise ValueError("User account not found.")
            if not self._verify_hash(current_password or "", row["password_hash"]):
                raise PermissionError("Current password is incorrect.")
            new_hash = self._hash_passcode(new_password)
            conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (new_hash, int(user_id)),
            )
        return self.get_user(user_id)

    def admin_reset_user_password(self, user_id: int, new_password: str) -> Optional[Dict[str, object]]:
        """Allow Super Admin to reset a user's password and clear any brute-force lockout."""
        if len(new_password or "") < 6:
            raise ValueError("New password must be at least 6 characters long.")
        new_hash = self._hash_passcode(new_password)
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (new_hash, int(user_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    # Super Admin Credentials & Visitor / User Tracking
    def is_super_admin_username(self, username: str) -> bool:
        """Return True when username matches the configured Super Admin username."""
        s = self.get_settings(include_secrets=True)
        stored_user = str(s.get("super_admin_username") or "")
        if not stored_user:
            return False
        return hmac.compare_digest((username or "").strip().lower(), stored_user.lower())

    def has_super_admin(self) -> bool:
        """Return True if a Super Admin username and password hash are configured."""
        s = self.get_settings(include_secrets=True)
        return bool(s.get("super_admin_username")) and bool(s.get("super_admin_hash"))

    def _store_super_admin(self, username: str, pw_hash: str) -> str:
        with self._session() as conn:
            for k, v in (
                ("super_admin_username", username),
                ("super_admin_hash", pw_hash),
                ("admin_failed_attempts", 0),
                ("admin_locked_until", 0),
            ):
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (k, json.dumps(v)),
                )
        return username

    def setup_super_admin(self, username: str, password: str, allow_overwrite: bool = False) -> str:
        """Configure or update the owner-only Super Admin credentials."""
        clean_user = (username or "").strip()
        raw_pw = password or ""
        if len(clean_user) < 3 or len(clean_user) > 40 or " " in clean_user:
            raise ValueError("Super Admin username must be 3–40 characters with no spaces.")
        if len(raw_pw) < 6:
            raise ValueError("Super Admin password must be at least 6 characters.")
        if self.has_super_admin() and not allow_overwrite:
            raise PermissionError("Super Admin is already configured.")
        return self._store_super_admin(clean_user, self._hash_passcode(raw_pw))

    def seed_super_admin_hash(self, username: str, password_hash: str) -> Optional[str]:
        """Seed pre-hashed Super Admin credentials when none are configured yet."""
        clean_user = (username or "").strip()
        clean_hash = (password_hash or "").strip()
        if not clean_user or ":" not in clean_hash or self.has_super_admin():
            return None
        return self._store_super_admin(clean_user, clean_hash)

    def _set_setting_pair(self, key: str, value: object) -> None:
        with self._session() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )

    def authenticate_super_admin(
        self,
        username: str,
        password: str,
        enforce_lockout: bool = False,
    ) -> Optional[str]:
        """Verify Super Admin username and password with optional brute-force lockout."""
        s = self.get_settings(include_secrets=True)
        stored_user = str(s.get("super_admin_username") or "")
        stored_hash = str(s.get("super_admin_hash") or "")
        if not stored_user or not stored_hash:
            return None

        now_ts = int(time.time())
        if enforce_lockout:
            locked_until = int(s.get("admin_locked_until") or 0)
            if locked_until > now_ts:
                remaining = locked_until - now_ts
                raise AccountLockedError(
                    f"Super Admin login temporarily locked. Try again in {remaining}s.",
                    retry_after=remaining,
                )

        user_ok = hmac.compare_digest((username or "").strip().lower(), stored_user.lower())
        pw_ok = self._verify_hash(password or "", stored_hash)
        if user_ok and pw_ok:
            if enforce_lockout and (
                int(s.get("admin_failed_attempts") or 0) != 0
                or int(s.get("admin_locked_until") or 0) != 0
            ):
                self._set_setting_pair("admin_failed_attempts", 0)
                self._set_setting_pair("admin_locked_until", 0)
            return stored_user

        if enforce_lockout:
            attempts = int(s.get("admin_failed_attempts") or 0) + 1
            if attempts >= MAX_FAILED_ATTEMPTS:
                self._set_setting_pair("admin_failed_attempts", 0)
                self._set_setting_pair("admin_locked_until", now_ts + LOCKOUT_SECONDS)
                raise AccountLockedError(
                    f"Super Admin locked after {MAX_FAILED_ATTEMPTS} failed attempts. Try again in {LOCKOUT_SECONDS}s.",
                    retry_after=LOCKOUT_SECONDS,
                )
            self._set_setting_pair("admin_failed_attempts", attempts)
            self._set_setting_pair("admin_locked_until", 0)
        return None

    def record_visit(
        self,
        event: str,
        visitor_ip: str,
        user_email: str = "",
        user_agent: str = "",
        details: str = "",
    ) -> None:
        """Record a page visit, registration, login, or admin access event."""
        now = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            conn.execute(
                """
                INSERT INTO visit_logs (event, visitor_ip, user_email, user_agent, details, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(event)[:40],
                    str(visitor_ip or "unknown")[:64],
                    str(user_email or "")[:120],
                    str(user_agent or "")[:200],
                    str(details or "")[:240],
                    now,
                ),
            )

    def get_admin_overview(self) -> Dict[str, object]:
        """Return KPI totals, registered users (without hashes), and recent visitor logs."""
        now_ts = int(time.time())
        with self._session() as conn:
            users = []
            for r in conn.execute(
                """
                SELECT u.id, u.email, u.mobile_no, u.first_name, u.last_name, u.security_question,
                       u.locked_until, u.is_approved, u.is_blocked, u.totp_enabled, u.last_seen_at,
                       u.allow_public_scan, u.max_ports_limit, u.daily_scan_limit,
                       u.last_login_at, u.login_count, u.created_at,
                       COALESCE(
                           NULLIF(u.last_ip, ''),
                           (SELECT v.visitor_ip FROM visit_logs v WHERE v.user_email = u.email ORDER BY v.id DESC LIMIT 1),
                           ''
                       ) AS last_ip,
                       (SELECT COUNT(*) FROM scans s WHERE s.user_id = u.id) AS scan_count,
                       (SELECT s.target_ip FROM scans s WHERE s.user_id = u.id ORDER BY s.id DESC LIMIT 1) AS last_scan_target
                FROM users u ORDER BY u.id DESC
                """
            ).fetchall():
                u = dict(r)
                u["has_security_question"] = bool(u.get("security_question"))
                u["is_locked"] = int(u.get("locked_until") or 0) > now_ts
                u["is_approved"] = bool(int(u.get("is_approved") if u.get("is_approved") is not None else 1))
                u["is_blocked"] = bool(int(u.get("is_blocked") or 0))
                u["totp_enabled"] = bool(int(u.get("totp_enabled") or 0))
                u["allow_public_scan"] = bool(int(u.get("allow_public_scan") if u.get("allow_public_scan") is not None else 1))
                u["max_ports_limit"] = int(u.get("max_ports_limit") or 0)
                u["daily_scan_limit"] = int(u.get("daily_scan_limit") or 0)
                u["is_online"] = self._is_online(u.get("last_seen_at"))
                users.append(u)
            visits = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, event, visitor_ip, user_email, user_agent, details, created_at "
                    "FROM visit_logs ORDER BY id DESC LIMIT 150"
                ).fetchall()
            ]
            counts_row = conn.execute(
                """
                SELECT
                    (SELECT COUNT(*) FROM visit_logs WHERE event = 'PAGE_VISIT') AS total_visits,
                    (SELECT COUNT(*) FROM visit_logs WHERE event = 'USER_LOGIN') AS total_logins,
                    (SELECT COUNT(*) FROM scans) AS total_scans,
                    (SELECT COUNT(DISTINCT visitor_ip || '|' || user_agent) FROM visit_logs) AS unique_ips
                """
            ).fetchone()
            total_visits = int(counts_row["total_visits"] or 0)
            total_logins = int(counts_row["total_logins"] or 0)
            total_scans = int(counts_row["total_scans"] or 0)
            unique_ips = int(counts_row["unique_ips"] or 0)

            visitors_summary = []
            for r in conn.execute(
                """
                SELECT
                    visitor_ip,
                    user_email,
                    user_agent,
                    COUNT(*) AS visit_count,
                    MIN(created_at) AS first_seen,
                    MAX(created_at) AS last_seen,
                    (
                        SELECT v2.event
                        FROM visit_logs v2
                        WHERE v2.visitor_ip = visit_logs.visitor_ip
                          AND v2.user_email = visit_logs.user_email
                          AND v2.user_agent = visit_logs.user_agent
                        ORDER BY v2.id DESC
                        LIMIT 1
                    ) AS last_event
                FROM visit_logs
                GROUP BY visitor_ip, user_email, user_agent
                ORDER BY MAX(id) DESC
                LIMIT 100
                """
            ).fetchall():
                visitors_summary.append(dict(r))

            user_scans = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT s.id, s.user_id, s.target_ip, s.hostname, s.port_spec,
                           s.protocol, s.open_count, s.status, s.duration_sec, s.created_at,
                           COALESCE(u.email, 'Owner / Super Admin') AS user_email,
                           COALESCE(u.first_name || ' ' || u.last_name, 'Super Admin') AS user_name
                    FROM scans s
                    LEFT JOIN users u ON u.id = s.user_id
                    ORDER BY s.id DESC
                    LIMIT 60
                    """
                ).fetchall()
            ]

            # 7-day analytics breakdown (UTC YYYY-MM-DD)
            today_utc = datetime.now(timezone.utc).date()
            day_keys = [(today_utc - timedelta(days=i)).isoformat() for i in range(6, -1, -1)]
            day_map = {d: {"date": d, "visits": 0, "logins": 0, "scans": 0, "alerts": 0} for d in day_keys}
            since_iso = day_keys[0]
            for r in conn.execute(
                "SELECT substr(created_at, 1, 10) AS d, event, COUNT(*) AS c "
                "FROM visit_logs WHERE substr(created_at, 1, 10) >= ? GROUP BY d, event",
                (since_iso,),
            ).fetchall():
                d = r["d"]
                if d not in day_map:
                    continue
                ev = str(r["event"] or "")
                cnt = int(r["c"])
                if ev == "PAGE_VISIT":
                    day_map[d]["visits"] += cnt
                elif ev in ("USER_LOGIN", "GUEST_LOGIN"):
                    day_map[d]["logins"] += cnt
                elif "FAILED" in ev or "LOCKED" in ev or ev == "IP_BLOCKED":
                    day_map[d]["alerts"] += cnt
            for r in conn.execute(
                "SELECT substr(created_at, 1, 10) AS d, COUNT(*) AS c "
                "FROM scans WHERE substr(created_at, 1, 10) >= ? GROUP BY d",
                (since_iso,),
            ).fetchall():
                d = r["d"]
                if d in day_map:
                    day_map[d]["scans"] += int(r["c"])

            ip_rules = self._ip_rules_from_conn(conn)
            guest_codes = self._guest_codes_from_conn(conn, now_ts)
            guest_requests = self._guest_requests_from_conn(conn)
            settings = self._parse_settings_rows(
                conn.execute("SELECT key, value FROM settings").fetchall(),
                include_secrets=True,
            )

        online_users = sum(1 for u in users if u.get("is_online"))

        return {
            "summary": {
                "total_users": len(users),
                "online_users": online_users,
                "pending_users": sum(1 for u in users if not u.get("is_approved")),
                "pending_guest_requests": sum(1 for r in guest_requests if r.get("status") == "pending"),
                "unique_visitors": unique_ips,
                "total_visits": total_visits,
                "total_logins": total_logins,
                "total_scans": total_scans,
            },
            "users": users,
            "visitors_summary": visitors_summary,
            "visits": visits,
            "user_scans": user_scans,
            "ip_rules": ip_rules,
            "guest_codes": guest_codes,
            "guest_requests": guest_requests,
            "daily_stats": [day_map[d] for d in day_keys],
            "policy": {
                "require_admin_approval": bool(settings.get("require_admin_approval", False)),
                "maintenance_mode": bool(settings.get("maintenance_mode", False)),
                "maintenance_message": str(settings.get("maintenance_message", "")),
                "admin_totp_enabled": bool(settings.get("admin_totp_enabled", False)) and bool(settings.get("admin_totp_secret")),
            },
        }

    # User Moderation, Quotas, 2FA, IP Rules, and Temporary Guest Codes
    def set_user_approval(self, user_id: int, approved: bool) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE users SET is_approved = ? WHERE id = ?",
                (1 if approved else 0, int(user_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    def set_user_blocked(self, user_id: int, blocked: bool) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE users SET is_blocked = ? WHERE id = ?",
                (1 if blocked else 0, int(user_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    def unlock_user(self, user_id: int) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
                (int(user_id),),
            )
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    def update_user_policy(
        self,
        user_id: int,
        allow_public_scan: bool,
        max_ports_limit: int,
        daily_scan_limit: int,
    ) -> Optional[Dict[str, object]]:
        max_ports = max(0, min(65535, int(max_ports_limit or 0)))
        daily_limit = max(0, min(10000, int(daily_scan_limit or 0)))
        with self._session() as conn:
            cur = conn.execute(
                """
                UPDATE users
                SET allow_public_scan = ?, max_ports_limit = ?, daily_scan_limit = ?
                WHERE id = ?
                """,
                (1 if allow_public_scan else 0, max_ports, daily_limit, int(user_id)),
            )
            if cur.rowcount == 0:
                return None
        return self.get_user(user_id)

    def get_user_daily_scan_count(self, user_id: int) -> int:
        today_prefix = datetime.now(timezone.utc).date().isoformat()
        with self._session() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM scans WHERE user_id = ? AND substr(created_at, 1, 10) = ?",
                (int(user_id), today_prefix),
            ).fetchone()
            return int(row["c"])

    def update_admin_policy(self, payload: Dict[str, object]) -> Dict[str, object]:
        """Update global approval mode and maintenance mode settings."""
        cur = self.get_settings(include_secrets=True)
        if "require_admin_approval" in payload:
            self._set_setting_pair("require_admin_approval", bool(payload["require_admin_approval"]))
        if "maintenance_mode" in payload:
            self._set_setting_pair("maintenance_mode", bool(payload["maintenance_mode"]))
        if "maintenance_message" in payload:
            msg = str(payload["maintenance_message"] or "").strip()[:240]
            if not msg:
                msg = "NetGuard is currently under scheduled maintenance. Please check back shortly."
            self._set_setting_pair("maintenance_message", msg)
        updated = self.get_settings(include_secrets=False)
        return {
            "require_admin_approval": bool(updated.get("require_admin_approval", False)),
            "maintenance_mode": bool(updated.get("maintenance_mode", False)),
            "maintenance_message": str(updated.get("maintenance_message", "")),
            "admin_totp_enabled": self.is_admin_2fa_enabled(),
        }

    # 2FA (TOTP) for Users & Super Admin
    def begin_user_2fa(self, user_id: int) -> Optional[Dict[str, str]]:
        user = self.get_user(user_id)
        if not user:
            return None
        secret = generate_totp_secret()
        with self._session() as conn:
            conn.execute(
                "UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?",
                (secret, int(user_id)),
            )
        return {
            "secret": secret,
            "otpauth_uri": build_otpauth_uri(str(user["email"]), secret, issuer="NetGuard"),
        }

    def confirm_user_2fa(self, user_id: int, otp_code: str) -> bool:
        with self._session() as conn:
            row = conn.execute("SELECT totp_secret FROM users WHERE id = ?", (int(user_id),)).fetchone()
            if not row or not row["totp_secret"]:
                return False
            if not verify_totp(str(row["totp_secret"]), otp_code):
                return False
            conn.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (int(user_id),))
            return True

    def disable_user_2fa(self, user_id: int, current_password: str) -> bool:
        with self._session() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (int(user_id),)).fetchone()
            if not row:
                return False
            if not self._verify_hash(current_password or "", row["password_hash"]):
                raise PermissionError("Current password is incorrect.")
            conn.execute("UPDATE users SET totp_secret = '', totp_enabled = 0 WHERE id = ?", (int(user_id),))
            return True

    def verify_user_totp(self, user_id: int, otp_code: str) -> bool:
        with self._session() as conn:
            row = conn.execute(
                "SELECT totp_secret, totp_enabled FROM users WHERE id = ?",
                (int(user_id),),
            ).fetchone()
        if not row or not int(row["totp_enabled"] or 0):
            return False
        return verify_totp(str(row["totp_secret"] or ""), otp_code)

    def is_admin_2fa_enabled(self) -> bool:
        s = self.get_settings(include_secrets=True)
        return bool(s.get("admin_totp_enabled", False)) and bool(s.get("admin_totp_secret"))

    def begin_admin_2fa(self) -> Dict[str, str]:
        s = self.get_settings(include_secrets=True)
        admin_user = str(s.get("super_admin_username") or "SuperAdmin")
        secret = generate_totp_secret()
        self._set_setting_pair("admin_totp_secret", secret)
        self._set_setting_pair("admin_totp_enabled", False)
        return {
            "secret": secret,
            "otpauth_uri": build_otpauth_uri(f"Admin:{admin_user}", secret, issuer="NetGuard"),
        }

    def confirm_admin_2fa(self, otp_code: str) -> bool:
        s = self.get_settings(include_secrets=True)
        secret = str(s.get("admin_totp_secret") or "")
        if not secret or not verify_totp(secret, otp_code):
            return False
        self._set_setting_pair("admin_totp_enabled", True)
        return True

    def disable_admin_2fa(self, current_password: str) -> bool:
        s = self.get_settings(include_secrets=True)
        admin_user = str(s.get("super_admin_username") or "")
        if self.authenticate_super_admin(admin_user, current_password) is None:
            raise PermissionError("Current Super Admin password is incorrect.")
        self._set_setting_pair("admin_totp_secret", "")
        self._set_setting_pair("admin_totp_enabled", False)
        return True

    def verify_admin_totp(self, otp_code: str) -> bool:
        s = self.get_settings(include_secrets=True)
        if not bool(s.get("admin_totp_enabled", False)):
            return False
        return verify_totp(str(s.get("admin_totp_secret") or ""), otp_code)

    @staticmethod
    def _ip_rules_from_conn(conn) -> List[Dict[str, object]]:
        return [
            dict(r)
            for r in conn.execute(
                "SELECT id, ip_pattern, rule_type, note, created_at FROM ip_rules ORDER BY id DESC"
            ).fetchall()
        ]

    # IP Whitelist / Blacklist Rules
    def list_ip_rules(self) -> List[Dict[str, object]]:
        with self._session() as conn:
            return self._ip_rules_from_conn(conn)

    def add_ip_rule(self, ip_pattern: str, rule_type: str, note: str = "") -> Dict[str, object]:
        pattern = (ip_pattern or "").strip()
        rtype = (rule_type or "").strip().lower()
        if rtype not in ("block", "allow"):
            raise ValueError("Rule type must be 'block' or 'allow'.")
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            normalized = str(net.network_address) if net.prefixlen == 32 and "/" not in pattern else str(net)
        except ValueError as exc:
            raise ValueError("Enter a valid IPv4 address or CIDR range (e.g. 192.168.1.50 or 192.168.1.0/24).") from exc

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            cur = conn.execute(
                "INSERT INTO ip_rules (ip_pattern, rule_type, note, created_at) VALUES (?, ?, ?, ?)",
                (normalized, rtype, str(note or "").strip()[:120], now_iso),
            )
            rid = int(cur.lastrowid)
            row = conn.execute("SELECT id, ip_pattern, rule_type, note, created_at FROM ip_rules WHERE id = ?", (rid,)).fetchone()
            return dict(row)

    def delete_ip_rule(self, rule_id: int) -> bool:
        with self._session() as conn:
            cur = conn.execute("DELETE FROM ip_rules WHERE id = ?", (int(rule_id),))
            return cur.rowcount > 0

    def check_ip_access(self, visitor_ip: str) -> Optional[str]:
        """Return denial reason if visitor_ip is blocked or missing from non-empty allowlist."""
        rules = self.list_ip_rules()
        if not rules:
            return None
        try:
            addr = ipaddress.ip_address((visitor_ip or "").strip())
        except ValueError:
            return None

        allow_rules = [r for r in rules if r["rule_type"] == "allow"]
        block_rules = [r for r in rules if r["rule_type"] == "block"]

        for r in block_rules:
            try:
                if addr in ipaddress.ip_network(str(r["ip_pattern"]), strict=False):
                    return f"Access denied: IP {visitor_ip} is blocked by administrator."
            except ValueError:
                continue

        if allow_rules:
            allowed = False
            for r in allow_rules:
                try:
                    if addr in ipaddress.ip_network(str(r["ip_pattern"]), strict=False):
                        allowed = True
                        break
                except ValueError:
                    continue
            if not allowed:
                return f"Access denied: IP {visitor_ip} is not in the administrator allowlist."
        return None

    @staticmethod
    def _guest_codes_from_conn(conn, now_ts: Optional[int] = None) -> List[Dict[str, object]]:
        ts = now_ts if now_ts is not None else int(time.time())
        out = []
        for r in conn.execute(
            "SELECT id, code_label, max_uses, used_count, expires_at, active, created_at "
            "FROM guest_codes ORDER BY id DESC LIMIT 50"
        ).fetchall():
            item = dict(r)
            item["active"] = bool(int(item.get("active") or 0))
            item["is_expired"] = int(item.get("expires_at") or 0) <= ts
            item["expires_iso"] = datetime.fromtimestamp(int(item["expires_at"]), tz=timezone.utc).isoformat()
            out.append(item)
        return out

    # Temporary Guest Access Codes
    def list_guest_codes(self) -> List[Dict[str, object]]:
        with self._session() as conn:
            return self._guest_codes_from_conn(conn)

    def create_guest_code(self, label: str, minutes_valid: int = 60, max_uses: int = 5) -> Dict[str, object]:
        clean_label = (label or "").strip()[:60] or "Temporary Guest"
        mins = max(1, min(10080, int(minutes_valid or 60)))
        uses = max(1, min(1000, int(max_uses or 5)))
        alphabet = string.ascii_uppercase + string.digits
        pin = "NG-" + "".join(secrets.choice(alphabet) for _ in range(6))
        code_hash = self._hash_passcode(pin)
        now_ts = int(time.time())
        exp_ts = now_ts + (mins * 60)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO guest_codes (code_label, code_hash, max_uses, used_count, expires_at, active, created_at)
                VALUES (?, ?, ?, 0, ?, 1, ?)
                """,
                (clean_label, code_hash, uses, exp_ts, now_iso),
            )
            cid = int(cur.lastrowid)
        rec = next((c for c in self.list_guest_codes() if c["id"] == cid), None)
        return {"pin": pin, "code": rec}

    @staticmethod
    def _delete_guest_scoped_rows(conn, code_id: Optional[int] = None) -> None:
        if code_id is not None:
            scoped_uid = -int(code_id)
            conn.execute("DELETE FROM schedules WHERE user_id = ?", (scoped_uid,))
            conn.execute("DELETE FROM activity_logs WHERE user_id = ?", (scoped_uid,))
            conn.execute("DELETE FROM scans WHERE user_id = ?", (scoped_uid,))
        else:
            conn.execute("DELETE FROM schedules WHERE user_id < 0")
            conn.execute("DELETE FROM activity_logs WHERE user_id < 0")
            conn.execute("DELETE FROM scans WHERE user_id < 0")

    def delete_guest_code(self, code_id: int) -> bool:
        with self._session() as conn:
            self._delete_guest_scoped_rows(conn, code_id=int(code_id))
            cur = conn.execute("DELETE FROM guest_codes WHERE id = ?", (int(code_id),))
            return cur.rowcount > 0

    def clear_guest_codes(self) -> int:
        with self._session() as conn:
            self._delete_guest_scoped_rows(conn, code_id=None)
            cur = conn.execute("DELETE FROM guest_codes")
            return cur.rowcount

    def verify_guest_code(self, pin: str) -> Optional[Dict[str, object]]:
        clean_pin = (pin or "").strip().upper()
        if not clean_pin:
            return None
        now_ts = int(time.time())
        with self._session() as conn:
            rows = conn.execute(
                "SELECT id, code_label, code_hash, max_uses, used_count, expires_at, active "
                "FROM guest_codes WHERE active = 1 AND expires_at > ? ORDER BY id DESC",
                (now_ts,),
            ).fetchall()
            for r in rows:
                if int(r["used_count"]) >= int(r["max_uses"]):
                    continue
                if self._verify_hash(clean_pin, str(r["code_hash"])):
                    conn.execute(
                        "UPDATE guest_codes SET used_count = used_count + 1 WHERE id = ?",
                        (r["id"],),
                    )
                    return {
                        "id": int(r["id"]),
                        "code_label": str(r["code_label"]),
                        "expires_at": int(r["expires_at"]),
                    }
        return None

    def is_guest_code_valid(self, code_id: int) -> bool:
        now_ts = int(time.time())
        with self._session() as conn:
            row = conn.execute(
                "SELECT active, expires_at FROM guest_codes WHERE id = ?",
                (int(code_id),),
            ).fetchone()
            return bool(row and int(row["active"] or 0) == 1 and int(row["expires_at"] or 0) > now_ts)

    def create_guest_request(
        self,
        guest_name: str,
        guest_email: str = "",
        reason: str = "",
        visitor_ip: str = "",
    ) -> Dict[str, object]:
        clean_name = (guest_name or "").strip()[:60]
        if not clean_name:
            raise ValueError("Enter your name to request a Guest PIN.")
        clean_email = (guest_email or "").strip().lower()[:120]
        clean_reason = (reason or "").strip()[:200]
        clean_ip = (visitor_ip or "unknown").strip()[:64]
        token = secrets.token_urlsafe(18)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO guest_requests (
                    request_token, guest_name, guest_email, reason, visitor_ip, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, 'pending', ?)
                """,
                (token, clean_name, clean_email, clean_reason, clean_ip, now_iso),
            )
            rid = int(cur.lastrowid)
        return {
            "id": rid,
            "request_token": token,
            "guest_name": clean_name,
            "guest_email": clean_email,
            "reason": clean_reason,
            "visitor_ip": clean_ip,
            "status": "pending",
            "created_at": now_iso,
        }

    @staticmethod
    def _guest_requests_from_conn(conn) -> List[Dict[str, object]]:
        rows = conn.execute(
            """
            SELECT id, request_token, guest_name, guest_email, reason, visitor_ip,
                   status, guest_code_id, approved_pin, created_at, resolved_at
            FROM guest_requests
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def list_guest_requests(self) -> List[Dict[str, object]]:
        with self._session() as conn:
            return self._guest_requests_from_conn(conn)

    def get_guest_request_by_token(self, request_token: str) -> Optional[Dict[str, object]]:
        clean_token = (request_token or "").strip()
        if not clean_token:
            return None
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT id, request_token, guest_name, guest_email, reason, visitor_ip,
                       status, guest_code_id, approved_pin, created_at, resolved_at
                FROM guest_requests
                WHERE request_token = ?
                """,
                (clean_token,),
            ).fetchone()
            return dict(row) if row else None

    def approve_guest_request(
        self,
        request_id: int,
        minutes_valid: int = 60,
        max_uses: int = 5,
    ) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            row = conn.execute(
                "SELECT id, guest_name FROM guest_requests WHERE id = ?",
                (int(request_id),),
            ).fetchone()
            if row is None:
                return None
            label = str(row["guest_name"])
        created = self.create_guest_code(label=label, minutes_valid=minutes_valid, max_uses=max_uses)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            conn.execute(
                """
                UPDATE guest_requests
                SET status = 'approved', guest_code_id = ?, approved_pin = ?, resolved_at = ?
                WHERE id = ?
                """,
                (int(created["code"]["id"]), str(created["pin"]), now_iso, int(request_id)),
            )
            updated = conn.execute(
                """
                SELECT id, request_token, guest_name, guest_email, reason, visitor_ip,
                       status, guest_code_id, approved_pin, created_at, resolved_at
                FROM guest_requests
                WHERE id = ?
                """,
                (int(request_id),),
            ).fetchone()
        return {"request": dict(updated), "pin": created["pin"], "code": created["code"]}

    def reject_guest_request(self, request_id: int) -> Optional[Dict[str, object]]:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            cur = conn.execute(
                "UPDATE guest_requests SET status = 'rejected', resolved_at = ? WHERE id = ?",
                (now_iso, int(request_id)),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                """
                SELECT id, request_token, guest_name, guest_email, reason, visitor_ip,
                       status, guest_code_id, approved_pin, created_at, resolved_at
                FROM guest_requests
                WHERE id = ?
                """,
                (int(request_id),),
            ).fetchone()
            return dict(row) if row else None

    def delete_guest_request(self, request_id: int) -> bool:
        with self._session() as conn:
            cur = conn.execute("DELETE FROM guest_requests WHERE id = ?", (int(request_id),))
            return cur.rowcount > 0

    def clear_guest_requests(self) -> int:
        with self._session() as conn:
            cur = conn.execute("DELETE FROM guest_requests")
            return cur.rowcount

    def clear_visitor_entry(self, visitor_ip: str, user_email: str = "") -> int:
        """Delete visit logs for one specific visitor IP and actor label."""
        clean_ip = (visitor_ip or "").strip()
        clean_actor = str(user_email or "")
        if not clean_ip:
            return 0
        with self._session() as conn:
            cur = conn.execute(
                "DELETE FROM visit_logs WHERE visitor_ip = ? AND user_email = ?",
                (clean_ip, clean_actor),
            )
            return cur.rowcount

    def clear_visit_logs(self) -> int:
        """Delete all recorded visitor and access tracking logs."""
        with self._session() as conn:
            cur = conn.execute("DELETE FROM visit_logs")
            return cur.rowcount

    def delete_user(self, user_id: int) -> bool:
        """Remove a registered user account and its owned schedules/logs."""
        with self._session() as conn:
            conn.execute("DELETE FROM schedules WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM activity_logs WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))
            cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            return cur.rowcount > 0

    def save_scan(self, scan_data: Dict[str, object], user_id: Optional[int] = None) -> int:
        """Persist a completed or stopped scan and its port rows, returning DB ID."""
        resolved_uid = int(user_id) if user_id is not None else scan_data.get("user_id")
        with self._session() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (
                    user_id, scan_uuid, input_target, target_ip, hostname, port_spec,
                    protocol, speed, timeout, max_workers, status, total_ports, scanned_ports,
                    open_count, closed_count, filtered_count, unknown_count,
                    duration_sec, insights_json, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    resolved_uid,
                    scan_data["scan_id"],
                    scan_data["input_target"],
                    scan_data["target_ip"],
                    scan_data["hostname"],
                    scan_data["port_spec"],
                    str(scan_data.get("protocol", "TCP")),
                    scan_data["speed"],
                    scan_data["timeout"],
                    scan_data["max_workers"],
                    scan_data["status"],
                    scan_data["total_ports"],
                    scan_data["scanned_ports"],
                    scan_data["open_count"],
                    scan_data["closed_count"],
                    scan_data["filtered_count"],
                    scan_data["unknown_count"],
                    scan_data["duration_sec"],
                    json.dumps(scan_data.get("insights", [])),
                    str(scan_data.get("note", "")),
                    scan_data["created_at"],
                ),
            )
            db_id = int(cursor.lastrowid)

            ports = scan_data.get("ports", [])
            if ports:
                chunk_size = 1000 if (self.backend == "postgres" and hasattr(conn._raw, "pgconn")) else 120
                row_tuples = [
                    (
                        db_id,
                        int(p["port"]),
                        str(p["protocol"]).replace("\x00", ""),
                        str(p["status"]).replace("\x00", ""),
                        str(p["service"]).replace("\x00", ""),
                        float(p["response_time_ms"]),
                        str(p["info"]).replace("\x00", ""),
                    )
                    for p in ports
                ]
                for idx in range(0, len(row_tuples), chunk_size):
                    chunk = row_tuples[idx : idx + chunk_size]
                    placeholders = ", ".join("(?, ?, ?, ?, ?, ?, ?)" for _ in chunk)
                    flat_params = [val for row in chunk for val in row]
                    conn.execute(
                        f"INSERT INTO scan_ports (scan_id, port, protocol, status, service, response_time_ms, info) VALUES {placeholders}",
                        flat_params,
                    )
            return db_id

    def list_scans(self, limit: int = 100, user_id: Optional[int] = None) -> List[Dict[str, object]]:
        """Return scan history summaries ordered newest first (scoped by user_id when set)."""
        with self._session() as conn:
            where_sql = "WHERE user_id = ?" if user_id is not None else ""
            params = (int(user_id), limit) if user_id is not None else (limit,)
            rows = conn.execute(
                f"""
                SELECT id, user_id, scan_uuid, input_target, target_ip, hostname, port_spec,
                       protocol, speed, timeout, max_workers, status, total_ports, scanned_ports,
                       open_count, closed_count, filtered_count, unknown_count,
                       duration_sec, note, created_at
                FROM scans
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [dict(row) for row in rows]

    def get_scan(self, scan_id: int, user_id: Optional[int] = None) -> Optional[Dict[str, object]]:
        """Return a single scan record with its port results and insights."""
        with self._session() as conn:
            if user_id is not None:
                row = conn.execute("SELECT * FROM scans WHERE id = ? AND user_id = ?", (scan_id, int(user_id))).fetchone()
            else:
                row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None:
                return None

            scan_dict = dict(row)
            try:
                scan_dict["insights"] = json.loads(scan_dict.pop("insights_json", "[]"))
            except json.JSONDecodeError:
                scan_dict["insights"] = []

            port_rows = conn.execute(
                """
                SELECT port, protocol, status, service, response_time_ms, info
                FROM scan_ports
                WHERE scan_id = ?
                ORDER BY port ASC, protocol ASC
                """,
                (scan_id,),
            ).fetchall()
            scan_dict["ports"] = [dict(p) for p in port_rows]
            scan_dict["exposure"] = calculate_exposure_score(scan_dict["ports"])
            return scan_dict

    def update_scan_note(self, scan_id: int, note: str, user_id: Optional[int] = None) -> bool:
        """Update custom user note/tag on a saved scan."""
        clean_note = (note or "").strip()[:160]
        with self._session() as conn:
            if user_id is not None:
                cur = conn.execute(
                    "UPDATE scans SET note = ? WHERE id = ? AND user_id = ?",
                    (clean_note, scan_id, int(user_id)),
                )
            else:
                cur = conn.execute("UPDATE scans SET note = ? WHERE id = ?", (clean_note, scan_id))
            return cur.rowcount > 0

    def compare_scans(
        self,
        base_id: int,
        target_id: int,
        user_id: Optional[int] = None,
    ) -> Optional[Dict[str, object]]:
        """Compare two saved scans and classify port state changes."""
        base_scan = self.get_scan(base_id, user_id=user_id)
        target_scan = self.get_scan(target_id, user_id=user_id)
        if base_scan is None or target_scan is None:
            return None

        base_map = {(int(p["port"]), str(p["protocol"])): p for p in base_scan["ports"]}
        target_map = {(int(p["port"]), str(p["protocol"])): p for p in target_scan["ports"]}
        all_keys = sorted(set(base_map.keys()) | set(target_map.keys()))

        newly_opened = []
        newly_closed = []
        status_changed = []
        unchanged_open = []

        for port_num, proto in all_keys:
            b = base_map.get((port_num, proto))
            t = target_map.get((port_num, proto))
            b_status = b["status"] if b else "Not Scanned"
            t_status = t["status"] if t else "Not Scanned"
            service = (t or b)["service"]

            entry = {
                "port": port_num,
                "protocol": proto,
                "service": service,
                "base_status": b_status,
                "target_status": t_status,
            }
            if t_status == "Open" and b_status != "Open":
                newly_opened.append(entry)
            elif b_status == "Open" and t_status != "Open":
                newly_closed.append(entry)
            elif b_status == "Open" and t_status == "Open":
                unchanged_open.append(entry)
            elif b_status != t_status:
                status_changed.append(entry)

        return {
            "base_scan": {
                "id": base_scan["id"],
                "target_ip": base_scan["target_ip"],
                "created_at": base_scan["created_at"],
                "open_count": base_scan["open_count"],
                "note": base_scan.get("note", ""),
            },
            "target_scan": {
                "id": target_scan["id"],
                "target_ip": target_scan["target_ip"],
                "created_at": target_scan["created_at"],
                "open_count": target_scan["open_count"],
                "note": target_scan.get("note", ""),
            },
            "summary": {
                "newly_opened": len(newly_opened),
                "newly_closed": len(newly_closed),
                "unchanged_open": len(unchanged_open),
                "other_changes": len(status_changed),
            },
            "newly_opened": newly_opened,
            "newly_closed": newly_closed,
            "unchanged_open": unchanged_open,
            "status_changed": status_changed,
        }

    def delete_scan(self, scan_id: int, user_id: Optional[int] = None) -> bool:
        """Delete a single scan record by ID (scoped to user_id when set)."""
        with self._session() as conn:
            if user_id is not None:
                cur = conn.execute("DELETE FROM scans WHERE id = ? AND user_id = ?", (scan_id, int(user_id)))
            else:
                cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    def clear_history(self, user_id: Optional[int] = None) -> int:
        """Delete stored scan records (scoped to user_id when set)."""
        with self._session() as conn:
            if user_id is not None:
                cur = conn.execute("DELETE FROM scans WHERE user_id = ?", (int(user_id),))
            else:
                cur = conn.execute("DELETE FROM scans")
            return cur.rowcount

    def get_dashboard_stats(self, user_id: Optional[int] = None) -> Dict[str, object]:
        """Aggregate totals and latest scan metadata for the Home dashboard."""
        where_sql = "WHERE user_id = ?" if user_id is not None else ""
        params = (int(user_id),) if user_id is not None else ()
        with self._session() as conn:
            agg = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(open_count), 0) AS total_open_ports,
                    COALESCE(SUM(scanned_ports), 0) AS total_ports_scanned
                FROM scans
                {where_sql}
                """,
                params,
            ).fetchone()

            last_scan = conn.execute(
                f"""
                SELECT id, input_target, target_ip, hostname, status,
                       open_count, closed_count, filtered_count,
                       scanned_ports, duration_sec, created_at
                FROM scans
                {where_sql}
                ORDER BY id DESC
                LIMIT 1
                """,
                params,
            ).fetchone()

            recent = self.list_scans(limit=5, user_id=user_id)
            return {
                "total_scans": int(agg["total_scans"]),
                "total_open_ports": int(agg["total_open_ports"]),
                "total_ports_scanned": int(agg["total_ports_scanned"]),
                "last_scan": dict(last_scan) if last_scan else None,
                "recent_scans": recent,
            }

    def add_log(self, level: str, action: str, message: str, user_id: Optional[int] = None) -> None:
        """Record an audit/activity log entry."""
        now = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            conn.execute(
                "INSERT INTO activity_logs (user_id, level, action, message, created_at) VALUES (?, ?, ?, ?, ?)",
                (int(user_id) if user_id is not None else None, level.upper(), action, message, now),
            )

    def get_logs(self, limit: int = 50, user_id: Optional[int] = None) -> List[Dict[str, object]]:
        """Return recent activity log entries."""
        with self._session() as conn:
            if user_id is not None:
                rows = conn.execute(
                    "SELECT id, level, action, message, created_at FROM activity_logs "
                    "WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                    (int(user_id), limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, level, action, message, created_at FROM activity_logs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_alerts(self, since_id: int = 0, user_id: Optional[int] = None) -> List[Dict[str, object]]:
        """Return monitor alert log entries newer than since_id."""
        with self._session() as conn:
            if user_id is not None:
                rows = conn.execute(
                    "SELECT id, level, action, message, created_at FROM activity_logs "
                    "WHERE action = 'MONITOR_ALERT' AND id > ? AND user_id = ? ORDER BY id DESC LIMIT 20",
                    (since_id, int(user_id)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, level, action, message, created_at FROM activity_logs "
                    "WHERE action = 'MONITOR_ALERT' AND id > ? ORDER BY id DESC LIMIT 20",
                    (since_id,),
                ).fetchall()
            return [dict(r) for r in rows]

    # Scheduled monitoring CRUD
    def create_schedule(
        self,
        target: str,
        port_spec: str,
        protocol: str,
        speed: str,
        interval_minutes: int,
        user_id: Optional[int] = None,
    ) -> Dict[str, object]:
        now = datetime.now(timezone.utc)
        next_run = (now + timedelta(minutes=interval_minutes)).isoformat()
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO schedules (
                    user_id, target, port_spec, protocol, speed, interval_minutes,
                    enabled, next_run_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    int(user_id) if user_id is not None else None,
                    target,
                    port_spec,
                    protocol.upper(),
                    speed,
                    interval_minutes,
                    next_run,
                    now.isoformat(),
                ),
            )
            sched_id = int(cur.lastrowid)
        return self.get_schedule(sched_id, user_id=user_id)

    def get_schedule(self, sched_id: int, user_id: Optional[int] = None) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            if user_id is not None:
                row = conn.execute(
                    "SELECT * FROM schedules WHERE id = ? AND user_id = ?",
                    (sched_id, int(user_id)),
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM schedules WHERE id = ?", (sched_id,)).fetchone()
            return dict(row) if row else None

    def list_schedules(self, user_id: Optional[int] = None) -> List[Dict[str, object]]:
        with self._session() as conn:
            if user_id is not None:
                rows = conn.execute(
                    "SELECT * FROM schedules WHERE user_id = ? ORDER BY id DESC",
                    (int(user_id),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def update_schedule(self, sched_id: int, enabled: bool, user_id: Optional[int] = None) -> Optional[Dict[str, object]]:
        with self._session() as conn:
            if user_id is not None:
                cur = conn.execute(
                    "UPDATE schedules SET enabled = ? WHERE id = ? AND user_id = ?",
                    (1 if enabled else 0, sched_id, int(user_id)),
                )
            else:
                cur = conn.execute(
                    "UPDATE schedules SET enabled = ? WHERE id = ?",
                    (1 if enabled else 0, sched_id),
                )
            if cur.rowcount == 0:
                return None
        return self.get_schedule(sched_id, user_id=user_id)

    def delete_schedule(self, sched_id: int, user_id: Optional[int] = None) -> bool:
        with self._session() as conn:
            if user_id is not None:
                cur = conn.execute("DELETE FROM schedules WHERE id = ? AND user_id = ?", (sched_id, int(user_id)))
            else:
                cur = conn.execute("DELETE FROM schedules WHERE id = ?", (sched_id,))
            return cur.rowcount > 0

    def get_due_schedules(self) -> List[Dict[str, object]]:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM schedules WHERE enabled = 1 AND next_run_at <= ? ORDER BY id ASC",
                (now_iso,),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_schedule_run(
        self,
        sched_id: int,
        interval_minutes: int,
        open_count: int,
        scan_db_id: Optional[int],
    ) -> None:
        now = datetime.now(timezone.utc)
        next_run = (now + timedelta(minutes=interval_minutes)).isoformat()
        with self._session() as conn:
            conn.execute(
                """
                UPDATE schedules
                SET last_run_at = ?, next_run_at = ?, last_open_count = ?, last_scan_db_id = ?
                WHERE id = ?
                """,
                (now.isoformat(), next_run, open_count, scan_db_id, sched_id),
            )
