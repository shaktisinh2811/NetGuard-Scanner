"""Flask web application and REST API for the Network Port Scanner Tool."""

import ipaddress
import json
import logging
import os
import socket
import threading
import urllib.error
import urllib.request
from datetime import timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Dict

from flask import Flask, Response, jsonify, render_template, request, session
from werkzeug.middleware.proxy_fix import ProxyFix

from config import (
    DATA_DIR,
    LOG_DIR,
    LOG_FILE,
    MAX_TIMEOUT_SEC,
    MAX_WORKERS_LIMIT,
    MIN_TIMEOUT_SEC,
    PORT_PRESETS,
    SPEED_PROFILES,
)
from scanner.diagnostics import lookup_ip_info, run_dns_lookup, run_ping
from scanner.discovery import detect_local_subnet, discover_subnet
from scanner.engine import ScanJob, ScanManager
from scanner.scheduler import ScanScheduler
from scanner.validator import (
    ValidationError,
    parse_ports,
    resolve_target,
    validate_protocol,
    validate_scan_parameters,
)
from storage.database import AccountLockedError, Database
from storage.exporter import ADMIN_EXPORTERS, EXPORTERS


def _configure_logging() -> logging.Logger:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("netscan")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        handler = RotatingFileHandler(LOG_FILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def _load_or_create_secret(secret_dir: Path | None = None) -> bytes:
    env_secret = os.environ.get("FLASK_SECRET_KEY", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")
    target_dir = Path(secret_dir) if secret_dir else DATA_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    secret_file = target_dir / ".flask_secret"
    secret = os.urandom(32)
    try:
        fd = os.open(str(secret_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as fp:
            fp.write(secret)
        return secret
    except FileExistsError:
        return secret_file.read_bytes() or secret


DEFAULT_OWNER_ADMIN_USER = "shaktisinh@28"
DEFAULT_OWNER_ADMIN_HASH = (
    "0c065e30662a29875c8232eb5733fec4:"
    "b91d36386e37734e0a41bbf43e12a6be76b2cf4f04c61bb68a097f73c351b3f3"
)


def create_app(
    db_path=None,
    start_scheduler: bool = True,
    seed_default_admin: bool | None = None,
    database_url: str | None = None,
    defer_init: bool = False,
) -> Flask:
    """Application factory for the Network Port Scanner web app."""
    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    secret_dir = Path(db_path).parent if db_path else DATA_DIR
    app.secret_key = _load_or_create_secret(secret_dir)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.permanent_session_lifetime = timedelta(days=14)
    logger = _configure_logging()
    should_seed_default = (db_path is None) if seed_default_admin is None else bool(seed_default_admin)
    env_admin_user = os.environ.get("NETGUARD_ADMIN_USER", "").strip()
    env_admin_pass = os.environ.get("NETGUARD_ADMIN_PASS", "")

    def _on_db_ready(database_inst: Database) -> None:
        if env_admin_user and env_admin_pass and not database_inst.has_super_admin():
            try:
                database_inst.setup_super_admin(env_admin_user, env_admin_pass, allow_overwrite=False)
            except (ValueError, PermissionError) as exc:
                logger.warning("Skipped NETGUARD_ADMIN_* env setup: %s", exc)
        elif should_seed_default and not database_inst.has_super_admin():
            database_inst.seed_super_admin_hash(DEFAULT_OWNER_ADMIN_USER, DEFAULT_OWNER_ADMIN_HASH)

    db = Database(db_path=db_path, database_url=database_url, defer_init=defer_init, on_ready=_on_db_ready)
    app.config["NETGUARD_DB_BACKEND"] = db.backend
    logger.info("NetGuard initialized with %s backend", db.backend.upper())
    scan_manager = ScanManager()
    scheduler = ScanScheduler(db, scan_manager, logger)
    if start_scheduler:
        scheduler.start()

    @app.before_request
    def enforce_auth():
        if request.path.startswith("/static/") or request.path in ("/favicon.ico", "/healthz"):
            return None

        vip = _visitor_ip()
        is_admin = bool(session.get("is_super_admin", False))
        is_admin_entry = request.path == "/admin" or request.path in (
            "/api/admin/status",
            "/api/admin/setup",
            "/api/admin/login",
            "/api/admin/logout",
        )
        if not is_admin and not is_admin_entry and not request.path.startswith("/api/admin/") and request.path != "/api/auth/status":
            ip_err = db.check_ip_access(vip)
            if ip_err:
                _log_visit("IP_BLOCKED", user_email="", details=ip_err)
                if request.path.startswith("/api/"):
                    return jsonify({"error": ip_err}), 403
                return Response(ip_err, status=403, mimetype="text/plain")

        if not request.path.startswith("/api/"):
            return None
        if request.path.startswith("/api/auth/") or request.path in (
            "/api/admin/status",
            "/api/admin/setup",
            "/api/admin/login",
            "/api/admin/logout",
        ):
            return None

        if request.path.startswith("/api/admin/"):
            if not is_admin:
                if session.get("user_id") or session.get("guest_code_id"):
                    return jsonify({"error": "Forbidden: Super Admin access required."}), 403
                return jsonify({"error": "Super Admin login required."}), 401
            return None

        if is_admin:
            return None

        settings = db.get_settings()
        if bool(settings.get("maintenance_mode", False)):
            return jsonify({
                "error": str(settings.get("maintenance_message") or "NetGuard is currently under maintenance."),
                "maintenance_mode": True,
            }), 503

        guest_cid = session.get("guest_code_id")
        if guest_cid:
            if db.is_guest_code_valid(int(guest_cid)):
                return None
            session.pop("guest_code_id", None)
            session.pop("guest_label", None)
            session.pop("authenticated", None)
            return jsonify({"error": "Guest access code has expired or was revoked."}), 401

        has_users = db.has_users()
        user = db.get_user(session.get("user_id")) if has_users else None
        if has_users and user is None:
            return jsonify({"error": "Authentication required. Please log in with your email and password."}), 401
        if user is not None:
            if user.get("is_blocked"):
                session.pop("user_id", None)
                session.pop("authenticated", None)
                return jsonify({"error": "Your account has been suspended by the Super Admin."}), 403
            if not user.get("is_approved", True):
                session.pop("user_id", None)
                session.pop("authenticated", None)
                return jsonify({"error": "Your account is pending Super Admin approval."}), 403
            db.touch_user_seen(int(user["id"]), visitor_ip=vip)

        if bool(settings.get("auth_enabled", False)) and not session.get("authenticated", False):
            return jsonify({"error": "Authentication required. Please unlock NetGuard with your passcode."}), 401
        return None

    def _visitor_ip() -> str:
        raw_parts = [p.strip() for p in request.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
        if request.remote_addr:
            raw_parts.append(str(request.remote_addr).strip())
        normalized: list[str] = []
        for cand in raw_parts:
            if cand == "::1":
                normalized.append("127.0.0.1")
            elif cand.lower().startswith("::ffff:"):
                normalized.append(cand[7:])
            else:
                normalized.append(cand)
        for item in normalized:
            try:
                addr = ipaddress.ip_address(item)
                if addr.version == 4:
                    return str(addr)
            except ValueError:
                continue
        return normalized[0] if normalized else "unknown"

    def _current_actor() -> str:
        user = db.get_user(session.get("user_id"))
        if user:
            return str(user["email"])
        if session.get("guest_label"):
            return f"Guest: {session.get('guest_label')}"
        return str(session.get("admin_username") or "")

    def _scoped_user_id():
        if session.get("is_super_admin", False):
            return None
        uid = session.get("user_id")
        if uid:
            return int(uid)
        gcid = session.get("guest_code_id")
        if gcid:
            return -int(gcid)
        return None

    def _log_visit(event: str, user_email=None, details: str = "") -> None:
        db.record_visit(
            event=event,
            visitor_ip=_visitor_ip(),
            user_email=user_email if user_email is not None else _current_actor(),
            user_agent=request.headers.get("User-Agent", ""),
            details=details,
        )

    def _log_visit_bg(event: str, details: str = "") -> None:
        vip = _visitor_ip()
        actor = _current_actor()
        ua = request.headers.get("User-Agent", "")

        def _worker() -> None:
            try:
                db.record_visit(event=event, visitor_ip=vip, user_email=actor, user_agent=ua, details=details)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()

    @app.route("/healthz")
    def healthz():
        return jsonify({"ok": True, "backend": db.backend})

    @app.route("/favicon.ico")
    def favicon():
        return app.send_static_file("favicon.ico")

    @app.route("/")
    def index():
        if defer_init or not db._schema_ready:
            _log_visit_bg("PAGE_VISIT", details="Opened NetGuard web interface")
        else:
            _log_visit("PAGE_VISIT", details="Opened NetGuard web interface")
        return render_template("index.html", open_admin_portal=False, admin_already_authed=False)

    @app.route("/admin")
    def admin_portal():
        if defer_init or not db._schema_ready:
            _log_visit_bg("PAGE_VISIT", details="Opened Super Admin portal")
        else:
            _log_visit("PAGE_VISIT", details="Opened Super Admin portal")
        return render_template(
            "index.html",
            open_admin_portal=True,
            admin_already_authed=bool(session.get("is_super_admin", False)),
        )

    @app.route("/api/auth/status", methods=["GET"])
    def api_auth_status():
        snap = db.get_auth_status_snapshot(
            user_id=session.get("user_id"),
            guest_code_id=session.get("guest_code_id"),
        )
        settings = snap["settings"]
        auth_enabled = bool(settings.get("auth_enabled", False))
        has_users = bool(snap["has_users"])
        is_admin = bool(session.get("is_super_admin", False))
        guest_cid = session.get("guest_code_id")
        guest_active = bool(snap["guest_active"])
        if guest_cid and not guest_active:
            session.pop("guest_code_id", None)
            session.pop("guest_label", None)
        user = snap["user"]
        if user and (user.get("is_blocked") or not user.get("is_approved", True)):
            session.pop("user_id", None)
            user = None
        if is_admin:
            is_authed = True
        elif guest_active:
            is_authed = True
        elif has_users:
            is_authed = user is not None and ((not auth_enabled) or bool(session.get("authenticated", False)))
        else:
            is_authed = (not auth_enabled) or bool(session.get("authenticated", False))
        return jsonify({
            "has_users": has_users,
            "user": user,
            "guest": {"label": session.get("guest_label")} if guest_active else None,
            "has_admin": bool(snap["has_admin"]),
            "is_super_admin": is_admin,
            "admin_username": session.get("admin_username") if is_admin else None,
            "auth_enabled": auth_enabled,
            "authenticated": is_authed,
            "maintenance_mode": bool(settings.get("maintenance_mode", False)),
            "maintenance_message": str(settings.get("maintenance_message", "")),
            "require_admin_approval": bool(settings.get("require_admin_approval", False)),
        })

    def _complete_admin_sign_in(verified_user: str, remember: bool, otp_code: str):
        if db.is_admin_2fa_enabled():
            if not otp_code:
                return jsonify({"requires_2fa": True, "account_type": "admin"}), 200
            if not db.verify_admin_totp(otp_code):
                db.add_log("WARN", "ADMIN_2FA_FAILED", f"Invalid 2FA code for '{verified_user}'")
                _log_visit("ADMIN_AUTH_FAILED", user_email=verified_user, details="Invalid 2FA code")
                return jsonify({"error": "Invalid 2FA authenticator code."}), 401
        session.permanent = remember
        session.pop("user_id", None)
        session.pop("guest_code_id", None)
        session.pop("guest_label", None)
        session["is_super_admin"] = True
        session["authenticated"] = True
        session["admin_username"] = verified_user
        db.add_log("INFO", "ADMIN_LOGIN", f"Super Admin '{verified_user}' signed in")
        _log_visit("ADMIN_LOGIN", user_email=verified_user, details="Super Admin signed in")
        return jsonify({"authenticated": True, "is_super_admin": True, "admin_username": verified_user}), 200

    @app.route("/api/auth/register", methods=["POST"])
    def api_auth_register():
        settings = db.get_settings()
        if bool(settings.get("maintenance_mode", False)):
            return jsonify({"error": str(settings.get("maintenance_message") or "Registration paused during maintenance.")}), 503
        data = request.get_json(silent=True) or {}
        password = str(data.get("password", ""))
        if "confirm_password" in data and password != str(data.get("confirm_password", "")):
            return jsonify({"error": "Passwords do not match."}), 400
        try:
            user = db.create_user(
                email=str(data.get("email", "")),
                first_name=str(data.get("first_name", "")),
                last_name=str(data.get("last_name", "")),
                password=password,
                security_question=str(data.get("security_question", "")),
                security_answer=str(data.get("security_answer", "")),
                mobile_no=str(data.get("mobile_no", "")),
                last_ip=_visitor_ip(),
            )
            pending = not bool(user.get("is_approved", True))
            mob_txt = f" · Mob: {user['mobile_no']}" if user.get("mobile_no") else ""
            db.add_log("INFO", "USER_REGISTERED", f"Account created for {user['email']}{mob_txt} (pending={pending})")
            _log_visit(
                "USER_REGISTERED",
                user_email=str(user["email"]),
                details=f"{user['first_name']} {user['last_name']} created account{mob_txt}" + (" [Pending Approval]" if pending else ""),
            )
            return jsonify({"created": True, "pending_approval": pending, "user": user}), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/auth/login", methods=["POST"])
    def api_auth_login():
        data = request.get_json(silent=True) or {}
        if "email" in data or "identifier" in data or "mobile_no" in data or "password" in data:
            email = str(data.get("identifier", data.get("email", data.get("mobile_no", "")))).strip()
            password = str(data.get("password", ""))
            remember = bool(data.get("remember", False))
            otp_code = str(data.get("otp_code", "")).strip()

            if db.is_super_admin_username(email):
                try:
                    verified_user = db.authenticate_super_admin(email, password, enforce_lockout=True)
                except AccountLockedError as exc:
                    db.add_log("WARN", "ADMIN_LOCKED", f"Super Admin lockout triggered for '{email}'")
                    _log_visit("ADMIN_LOCKED", user_email=email, details=str(exc))
                    return jsonify({"error": str(exc), "locked_seconds": exc.retry_after}), 429

                if verified_user is None:
                    db.add_log("WARN", "ADMIN_AUTH_FAILED", f"Failed Super Admin login attempt for '{email}'")
                    _log_visit("ADMIN_AUTH_FAILED", user_email=email, details="Failed Super Admin login attempt")
                    return jsonify({"error": "Invalid email, mobile number, or password."}), 401

                resp, code = _complete_admin_sign_in(verified_user, remember, otp_code)
                return resp, code

            settings = db.get_settings()
            if bool(settings.get("maintenance_mode", False)):
                return jsonify({"error": str(settings.get("maintenance_message") or "NetGuard is under maintenance.")}), 503

            try:
                user = db.authenticate_user(email, password, visitor_ip=_visitor_ip())
            except AccountLockedError as exc:
                db.add_log("WARN", "USER_LOCKED", f"Brute-force lockout triggered for '{email}'")
                _log_visit("USER_LOCKED", user_email=email, details=str(exc))
                return jsonify({"error": str(exc), "locked_seconds": exc.retry_after}), 429
            except PermissionError as exc:
                _log_visit("AUTH_BLOCKED", user_email=email, details=str(exc))
                return jsonify({"error": str(exc)}), 403

            if user is None:
                db.add_log("WARN", "AUTH_FAILED", f"Invalid login attempt for '{email}'")
                _log_visit("AUTH_FAILED", user_email=email, details="Invalid user login attempt")
                return jsonify({"error": "Invalid email, mobile number, or password."}), 401

            if user.get("totp_enabled"):
                if not otp_code:
                    return jsonify({"requires_2fa": True, "account_type": "user"}), 200
                if not db.verify_user_totp(int(user["id"]), otp_code):
                    _log_visit("AUTH_FAILED", user_email=str(user["email"]), details="Invalid 2FA authenticator code")
                    return jsonify({"error": "Invalid 2FA authenticator code."}), 401
                user = db.complete_user_2fa_login(int(user["id"]), visitor_ip=_visitor_ip())

            session.permanent = remember
            session.pop("is_super_admin", None)
            session.pop("admin_username", None)
            session.pop("guest_code_id", None)
            session.pop("guest_label", None)
            session["user_id"] = user["id"]
            session["authenticated"] = True
            mob_txt = f" · Mob: {user['mobile_no']}" if user.get("mobile_no") else ""
            db.add_log("INFO", "USER_LOGIN", f"Signed in as {user['email']}{mob_txt}")
            _log_visit(
                "USER_LOGIN",
                user_email=str(user["email"]),
                details=f"{user['first_name']} {user['last_name']} signed in{mob_txt}",
            )
            return jsonify({"authenticated": True, "user": user})

        passcode = str(data.get("passcode", ""))
        if not db.verify_passcode(passcode):
            db.add_log("WARN", "AUTH_FAILED", "Invalid passcode login attempt")
            return jsonify({"error": "Incorrect passcode."}), 401
        session["authenticated"] = True
        db.add_log("INFO", "AUTH_UNLOCKED", "Session unlocked with passcode")
        return jsonify({"authenticated": True})

    def _activate_guest_session(rec: Dict[str, object], label: str, details: str) -> Dict[str, object]:
        session.pop("user_id", None)
        session.pop("is_super_admin", None)
        session.pop("admin_username", None)
        session["guest_code_id"] = rec["id"]
        session["guest_label"] = label
        session["authenticated"] = True
        _log_visit("GUEST_LOGIN", user_email=f"Guest: {label}", details=details)
        return {"authenticated": True, "guest": {"label": label}}

    @app.route("/api/auth/guest-login", methods=["POST"])
    def api_auth_guest_login():
        settings = db.get_settings()
        if bool(settings.get("maintenance_mode", False)):
            return jsonify({"error": str(settings.get("maintenance_message") or "NetGuard is under maintenance.")}), 503
        data = request.get_json(silent=True) or {}
        pin = str(data.get("pin", "")).strip()
        guest_name = str(data.get("guest_name", "")).strip()[:40]
        rec = db.verify_guest_code(pin)
        if rec is None:
            _log_visit("AUTH_FAILED", user_email=guest_name or "Guest", details="Invalid or expired guest PIN")
            return jsonify({"error": "Invalid, expired, or exhausted Guest PIN."}), 401
        label = guest_name or str(rec["code_label"])
        return jsonify(_activate_guest_session(rec, label, f"Signed in with temporary PIN ({rec['code_label']})"))

    @app.route("/api/auth/guest-requests", methods=["POST"])
    def api_auth_create_guest_request():
        settings = db.get_settings()
        if bool(settings.get("maintenance_mode", False)):
            return jsonify({"error": str(settings.get("maintenance_message") or "NetGuard is under maintenance.")}), 503
        data = request.get_json(silent=True) or {}
        try:
            req_row = db.create_guest_request(
                guest_name=str(data.get("guest_name", "")),
                guest_email=str(data.get("guest_email", "")),
                reason=str(data.get("reason", "")),
                visitor_ip=_visitor_ip(),
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        actor_label = req_row["guest_email"] or req_row["guest_name"]
        db.add_log("INFO", "GUEST_PIN_REQUESTED", f"Guest PIN requested by {actor_label}")
        _log_visit(
            "GUEST_PIN_REQUESTED",
            user_email=str(actor_label),
            details=req_row["reason"] or "Requested temporary Guest PIN access",
        )
        return jsonify({"request": req_row}), 201

    @app.route("/api/auth/guest-requests/<token>", methods=["GET"])
    def api_auth_guest_request_status(token: str):
        rec = db.get_guest_request_by_token(token)
        if rec is None:
            return jsonify({"error": "Guest PIN request not found."}), 404
        return jsonify({
            "id": rec["id"],
            "guest_name": rec["guest_name"],
            "status": rec["status"],
            "has_pin": bool(rec.get("approved_pin")),
            "created_at": rec["created_at"],
            "resolved_at": rec["resolved_at"],
        })

    @app.route("/api/auth/guest-requests/<token>/claim", methods=["POST"])
    def api_auth_claim_guest_request(token: str):
        settings = db.get_settings()
        if bool(settings.get("maintenance_mode", False)):
            return jsonify({"error": str(settings.get("maintenance_message") or "NetGuard is under maintenance.")}), 503
        rec = db.get_guest_request_by_token(token)
        if rec is None:
            return jsonify({"error": "Guest PIN request not found."}), 404
        if rec["status"] == "pending":
            return jsonify({"error": "Guest PIN request is still awaiting Super Admin approval."}), 409
        if rec["status"] == "rejected":
            return jsonify({"error": "Guest PIN request was declined by the Super Admin."}), 403
        verified = db.verify_guest_code(str(rec.get("approved_pin") or ""))
        if verified is None:
            return jsonify({"error": "Approved Guest PIN is expired, revoked, or exhausted."}), 401
        label = str(rec["guest_name"] or verified["code_label"])
        return jsonify(_activate_guest_session(verified, label, f"Signed in via approved Guest PIN request ({label})"))

    @app.route("/api/auth/heartbeat", methods=["POST"])
    def api_auth_heartbeat():
        uid = session.get("user_id")
        if uid:
            db.touch_user_seen(int(uid), visitor_ip=_visitor_ip())
        return jsonify({"ok": True})

    @app.route("/api/auth/forgot/question", methods=["POST"])
    def api_auth_forgot_question():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()
        info = db.get_user_security_question(email)
        if info is None:
            return jsonify({"error": "No registered account found for that email address."}), 404
        if not info.get("has_question"):
            return jsonify({
                "error": "No security question was set on this account. Please ask the Super Admin to reset your password."
            }), 400
        return jsonify({"email": info["email"], "security_question": info["security_question"]})

    @app.route("/api/auth/forgot/reset", methods=["POST"])
    def api_auth_forgot_reset():
        data = request.get_json(silent=True) or {}
        email = str(data.get("email", "")).strip().lower()
        new_pw = str(data.get("new_password", ""))
        if "confirm_password" in data and new_pw != str(data.get("confirm_password", "")):
            return jsonify({"error": "New passwords do not match."}), 400
        try:
            user = db.reset_password_with_security_answer(
                email=email,
                security_answer=str(data.get("security_answer", "")),
                new_password=new_pw,
            )
            db.add_log("INFO", "PASSWORD_RESET", f"User password reset via security question for {user['email']}")
            db.record_visit(
                event="PASSWORD_RESET",
                visitor_ip=_visitor_ip(),
                user_email=str(user["email"]),
                user_agent=request.headers.get("User-Agent", ""),
                details="Password reset via security question",
            )
            return jsonify({"reset": True})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/profile", methods=["PUT"])
    def api_profile_update():
        uid = session.get("user_id")
        if not uid:
            return jsonify({"error": "Sign in with a user account to edit profile details."}), 401
        data = request.get_json(silent=True) or {}
        try:
            updated = db.update_user_profile(
                user_id=int(uid),
                first_name=str(data.get("first_name", "")),
                last_name=str(data.get("last_name", "")),
                security_question=data.get("security_question"),
                security_answer=data.get("security_answer"),
                mobile_no=data.get("mobile_no"),
            )
            if updated is None:
                return jsonify({"error": "User account not found."}), 404
            db.add_log("INFO", "PROFILE_UPDATED", f"Updated profile for {updated['email']}")
            return jsonify({"user": updated})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/profile/password", methods=["POST"])
    def api_profile_change_password():
        uid = session.get("user_id")
        if not uid:
            return jsonify({"error": "Sign in with a user account to change password."}), 401
        data = request.get_json(silent=True) or {}
        new_pw = str(data.get("new_password", ""))
        if "confirm_password" in data and new_pw != str(data.get("confirm_password", "")):
            return jsonify({"error": "New passwords do not match."}), 400
        try:
            user = db.change_user_password(
                user_id=int(uid),
                current_password=str(data.get("current_password", "")),
                new_password=new_pw,
            )
            db.add_log("INFO", "PASSWORD_CHANGED", f"User changed password ({user['email']})")
            return jsonify({"updated": True})
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 401
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/profile/2fa/setup", methods=["POST"])
    def api_profile_2fa_setup():
        uid = session.get("user_id")
        if not uid:
            return jsonify({"error": "Sign in with a user account to configure 2FA."}), 401
        info = db.begin_user_2fa(int(uid))
        if not info:
            return jsonify({"error": "User account not found."}), 404
        return jsonify(info)

    @app.route("/api/profile/2fa/confirm", methods=["POST"])
    def api_profile_2fa_confirm():
        uid = session.get("user_id")
        if not uid:
            return jsonify({"error": "Sign in with a user account to confirm 2FA."}), 401
        data = request.get_json(silent=True) or {}
        if not db.confirm_user_2fa(int(uid), str(data.get("otp_code", ""))):
            return jsonify({"error": "Invalid 6-digit authenticator code. Try again."}), 400
        db.add_log("INFO", "USER_2FA_ENABLED", "Enabled 2FA authenticator protection", user_id=int(uid))
        return jsonify({"totp_enabled": True, "user": db.get_user(int(uid))})

    @app.route("/api/profile/2fa/disable", methods=["POST"])
    def api_profile_2fa_disable():
        uid = session.get("user_id")
        if not uid:
            return jsonify({"error": "Sign in with a user account to disable 2FA."}), 401
        data = request.get_json(silent=True) or {}
        try:
            db.disable_user_2fa(int(uid), str(data.get("current_password", "")))
            db.add_log("INFO", "USER_2FA_DISABLED", "Disabled 2FA authenticator protection", user_id=int(uid))
            return jsonify({"totp_enabled": False, "user": db.get_user(int(uid))})
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 401

    @app.route("/api/auth/logout", methods=["POST"])
    def api_auth_logout():
        actor = _current_actor()
        was_admin = bool(session.get("is_super_admin", False))
        if actor:
            _log_visit(
                "ADMIN_LOGOUT" if was_admin else "USER_LOGOUT",
                user_email=actor,
                details="Signed out",
            )
        session.pop("user_id", None)
        session.pop("authenticated", None)
        session.pop("is_super_admin", None)
        session.pop("admin_username", None)
        session.pop("guest_code_id", None)
        session.pop("guest_label", None)
        return jsonify({"authenticated": False})

    # Super Admin Endpoints (Owner Only)
    @app.route("/api/admin/status", methods=["GET"])
    def api_admin_status():
        is_admin = bool(session.get("is_super_admin", False))
        return jsonify({
            "has_admin": db.has_super_admin(),
            "is_super_admin": is_admin,
            "admin_username": session.get("admin_username") if is_admin else None,
            "admin_totp_enabled": db.is_admin_2fa_enabled() if is_admin else False,
        })

    @app.route("/api/admin/setup", methods=["POST"])
    def api_admin_setup():
        """One-time Super Admin registration when none is configured yet."""
        data = request.get_json(silent=True) or {}
        try:
            admin_user = db.setup_super_admin(
                username=str(data.get("username", "")),
                password=str(data.get("password", "")),
                allow_overwrite=False,
            )
            db.add_log("INFO", "ADMIN_SETUP", f"Super Admin account '{admin_user}' configured")
            _log_visit("ADMIN_SETUP", user_email=admin_user, details="Initial Super Admin configured")
            return jsonify({"created": True, "username": admin_user}), 201
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 403
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/admin/login", methods=["POST"])
    def api_admin_login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", ""))
        password = str(data.get("password", ""))
        otp_code = str(data.get("otp_code", "")).strip()
        try:
            verified_user = db.authenticate_super_admin(username, password, enforce_lockout=True)
        except AccountLockedError as exc:
            db.add_log("WARN", "ADMIN_LOCKED", f"Super Admin lockout triggered for '{username}'")
            _log_visit("ADMIN_LOCKED", user_email=username, details=str(exc))
            return jsonify({"error": str(exc), "locked_seconds": exc.retry_after}), 429

        if verified_user is None:
            db.add_log("WARN", "ADMIN_AUTH_FAILED", f"Failed Super Admin login for '{username}'")
            _log_visit("ADMIN_AUTH_FAILED", user_email=username, details="Failed Super Admin login attempt")
            return jsonify({"error": "Invalid Super Admin username or password."}), 401

        resp, code = _complete_admin_sign_in(verified_user, bool(data.get("remember", False)), otp_code)
        return resp, code

    @app.route("/api/admin/logout", methods=["POST"])
    def api_admin_logout():
        session.pop("is_super_admin", None)
        session.pop("admin_username", None)
        return jsonify({"is_super_admin": False})

    @app.route("/api/admin/overview", methods=["GET"])
    def api_admin_overview():
        return jsonify(db.get_admin_overview())

    @app.route("/api/admin/users/<int:user_id>", methods=["DELETE"])
    def api_admin_delete_user(user_id: int):
        if not db.delete_user(user_id):
            return jsonify({"error": "User not found."}), 404
        db.add_log("INFO", "ADMIN_USER_DELETED", f"Super Admin deleted user #{user_id}")
        return jsonify({"deleted": True, "id": user_id})

    @app.route("/api/admin/users/<int:user_id>/reset-password", methods=["POST"])
    def api_admin_reset_user_password(user_id: int):
        data = request.get_json(silent=True) or {}
        try:
            updated = db.admin_reset_user_password(user_id, str(data.get("new_password", "")))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if updated is None:
            return jsonify({"error": "User not found."}), 404
        db.add_log("INFO", "ADMIN_RESET_PASSWORD", f"Super Admin reset password for {updated['email']}")
        db.record_visit(
            event="ADMIN_RESET_PASSWORD",
            visitor_ip=_visitor_ip(),
            user_email=str(updated["email"]),
            user_agent=request.headers.get("User-Agent", ""),
            details=f"Password reset by Super Admin ({session.get('admin_username')})",
        )
        return jsonify({"reset": True, "user": updated})

    @app.route("/api/admin/visits", methods=["DELETE"])
    def api_admin_clear_visits():
        count = db.clear_visit_logs()
        db.add_log("INFO", "ADMIN_VISITS_CLEARED", f"Super Admin cleared {count} visitor log(s)")
        return jsonify({"cleared": count})

    @app.route("/api/admin/visits/clear-visitor", methods=["POST"])
    def api_admin_clear_single_visitor():
        data = request.get_json(silent=True) or {}
        vip = str(data.get("visitor_ip", "")).strip()
        uemail = str(data.get("user_email", ""))
        if not vip:
            return jsonify({"error": "Visitor IP is required."}), 400
        count = db.clear_visitor_entry(vip, uemail)
        db.add_log("INFO", "ADMIN_VISITOR_CLEARED", f"Cleared {count} record(s) for {uemail or 'Guest'} ({vip})")
        return jsonify({"cleared": count})

    @app.route("/api/admin/users/<int:user_id>/approve", methods=["POST"])
    def api_admin_approve_user(user_id: int):
        data = request.get_json(silent=True) or {}
        approved = bool(data.get("approved", True))
        updated = db.set_user_approval(user_id, approved)
        if updated is None:
            return jsonify({"error": "User not found."}), 404
        db.add_log("INFO", "ADMIN_USER_APPROVAL", f"User {updated['email']} approved={approved}")
        _log_visit("ADMIN_USER_APPROVED", user_email=str(updated["email"]), details=f"Account approved={approved}")
        return jsonify({"user": updated})

    @app.route("/api/admin/users/<int:user_id>/block", methods=["POST"])
    def api_admin_block_user(user_id: int):
        data = request.get_json(silent=True) or {}
        blocked = bool(data.get("blocked", True))
        updated = db.set_user_blocked(user_id, blocked)
        if updated is None:
            return jsonify({"error": "User not found."}), 404
        db.add_log("WARN" if blocked else "INFO", "ADMIN_USER_BLOCK", f"User {updated['email']} blocked={blocked}")
        _log_visit("ADMIN_USER_BLOCKED" if blocked else "ADMIN_USER_UNBLOCKED", user_email=str(updated["email"]), details=f"Blocked={blocked}")
        return jsonify({"user": updated})

    @app.route("/api/admin/users/<int:user_id>/unlock", methods=["POST"])
    def api_admin_unlock_user(user_id: int):
        updated = db.unlock_user(user_id)
        if updated is None:
            return jsonify({"error": "User not found."}), 404
        db.add_log("INFO", "ADMIN_USER_UNLOCKED", f"Cleared lockout for {updated['email']}")
        return jsonify({"user": updated})

    @app.route("/api/admin/users/<int:user_id>/policy", methods=["PUT"])
    def api_admin_user_policy(user_id: int):
        data = request.get_json(silent=True) or {}
        try:
            updated = db.update_user_policy(
                user_id=user_id,
                allow_public_scan=bool(data.get("allow_public_scan", True)),
                max_ports_limit=int(data.get("max_ports_limit", 0) or 0),
                daily_scan_limit=int(data.get("daily_scan_limit", 0) or 0),
            )
        except (TypeError, ValueError) as exc:
            return jsonify({"error": f"Invalid quota values: {exc}"}), 400
        if updated is None:
            return jsonify({"error": "User not found."}), 404
        db.add_log("INFO", "ADMIN_USER_POLICY", f"Updated scan policy for {updated['email']}")
        return jsonify({"user": updated})

    @app.route("/api/admin/policy", methods=["PUT"])
    def api_admin_policy():
        data = request.get_json(silent=True) or {}
        policy = db.update_admin_policy(data)
        db.add_log("INFO", "ADMIN_POLICY_UPDATED", "Updated global approval & maintenance settings")
        return jsonify({"policy": policy})

    @app.route("/api/admin/2fa/setup", methods=["POST"])
    def api_admin_2fa_setup():
        return jsonify(db.begin_admin_2fa())

    @app.route("/api/admin/2fa/confirm", methods=["POST"])
    def api_admin_2fa_confirm():
        data = request.get_json(silent=True) or {}
        if not db.confirm_admin_2fa(str(data.get("otp_code", ""))):
            return jsonify({"error": "Invalid 6-digit authenticator code."}), 400
        db.add_log("INFO", "ADMIN_2FA_ENABLED", "Super Admin enabled 2FA")
        return jsonify({"admin_totp_enabled": True})

    @app.route("/api/admin/2fa/disable", methods=["POST"])
    def api_admin_2fa_disable():
        data = request.get_json(silent=True) or {}
        try:
            db.disable_admin_2fa(str(data.get("current_password", "")))
            db.add_log("INFO", "ADMIN_2FA_DISABLED", "Super Admin disabled 2FA")
            return jsonify({"admin_totp_enabled": False})
        except PermissionError as exc:
            return jsonify({"error": str(exc)}), 401

    @app.route("/api/admin/ip-rules", methods=["GET", "POST"])
    def api_admin_ip_rules():
        if request.method == "GET":
            return jsonify({"ip_rules": db.list_ip_rules()})
        data = request.get_json(silent=True) or {}
        try:
            rule = db.add_ip_rule(
                ip_pattern=str(data.get("ip_pattern", "")),
                rule_type=str(data.get("rule_type", "block")),
                note=str(data.get("note", "")),
            )
            db.add_log("INFO", "ADMIN_IP_RULE_ADDED", f"Added {rule['rule_type']} rule for {rule['ip_pattern']}")
            return jsonify({"rule": rule}), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/admin/ip-rules/<int:rule_id>", methods=["DELETE"])
    def api_admin_delete_ip_rule(rule_id: int):
        if not db.delete_ip_rule(rule_id):
            return jsonify({"error": "IP rule not found."}), 404
        db.add_log("INFO", "ADMIN_IP_RULE_DELETED", f"Deleted IP rule #{rule_id}")
        return jsonify({"deleted": True, "id": rule_id})

    @app.route("/api/admin/guest-codes", methods=["GET", "POST", "DELETE"])
    def api_admin_guest_codes():
        if request.method == "GET":
            return jsonify({"guest_codes": db.list_guest_codes()})
        if request.method == "DELETE":
            count = db.clear_guest_codes()
            db.add_log("INFO", "ADMIN_GUEST_PINS_CLEARED", f"Cleared {count} temporary guest PIN(s)")
            return jsonify({"cleared": count})
        data = request.get_json(silent=True) or {}
        try:
            created = db.create_guest_code(
                label=str(data.get("label", "Temporary Guest")),
                minutes_valid=int(data.get("minutes_valid", 60) or 60),
                max_uses=int(data.get("max_uses", 5) or 5),
            )
            db.add_log("INFO", "ADMIN_GUEST_PIN_CREATED", f"Created temporary guest code '{created['code']['code_label']}'")
            return jsonify(created), 201
        except (TypeError, ValueError) as exc:
            return jsonify({"error": f"Invalid guest PIN parameters: {exc}"}), 400

    @app.route("/api/admin/guest-codes/<int:code_id>", methods=["DELETE"])
    def api_admin_delete_guest_code(code_id: int):
        if not db.delete_guest_code(code_id):
            return jsonify({"error": "Guest code not found."}), 404
        db.add_log("INFO", "ADMIN_GUEST_PIN_REVOKED", f"Revoked guest code #{code_id}")
        return jsonify({"deleted": True, "id": code_id})

    @app.route("/api/admin/guest-requests", methods=["GET", "DELETE"])
    def api_admin_guest_requests():
        if request.method == "DELETE":
            count = db.clear_guest_requests()
            db.add_log("INFO", "ADMIN_GUEST_REQUESTS_CLEARED", f"Cleared {count} guest PIN request(s)")
            return jsonify({"cleared": count})
        return jsonify({"guest_requests": db.list_guest_requests()})

    @app.route("/api/admin/guest-requests/<int:req_id>", methods=["DELETE"])
    def api_admin_delete_guest_request(req_id: int):
        if not db.delete_guest_request(req_id):
            return jsonify({"error": "Guest PIN request not found."}), 404
        db.add_log("INFO", "ADMIN_GUEST_REQUEST_DELETED", f"Deleted guest PIN request #{req_id}")
        return jsonify({"deleted": True, "id": req_id})

    @app.route("/api/admin/guest-requests/<int:req_id>/approve", methods=["POST"])
    def api_admin_approve_guest_request(req_id: int):
        data = request.get_json(silent=True) or {}
        try:
            approved = db.approve_guest_request(
                request_id=req_id,
                minutes_valid=int(data.get("minutes_valid", 60) or 60),
                max_uses=int(data.get("max_uses", 5) or 5),
            )
        except (TypeError, ValueError) as exc:
            return jsonify({"error": f"Invalid guest PIN parameters: {exc}"}), 400
        if approved is None:
            return jsonify({"error": "Guest PIN request not found."}), 404
        gname = approved["request"]["guest_name"]
        db.add_log("INFO", "GUEST_REQUEST_APPROVED", f"Approved Guest PIN request #{req_id} for {gname}")
        _log_visit("GUEST_REQUEST_APPROVED", user_email=str(gname), details=f"Super Admin approved Guest PIN request #{req_id}")
        return jsonify(approved), 200

    @app.route("/api/admin/guest-requests/<int:req_id>/reject", methods=["POST"])
    def api_admin_reject_guest_request(req_id: int):
        rejected = db.reject_guest_request(req_id)
        if rejected is None:
            return jsonify({"error": "Guest PIN request not found."}), 404
        gname = rejected["guest_name"]
        db.add_log("INFO", "GUEST_REQUEST_REJECTED", f"Declined Guest PIN request #{req_id} for {gname}")
        _log_visit("GUEST_REQUEST_REJECTED", user_email=str(gname), details=f"Super Admin declined Guest PIN request #{req_id}")
        return jsonify({"request": rejected}), 200

    @app.route("/api/admin/export/<fmt>", methods=["GET"])
    def api_admin_export(fmt: str):
        fmt_key = fmt.strip().lower()
        if fmt_key not in ADMIN_EXPORTERS:
            return jsonify({"error": "Unsupported format. Use csv, json, or pdf."}), 400
        overview = db.get_admin_overview()
        payload, mime_type, filename = ADMIN_EXPORTERS[fmt_key](overview)
        db.add_log("INFO", "ADMIN_AUDIT_EXPORTED", f"Exported Super Admin audit as {fmt_key.upper()}")
        return Response(
            payload,
            mimetype=mime_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.route("/api/admin/credentials", methods=["POST"])
    def api_admin_update_credentials():
        data = request.get_json(silent=True) or {}
        cur_pw = str(data.get("current_password", ""))
        cur_user = str(session.get("admin_username") or "")
        if db.authenticate_super_admin(cur_user, cur_pw) is None:
            return jsonify({"error": "Current Super Admin password is incorrect."}), 401
        new_user = str(data.get("new_username", "")).strip() or cur_user
        new_pw = str(data.get("new_password", "")) or cur_pw
        try:
            updated = db.setup_super_admin(new_user, new_pw, allow_overwrite=True)
            session["admin_username"] = updated
            db.add_log("INFO", "ADMIN_UPDATED", f"Super Admin credentials updated for '{updated}'")
            return jsonify({"updated": True, "admin_username": updated})
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/meta", methods=["GET"])
    def api_meta():
        """Return speed profiles, port presets, and validation limits."""
        return jsonify({
            "speed_profiles": SPEED_PROFILES,
            "port_presets": PORT_PRESETS,
            "limits": {
                "min_timeout": MIN_TIMEOUT_SEC,
                "max_timeout": MAX_TIMEOUT_SEC,
                "max_workers": MAX_WORKERS_LIMIT,
            },
        })

    @app.route("/api/dashboard", methods=["GET"])
    def api_dashboard():
        """Return dashboard summary KPIs and recent scans scoped to active user."""
        uid = _scoped_user_id()
        stats = db.get_dashboard_stats(user_id=uid)
        if uid is None:
            stats["active_scans"] = scan_manager.active_count()
        else:
            with scan_manager._lock:
                stats["active_scans"] = sum(
                    1
                    for j in scan_manager._jobs.values()
                    if j.status == "running" and j.owner_user_id == uid
                )
        return jsonify(stats)

    @app.route("/api/my-ip", methods=["GET"])
    def api_my_ip():
        """Return the host's local LAN IP and external public IP (if internet is reachable)."""
        local_ip = "127.0.0.1"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]
        except OSError:
            pass

        public_ip = None
        error = None
        try:
            req = urllib.request.Request(
                "https://api.ipify.org?format=json",
                headers={"User-Agent": "NetGuard-PortScanner/1.0"},
            )
            with urllib.request.urlopen(req, timeout=3.5) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                public_ip = payload.get("ip")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            error = f"Could not reach public IP lookup service: {exc}"

        return jsonify({
            "local_ip": local_ip,
            "public_ip": public_ip,
            "error": error,
        })

    @app.route("/api/resolve", methods=["POST"])
    def api_resolve():
        """Validate and resolve an IPv4 address or hostname without starting a scan."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        settings = db.get_settings()
        try:
            info = resolve_target(
                target,
                restrict_private_only=bool(settings.get("restrict_private_only", False)),
            )
            return jsonify({"valid": True, "target": info})
        except PermissionError as exc:
            db.add_log("WARN", "SCAN_QUOTA_EXCEEDED", f"Target='{target_raw}' Reason={exc}", user_id=uid)
            return jsonify({"error": str(exc)}), 429
        except ValidationError as exc:
            return jsonify({"valid": False, "error": str(exc)}), 400

    def _launch_scan_job(
        target_raw: str,
        port_spec: str,
        protocol: object,
        note: str,
        speed: str,
        timeout: object,
        max_workers: object,
        owner_uid=None,
        actor_email: str = "",
        visitor_ip: str = "unknown",
        user_agent: str = "",
    ) -> ScanJob:
        settings = db.get_settings()
        configured_cap = min(int(settings.get("max_workers", MAX_WORKERS_LIMIT)), MAX_WORKERS_LIMIT)
        restrict_priv = bool(settings.get("restrict_private_only", False))
        ports = parse_ports(port_spec)

        if owner_uid is not None and int(owner_uid) > 0:
            owner_user = db.get_user(int(owner_uid))
            if owner_user:
                if not owner_user.get("allow_public_scan", True):
                    restrict_priv = True
                max_p = int(owner_user.get("max_ports_limit") or 0)
                if max_p > 0 and len(ports) > max_p:
                    raise ValidationError(f"Your account policy limits scans to {max_p} port(s) per scan.")
                daily_lim = int(owner_user.get("daily_scan_limit") or 0)
                if daily_lim > 0 and db.get_user_daily_scan_count(int(owner_uid)) >= daily_lim:
                    raise PermissionError(f"Daily scan quota reached ({daily_lim} scan(s)/day).")

        target_info = resolve_target(
            target_raw,
            restrict_private_only=restrict_priv,
        )
        proto_key = validate_protocol(protocol)
        speed_key, resolved_timeout, resolved_workers = validate_scan_parameters(
            speed=speed,
            timeout=timeout,
            max_workers=max_workers,
            speed_profiles=SPEED_PROFILES,
            min_timeout=MIN_TIMEOUT_SEC,
            max_timeout=MAX_TIMEOUT_SEC,
            max_workers_limit=configured_cap,
        )

        def handle_complete(snap: Dict[str, object]):
            last_exc: Exception | None = None
            for attempt in range(2):
                try:
                    db_id = db.save_scan(snap, user_id=owner_uid)
                    db.add_log(
                        "INFO",
                        "SCAN_FINISHED",
                        f"Scan #{db_id} ({snap['target_ip']}) {snap['status']} in {snap['duration_sec']}s "
                        f"[Open={snap['open_count']}, Closed={snap['closed_count']}, Filtered={snap['filtered_count']}]",
                        user_id=owner_uid,
                    )
                    db.record_visit(
                        event="SCAN_COMPLETED",
                        visitor_ip=visitor_ip,
                        user_email=actor_email,
                        user_agent=user_agent,
                        details=f"Target {snap['target_ip']} ({port_spec}) · {snap['open_count']} open ({snap['status']})",
                    )
                    logger.info(
                        "Completed scan %s -> db #%s target=%s status=%s open=%s",
                        snap["scan_id"], db_id, snap["target_ip"], snap["status"], snap["open_count"],
                    )
                    return db_id
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Attempt %d persisting scan %s failed: %s", attempt + 1, snap["scan_id"], exc)
            logger.exception("Failed persisting scan %s: %s", snap["scan_id"], last_exc)
            try:
                db.add_log(
                    "ERROR",
                    "SCAN_SAVE_FAILED",
                    f"Scan ({snap['target_ip']} / {port_spec}) finished but could not save to history: {last_exc}",
                    user_id=owner_uid,
                )
            except Exception:
                pass
            return None

        job = ScanJob(
            target_info=target_info,
            ports=ports,
            port_spec=port_spec,
            protocol=proto_key,
            note=note,
            speed=speed_key,
            timeout=resolved_timeout,
            max_workers=resolved_workers,
            owner_user_id=owner_uid,
            on_complete=handle_complete,
        )
        scan_manager.register(job)
        scope = "PRIVATE/LOCAL" if target_info["is_private_or_local"] else "PUBLIC_AUTHORIZED"
        db.add_log(
            "INFO",
            "SCAN_STARTED",
            f"Started {speed_key} {proto_key} [{scope}] scan on {target_info['target_ip']} ({target_info['hostname']}) "
            f"for {len(ports)} port(s)",
            user_id=owner_uid,
        )
        logger.info("Started scan %s on %s (%d ports)", job.scan_id, target_info["target_ip"], len(ports))
        return job

    @app.route("/api/scans", methods=["POST"])
    def api_start_scan():
        """Validate input, enforce target authorization policy, and launch an async scan."""
        data: Dict[str, object] = request.get_json(silent=True) or {}
        if not data.get("authorized", False):
            return jsonify({
                "error": "Please confirm that you are authorized to scan the target network or host."
            }), 400

        settings = db.get_settings()
        target_raw = str(data.get("target", "")).strip()
        port_spec = str(data.get("ports", settings.get("default_port_range", "80"))).strip()
        uid = _scoped_user_id()
        actor = _current_actor()
        vip = _visitor_ip()
        ua = request.headers.get("User-Agent", "")
        try:
            job = _launch_scan_job(
                target_raw=target_raw,
                port_spec=port_spec,
                protocol=data.get("protocol", "TCP"),
                note=str(data.get("note", "")).strip()[:160],
                speed=str(data.get("speed", "normal")),
                timeout=data.get("timeout", settings.get("default_timeout")),
                max_workers=data.get("max_workers"),
                owner_uid=uid,
                actor_email=actor,
                visitor_ip=vip,
                user_agent=ua,
            )
            _log_visit("SCAN_STARTED", details=f"Scanned {job.target_ip} ({port_spec})")
            return jsonify(job.snapshot()), 202
        except PermissionError as exc:
            db.add_log("WARN", "SCAN_QUOTA_EXCEEDED", f"Target='{target_raw}' Reason={exc}", user_id=uid)
            return jsonify({"error": str(exc)}), 429
        except ValidationError as exc:
            db.add_log("WARN", "SCAN_REJECTED", f"Target='{target_raw}' Reason={exc}", user_id=uid)
            logger.warning("Rejected scan request for '%s': %s", target_raw, exc)
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/scans/batch", methods=["POST"])
    def api_start_batch_scan():
        """Validate and launch scans across multiple authorized targets (max 20)."""
        data: Dict[str, object] = request.get_json(silent=True) or {}
        if not data.get("authorized", False):
            return jsonify({
                "error": "Please confirm authorization before launching a batch scan."
            }), 400

        raw_targets = data.get("targets", [])
        if isinstance(raw_targets, str):
            raw_targets = [t.strip() for t in raw_targets.replace("\n", ",").split(",") if t.strip()]
        if not isinstance(raw_targets, list) or not raw_targets:
            return jsonify({"error": "Provide at least one target IP or hostname."}), 400
        if len(raw_targets) > 20:
            return jsonify({"error": "Batch scan is limited to 20 targets at a time."}), 400

        settings = db.get_settings()
        port_spec = str(data.get("ports", settings.get("default_port_range", "80"))).strip()
        uid = _scoped_user_id()
        actor = _current_actor()
        vip = _visitor_ip()
        ua = request.headers.get("User-Agent", "")
        jobs = []
        errors = []
        for target_raw in raw_targets:
            try:
                job = _launch_scan_job(
                    target_raw=str(target_raw).strip(),
                    port_spec=port_spec,
                    protocol=data.get("protocol", "TCP"),
                    note=str(data.get("note", "Batch Scan")).strip()[:160],
                    speed=str(data.get("speed", "normal")),
                    timeout=data.get("timeout", settings.get("default_timeout")),
                    max_workers=data.get("max_workers"),
                    owner_uid=uid,
                    actor_email=actor,
                    visitor_ip=vip,
                    user_agent=ua,
                )
                _log_visit("SCAN_STARTED", details=f"Batch scanned {job.target_ip} ({port_spec})")
                jobs.append(job.snapshot())
            except (ValidationError, PermissionError) as exc:
                errors.append({"target": str(target_raw), "error": str(exc)})

        if not jobs:
            return jsonify({"error": errors[0]["error"] if errors else "No valid targets."}), 400
        return jsonify({"jobs": jobs, "errors": errors}), 202

    @app.route("/api/scans/<scan_id>/status", methods=["GET"])
    def api_scan_status(scan_id: str):
        """Poll live progress of an in-memory scan job."""
        job = scan_manager.get(scan_id)
        uid = _scoped_user_id()
        if job is None or (uid is not None and job.owner_user_id != uid):
            return jsonify({"error": "Active scan job not found."}), 404
        include_results = request.args.get("include_results", "0") == "1"
        return jsonify(job.snapshot(include_results=include_results))

    @app.route("/api/scans/<scan_id>/stop", methods=["POST"])
    def api_stop_scan(scan_id: str):
        """Stop an active scan gracefully."""
        job = scan_manager.get(scan_id)
        uid = _scoped_user_id()
        if job is None or (uid is not None and job.owner_user_id != uid):
            return jsonify({"error": "Scan job not found."}), 404
        scan_manager.stop(scan_id)
        db.add_log("INFO", "SCAN_STOPPED", f"User requested stop for scan {scan_id}", user_id=uid)
        logger.info("Stop requested for scan %s", scan_id)
        return jsonify(job.snapshot())

    @app.route("/api/history", methods=["GET"])
    def api_history():
        """List saved scans from SQLite scoped to active user."""
        return jsonify({"scans": db.list_scans(limit=200, user_id=_scoped_user_id())})

    @app.route("/api/history/<int:db_scan_id>", methods=["GET"])
    def api_history_detail(db_scan_id: int):
        """Return full saved scan details, ports, and security insights."""
        scan = db.get_scan(db_scan_id, user_id=_scoped_user_id())
        if scan is None:
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify(scan)

    @app.route("/api/history/<int:db_scan_id>", methods=["DELETE"])
    def api_delete_scan(db_scan_id: int):
        """Delete a single saved scan record."""
        uid = _scoped_user_id()
        deleted = db.delete_scan(db_scan_id, user_id=uid)
        if not deleted:
            return jsonify({"error": "Scan record not found."}), 404
        db.add_log("INFO", "HISTORY_DELETED", f"Deleted scan record #{db_scan_id}", user_id=uid)
        return jsonify({"deleted": True, "id": db_scan_id})

    @app.route("/api/history/<int:db_scan_id>/note", methods=["PATCH"])
    def api_update_note(db_scan_id: int):
        """Update custom label/note on a saved scan."""
        data = request.get_json(silent=True) or {}
        note = str(data.get("note", ""))
        if not db.update_scan_note(db_scan_id, note, user_id=_scoped_user_id()):
            return jsonify({"error": "Scan record not found."}), 404
        return jsonify({"updated": True, "id": db_scan_id, "note": note.strip()[:160]})

    @app.route("/api/compare", methods=["GET"])
    def api_compare():
        """Compare two saved scans to highlight newly opened/closed ports."""
        base_id = request.args.get("base", type=int)
        target_id = request.args.get("target", type=int)
        if not base_id or not target_id:
            return jsonify({"error": "Provide both 'base' and 'target' scan IDs."}), 400
        diff = db.compare_scans(base_id, target_id, user_id=_scoped_user_id())
        if diff is None:
            return jsonify({"error": "One or both selected scan records were not found."}), 404
        return jsonify(diff)

    @app.route("/api/discover", methods=["POST"])
    def api_discover():
        """Discover active hosts on a local/private IPv4 subnet."""
        data = request.get_json(silent=True) or {}
        subnet = data.get("subnet")
        try:
            result = discover_subnet(subnet_cidr=subnet)
            db.add_log(
                "INFO",
                "SUBNET_DISCOVERY",
                f"Discovered {result['online_count']} host(s) in {result['subnet']} ({result['duration_sec']}s)",
            )
            _log_visit("DISCOVERY_RUN", details=f"Discovered {result['subnet']} ({result['online_count']} host(s))")
            return jsonify(result)
        except PermissionError as exc:
            db.add_log("WARN", "SCAN_QUOTA_EXCEEDED", f"Target='{target_raw}' Reason={exc}", user_id=uid)
            return jsonify({"error": str(exc)}), 429
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/discover/default", methods=["GET"])
    def api_discover_default():
        """Return detected local /24 subnet suggestion."""
        return jsonify({"subnet": detect_local_subnet()})

    @app.route("/api/schedules", methods=["GET", "POST"])
    def api_schedules():
        """List or create recurring port monitoring schedules."""
        uid = _scoped_user_id()
        if request.method == "GET":
            return jsonify({"schedules": db.list_schedules(user_id=uid)})

        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        port_spec = str(data.get("ports", "80,443")).strip()
        speed = str(data.get("speed", "normal"))
        protocol = data.get("protocol", "TCP")
        try:
            interval = int(data.get("interval_minutes", 60))
        except (TypeError, ValueError):
            return jsonify({"error": "Interval must be an integer (minutes)."}), 400
        if interval < 1 or interval > 10080:
            return jsonify({"error": "Interval must be between 1 and 10080 minutes."}), 400

        settings = db.get_settings()
        try:
            resolve_target(target, restrict_private_only=bool(settings.get("restrict_private_only", False)))
            parse_ports(port_spec)
            proto_key = validate_protocol(protocol)
            speed_key, _, _ = validate_scan_parameters(
                speed=speed,
                timeout=None,
                max_workers=None,
                speed_profiles=SPEED_PROFILES,
                min_timeout=MIN_TIMEOUT_SEC,
                max_timeout=MAX_TIMEOUT_SEC,
                max_workers_limit=MAX_WORKERS_LIMIT,
            )
        except PermissionError as exc:
            db.add_log("WARN", "SCAN_QUOTA_EXCEEDED", f"Target='{target_raw}' Reason={exc}", user_id=uid)
            return jsonify({"error": str(exc)}), 429
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        sched = db.create_schedule(target, port_spec, proto_key, speed_key, interval, user_id=uid)
        db.add_log("INFO", "SCHEDULE_CREATED", f"Schedule #{sched['id']} for {target} every {interval}m", user_id=uid)
        _log_visit("SCHEDULE_CREATED", details=f"Created monitor schedule for {target} ({port_spec})")
        return jsonify(sched), 201

    @app.route("/api/schedules/<int:sched_id>", methods=["PATCH", "DELETE"])
    def api_schedule_item(sched_id: int):
        """Enable/disable or delete a monitoring schedule."""
        uid = _scoped_user_id()
        if request.method == "DELETE":
            if not db.delete_schedule(sched_id, user_id=uid):
                return jsonify({"error": "Schedule not found."}), 404
            db.add_log("INFO", "SCHEDULE_DELETED", f"Deleted schedule #{sched_id}", user_id=uid)
            return jsonify({"deleted": True, "id": sched_id})

        data = request.get_json(silent=True) or {}
        updated = db.update_schedule(sched_id, bool(data.get("enabled", True)), user_id=uid)
        if updated is None:
            return jsonify({"error": "Schedule not found."}), 404
        return jsonify(updated)

    @app.route("/api/schedules/<int:sched_id>/run", methods=["POST"])
    def api_schedule_run_now(sched_id: int):
        """Trigger a scheduled scan immediately."""
        uid = _scoped_user_id()
        sched = db.get_schedule(sched_id, user_id=uid)
        if sched is None:
            return jsonify({"error": "Schedule not found."}), 404
        job = scheduler.trigger_schedule(sched)
        if job is None:
            return jsonify({"error": "Scheduled target failed safety validation."}), 400
        return jsonify(job.snapshot()), 202

    @app.route("/api/history", methods=["DELETE"])
    def api_clear_history():
        """Clear saved scan records scoped to active user."""
        uid = _scoped_user_id()
        count = db.clear_history(user_id=uid)
        db.add_log("INFO", "HISTORY_CLEARED", f"Cleared {count} scan record(s) from history", user_id=uid)
        return jsonify({"cleared": count})

    @app.route("/api/history/<int:db_scan_id>/export/<fmt>", methods=["GET"])
    def api_export_scan(db_scan_id: int, fmt: str):
        """Download scan results as CSV, TXT, JSON, or PDF."""
        fmt_key = fmt.strip().lower()
        if fmt_key not in EXPORTERS:
            return jsonify({"error": "Unsupported export format. Use csv, txt, json, or pdf."}), 400
        uid = _scoped_user_id()
        scan = db.get_scan(db_scan_id, user_id=uid)
        if scan is None:
            return jsonify({"error": "Scan record not found."}), 404

        payload, mime_type, filename = EXPORTERS[fmt_key](scan)
        db.add_log("INFO", "EXPORT", f"Exported scan #{db_scan_id} as {fmt_key.upper()}", user_id=uid)
        return Response(
            payload,
            mimetype=mime_type,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.route("/api/settings", methods=["GET", "PUT"])
    def api_settings():
        """Read or update scanner configuration settings."""
        if request.method == "GET":
            return jsonify(db.get_settings())
        payload = request.get_json(silent=True) or {}
        try:
            updated = db.update_settings(payload)
            db.add_log("INFO", "SETTINGS_UPDATED", "Updated scanner configuration settings", user_id=_scoped_user_id())
            return jsonify(updated)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/logs", methods=["GET"])
    def api_logs():
        """Return recent scan and security policy activity logs."""
        return jsonify({"logs": db.get_logs(limit=60, user_id=_scoped_user_id())})

    @app.route("/api/alerts/recent", methods=["GET"])
    def api_recent_alerts():
        """Return recent MONITOR_ALERT entries newer than since_id for live UI alerts."""
        since_id = request.args.get("since_id", default=0, type=int)
        return jsonify({"alerts": db.get_recent_alerts(since_id=since_id, user_id=_scoped_user_id())})

    @app.route("/api/ip-info", methods=["POST"])
    def api_ip_info():
        """Return ASN, ISP, and region metadata for an authorized IPv4/hostname."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        settings = db.get_settings()
        try:
            info = lookup_ip_info(
                target,
                restrict_private_only=bool(settings.get("restrict_private_only", False)),
            )
            return jsonify(info)
        except PermissionError as exc:
            db.add_log("WARN", "SCAN_QUOTA_EXCEEDED", f"Target='{target_raw}' Reason={exc}", user_id=uid)
            return jsonify({"error": str(exc)}), 429
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/diagnostics/ping", methods=["POST"])
    def api_diag_ping():
        """Run ICMP ping diagnostic against an authorized IPv4 or hostname."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        settings = db.get_settings()
        try:
            res = run_ping(
                target,
                count=int(data.get("count", 4)),
                restrict_private_only=bool(settings.get("restrict_private_only", False)),
            )
            _log_visit("PING_RUN", details=f"Pinged {target}")
            return jsonify(res)
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.route("/api/diagnostics/dns", methods=["POST"])
    def api_diag_dns():
        """Run DNS A/PTR/AAAA/MX/NS/TXT lookup for a hostname or IPv4."""
        data = request.get_json(silent=True) or {}
        target = str(data.get("target", "")).strip()
        try:
            res = run_dns_lookup(target)
            _log_visit("DNS_LOOKUP", details=f"DNS lookup for {target}")
            return jsonify(res)
        except ValidationError as exc:
            return jsonify({"error": str(exc)}), 400

    return app


def _is_netguard_running(target_host: str, port: int, fast: bool = False) -> bool:
    """Return True only if an active NetGuard HTTP server responds on target_host:port."""
    try:
        with urllib.request.urlopen(f"http://{target_host}:{port}/healthz", timeout=0.45) as resp:
            if resp.status == 200:
                payload = json.loads(resp.read().decode("utf-8", errors="ignore") or "{}")
                if isinstance(payload, dict) and payload.get("ok"):
                    return True
    except Exception:
        pass
    if fast:
        return False
    try:
        with urllib.request.urlopen(f"http://{target_host}:{port}/api/auth/status", timeout=1.0) as resp:
            if resp.status != 200:
                return False
            payload = json.loads(resp.read().decode("utf-8", errors="ignore") or "{}")
            return isinstance(payload, dict) and "has_admin" in payload
    except Exception:
        return False


def _can_bind_port(bind_host: str, port: int) -> bool:
    """Return True if bind_host:port can be bound cleanly on this machine."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((bind_host, port))
        return True
    except OSError:
        return False
    finally:
        try:
            probe.close()
        except OSError:
            pass


def _pick_available_port(bind_host: str, preferred_port: int) -> int:
    """Pick preferred_port if free, or find the next open local port."""
    for candidate in range(preferred_port, preferred_port + 20):
        if _can_bind_port(bind_host, candidate):
            return candidate
    return preferred_port


def _open_browser_url(url: str) -> bool:
    """Open URL in the default browser with Windows os.startfile fallback."""
    import webbrowser

    try:
        if webbrowser.open(url, new=2):
            return True
    except Exception:
        pass
    if os.name == "nt" and hasattr(os, "startfile"):
        try:
            os.startfile(url)
            return True
        except OSError:
            pass
    return False


if __name__ != "__main__":
    application = create_app()

if __name__ == "__main__":
    import sys
    import threading
    import time as _time

    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    target_host = "127.0.0.1" if host in ("0.0.0.0", "127.0.0.1") else host
    open_browser = os.environ.get("NETGUARD_OPEN_BROWSER", "").strip() == "1"
    open_path = os.environ.get("NETGUARD_OPEN_PATH", "/").strip() or "/"
    if not open_path.startswith("/"):
        open_path = "/" + open_path

    if open_browser and _is_netguard_running(target_host, port):
        target_url = f"http://{target_host}:{port}{open_path}"
        print(f"NetGuard is already running at {target_url}. Opening browser...", flush=True)
        _open_browser_url(target_url)
        _time.sleep(1.0)
        sys.exit(0)

    if "PORT" not in os.environ and not _can_bind_port(host, port):
        alt_port = _pick_available_port(host, port + 1)
        if alt_port != port:
            print(f"Port {port} is busy/unavailable; using port {alt_port} instead.", flush=True)
            port = alt_port

    target_url = f"http://{target_host}:{port}{open_path}"
    print(f"Starting NetGuard on {target_url} ...", flush=True)
    try:
        application = create_app(defer_init=True)
    except Exception as exc:
        logger = _configure_logging()
        logger.exception("Failed to initialize NetGuard: %s", exc)
        print(f"\n[ERROR] NetGuard failed to initialize: {exc}", flush=True)
        print("Check your .env DATABASE_URL / network connection or logs/scanner.log.", flush=True)
        sys.exit(1)

    if open_browser:

        def _open_when_ready() -> None:
            for _ in range(400):
                if _is_netguard_running(target_host, port, fast=True):
                    if _open_browser_url(target_url):
                        print(f"Browser opened: {target_url}", flush=True)
                    else:
                        print(f"Open manually in browser: {target_url}", flush=True)
                    return
                _time.sleep(0.05)

        threading.Thread(target=_open_when_ready, daemon=True).start()

    try:
        application.run(host=host, port=port, debug=False)
    except Exception as exc:
        logger = _configure_logging()
        logger.exception("Web server stopped with error: %s", exc)
        print(f"\n[ERROR] NetGuard server failed to start on {host}:{port}: {exc}", flush=True)
        sys.exit(1)
