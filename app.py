"""Flask web server for SecureFileWeb (Final Edition).

Features:
- Extension-preserving AES-256-GCM + Scrypt encryption (e.g. photo.jpg -> photo_encrypted.jpg)
- 2-step Login: Username + Password, followed by Security Question verification
- Forgot Password reset via Security Question (100% offline, Scrypt-hashed answers)
- Account Settings: Change Password & Update Security Question
- Admin-only Activity Log (with CSV export & Clear) and Manage Users panel
- Runs directly with installed Python (no virtual environment required)
"""

from __future__ import annotations

import io
import os
import secrets
import sqlite3
import webbrowser
from dataclasses import asdict
from pathlib import Path
from threading import Timer

from flask import Flask, Response, jsonify, render_template, request, send_file, session

from auth import (
    admin_required,
    hash_password,
    hash_security_answer,
    login_required,
    verify_password,
    verify_security_answer,
)
from database import Database
from securefile.config import SECURITY_QUESTIONS
from securefile.decryption import DecryptionError, decrypt_bytes
from securefile.encryption import (
    EncryptionError,
    build_decrypted_filename,
    build_encrypted_filename,
    encrypt_bytes,
)

BASE_DIR = Path(__file__).resolve().parent
INSTANCE_DIR = BASE_DIR / "instance"
INSTANCE_DIR.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    key_file = INSTANCE_DIR / ".secret_key"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))
app.secret_key = _load_or_create_secret_key()
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100 MB max upload

db = Database(INSTANCE_DIR / "securefile.db")


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/me")
def api_me():
    username = session.get("username")
    user = db.get_user_by_username(username) if username else None
    if username and not user:
        session.clear()
        username = None
    return jsonify(
        {
            "authenticated": bool(username),
            "username": user.username if user else None,
            "role": user.role if user else None,
            "security_question": user.security_question if user else "",
            "has_admin": db.has_admin(),
            "security_questions": SECURITY_QUESTIONS,
        }
    )


@app.post("/api/setup-admin")
def api_setup_admin():
    """One-time first-run setup to create the Administrator account."""
    if db.has_admin():
        return jsonify({"error": "Administrator account already exists. Please log in."}), 403

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    sec_q = str(data.get("security_question", "")).strip()
    sec_a = str(data.get("security_answer", "")).strip()

    if len(username) < 3:
        return jsonify({"error": "Admin username must be at least 3 characters."}), 400
    if len(password) < 8:
        return jsonify({"error": "Admin password must be at least 8 characters."}), 400
    if not sec_q or len(sec_a) < 2:
        return jsonify({"error": "Please choose a security question and provide an answer."}), 400

    try:
        pw_salt, pw_hash = hash_password(password)
        ans_salt, ans_hash = hash_security_answer(sec_a)
        user = db.create_user(
            username=username,
            salt=pw_salt,
            password_hash=pw_hash,
            security_question=sec_q,
            security_answer_salt=ans_salt,
            security_answer_hash=ans_hash,
            role="admin",
        )
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists."}), 409

    session.clear()
    session["username"] = user.username
    session["role"] = user.role
    return jsonify({"username": user.username, "role": user.role})


@app.post("/api/register")
def api_register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    sec_q = str(data.get("security_question", "")).strip()
    sec_a = str(data.get("security_answer", "")).strip()

    if len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400
    if not sec_q or len(sec_a) < 2:
        return jsonify({"error": "Please choose a security question and provide an answer."}), 400

    try:
        pw_salt, pw_hash = hash_password(password)
        ans_salt, ans_hash = hash_security_answer(sec_a)
        user = db.create_user(
            username=username,
            salt=pw_salt,
            password_hash=pw_hash,
            security_question=sec_q,
            security_answer_salt=ans_salt,
            security_answer_hash=ans_hash,
            role="user",
        )
    except sqlite3.IntegrityError:
        return jsonify({"error": "That username is already taken."}), 409

    session.clear()
    session["username"] = user.username
    session["role"] = user.role
    return jsonify({"username": user.username, "role": user.role})


@app.post("/api/login")
def api_login():
    """Step 1 of Login: verify username & password. Asks security question if one is set."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    user = db.get_user_by_username(username)
    if not user or not verify_password(password, user.salt, user.password_hash):
        return jsonify({"error": "Invalid username or password."}), 401

    # If the user has a security question saved, require Step 2 verification before creating full session
    if user.security_question and user.security_answer_hash:
        session.clear()
        session["pending_user_id"] = user.id
        return jsonify(
            {
                "require_security_question": True,
                "username": user.username,
                "security_question": user.security_question,
            }
        )

    # Legacy account without a security question yet
    session.clear()
    session["username"] = user.username
    session["role"] = user.role
    return jsonify(
        {
            "require_security_question": False,
            "username": user.username,
            "role": user.role,
        }
    )


@app.post("/api/login/verify-question")
def api_login_verify_question():
    """Step 2 of Login: verify the user's saved security question answer."""
    pending_id = session.get("pending_user_id")
    if not pending_id:
        return jsonify({"error": "Login session expired. Please enter your username and password again."}), 401

    data = request.get_json(silent=True) or {}
    answer = str(data.get("security_answer", "")).strip()
    if not answer:
        return jsonify({"error": "Please enter your answer."}), 400

    user = db.get_user_by_id(int(pending_id))
    if not user:
        session.clear()
        return jsonify({"error": "Account not found."}), 404

    if not verify_security_answer(answer, user.security_answer_salt, user.security_answer_hash):
        return jsonify({"error": "Incorrect security answer. Please try again."}), 401

    session.clear()
    session["username"] = user.username
    session["role"] = user.role
    return jsonify({"username": user.username, "role": user.role})


@app.post("/api/forgot/question")
def api_forgot_question():
    """Fetch the security question for a username to begin offline password reset."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    if not username:
        return jsonify({"error": "Please enter your username."}), 400

    user = db.get_user_by_username(username)
    if not user:
        return jsonify({"error": "No account found with that username."}), 404
    if not user.security_question or not user.security_answer_hash:
        return jsonify(
            {
                "error": "No security question is set for this account. Ask an Administrator to reset your password."
            }
        ), 400

    return jsonify({"username": user.username, "security_question": user.security_question})


@app.post("/api/forgot/reset")
def api_forgot_reset():
    """Verify security answer and set a new password (fresh Scrypt salt + hash)."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    answer = str(data.get("security_answer", "")).strip()
    new_password = str(data.get("new_password", ""))

    if not username or not answer or not new_password:
        return jsonify({"error": "All fields are required."}), 400
    if len(new_password) < 6:
        return jsonify({"error": "New password must be at least 6 characters."}), 400

    user = db.get_user_by_username(username)
    if not user:
        return jsonify({"error": "Account not found."}), 404
    if not verify_security_answer(answer, user.security_answer_salt, user.security_answer_hash):
        return jsonify({"error": "Incorrect security answer."}), 401

    pw_salt, pw_hash = hash_password(new_password)
    db.update_password(user.id, pw_salt, pw_hash)
    return jsonify({"message": "Password reset successfully! You can now log in with your new password."})


@app.post("/api/account/change-password")
@login_required
def api_change_password():
    data = request.get_json(silent=True) or {}
    current_pw = str(data.get("current_password", ""))
    new_pw = str(data.get("new_password", ""))

    if not current_pw or not new_pw:
        return jsonify({"error": "Current and new passwords are required."}), 400
    if len(new_pw) < 6:
        return jsonify({"error": "New password must be at least 6 characters."}), 400

    user = db.get_user_by_username(session["username"])
    if not user or not verify_password(current_pw, user.salt, user.password_hash):
        return jsonify({"error": "Current password is incorrect."}), 401

    pw_salt, pw_hash = hash_password(new_pw)
    db.update_password(user.id, pw_salt, pw_hash)
    return jsonify({"message": "Password updated successfully."})


@app.post("/api/account/security-question")
@login_required
def api_update_security_question():
    data = request.get_json(silent=True) or {}
    current_pw = str(data.get("current_password", ""))
    sec_q = str(data.get("security_question", "")).strip()
    sec_a = str(data.get("security_answer", "")).strip()

    if not current_pw or not sec_q or len(sec_a) < 2:
        return jsonify({"error": "Current password, question, and answer are required."}), 400

    user = db.get_user_by_username(session["username"])
    if not user or not verify_password(current_pw, user.salt, user.password_hash):
        return jsonify({"error": "Current password is incorrect."}), 401

    ans_salt, ans_hash = hash_security_answer(sec_a)
    db.update_security_qa(user.id, sec_q, ans_salt, ans_hash)
    return jsonify({"message": "Security question updated successfully.", "security_question": sec_q})


@app.post("/api/logout")
def api_logout():
    session.clear()
    return jsonify({"ok": True})


@app.post("/api/encrypt")
@login_required
def api_encrypt():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    output_name = (request.form.get("output_name", "") or "").strip()
    username = session["username"]

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please select a file to encrypt."}), 400
    if not password:
        return jsonify({"error": "Please enter a file encryption password."}), 400

    safe_in_name = Path(uploaded.filename).name
    if not output_name:
        output_name = build_encrypted_filename(safe_in_name)

    try:
        plaintext = uploaded.read()
        encrypted = encrypt_bytes(plaintext, password)
        msg = f"Encrypted successfully ({len(plaintext):,} bytes -> {len(encrypted):,} bytes)."
        db.add_activity_log(username, "ENCRYPT", safe_in_name, output_name, "SUCCESS", msg)
        return send_file(
            io.BytesIO(encrypted),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=output_name,
        )
    except (EncryptionError, OSError) as exc:
        err = str(exc)
        db.add_activity_log(username, "ENCRYPT", safe_in_name, "", "FAILED", err)
        return jsonify({"error": err}), 400


@app.post("/api/decrypt")
@login_required
def api_decrypt():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    output_name = (request.form.get("output_name", "") or "").strip()
    username = session["username"]

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please select an encrypted file."}), 400
    if not password:
        return jsonify({"error": "Please enter the decryption password."}), 400

    safe_in_name = Path(uploaded.filename).name
    if not output_name:
        output_name = build_decrypted_filename(safe_in_name)

    try:
        encrypted_data = uploaded.read()
        plaintext = decrypt_bytes(encrypted_data, password)
        msg = f"Decrypted and verified successfully ({len(plaintext):,} bytes recovered)."
        db.add_activity_log(username, "DECRYPT", safe_in_name, output_name, "SUCCESS", msg)
        return send_file(
            io.BytesIO(plaintext),
            mimetype="application/octet-stream",
            as_attachment=True,
            download_name=output_name,
        )
    except (DecryptionError, OSError) as exc:
        err = str(exc)
        db.add_activity_log(username, "DECRYPT", safe_in_name, "", "FAILED", err)
        return jsonify({"error": err}), 400


@app.get("/api/logs")
@admin_required
def api_logs():
    return jsonify({"logs": [asdict(r) for r in db.get_activity_logs()]})


@app.get("/api/logs/export")
@admin_required
def api_logs_export():
    csv_data = db.export_logs_csv()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=securefile_activity_log.csv"},
    )


@app.post("/api/logs/clear")
@admin_required
def api_logs_clear():
    db.clear_activity_logs()
    return jsonify({"ok": True})


@app.get("/api/admin/users")
@admin_required
def api_admin_list_users():
    return jsonify({"users": db.list_users()})


@app.post("/api/admin/users")
@admin_required
def api_admin_create_user():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    role = str(data.get("role", "user")).strip()
    sec_q = str(data.get("security_question", "")).strip() or SECURITY_QUESTIONS[0]
    sec_a = str(data.get("security_answer", "")).strip()

    if len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters."}), 400
    if len(password) < 6:
        return jsonify({"error": "Password must be at least 6 characters."}), 400
    if role not in ("user", "admin"):
        return jsonify({"error": "Role must be 'user' or 'admin'."}), 400
    if len(sec_a) < 2:
        return jsonify({"error": "Please provide a security answer for this account."}), 400

    try:
        pw_salt, pw_hash = hash_password(password)
        ans_salt, ans_hash = hash_security_answer(sec_a)
        user = db.create_user(username, pw_salt, pw_hash, sec_q, ans_salt, ans_hash, role=role)
    except sqlite3.IntegrityError:
        return jsonify({"error": "That username already exists."}), 409

    return jsonify({"id": user.id, "username": user.username, "role": user.role})


@app.post("/api/admin/users/<int:user_id>/reset-password")
@admin_required
def api_admin_reset_password(user_id: int):
    data = request.get_json(silent=True) or {}
    new_pw = str(data.get("new_password", ""))
    if len(new_pw) < 6:
        return jsonify({"error": "New password must be at least 6 characters."}), 400
    user = db.get_user_by_id(user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404
    pw_salt, pw_hash = hash_password(new_pw)
    db.update_password(user.id, pw_salt, pw_hash)
    return jsonify({"message": f"Password reset for {user.username}."})


@app.post("/api/admin/users/<int:user_id>/rename")
@admin_required
def api_admin_rename_user(user_id: int):
    data = request.get_json(silent=True) or {}
    new_username = str(data.get("new_username", "")).strip()
    if len(new_username) < 3:
        return jsonify({"error": "New username must be at least 3 characters."}), 400
    user = db.get_user_by_id(user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404
    try:
        db.rename_user(user.id, new_username)
    except sqlite3.IntegrityError:
        return jsonify({"error": "That username is already taken."}), 409
    if session.get("username") == user.username:
        session["username"] = new_username
    return jsonify({"message": f"Renamed to {new_username}."})


@app.delete("/api/admin/users/<int:user_id>")
@admin_required
def api_admin_delete_user(user_id: int):
    user = db.get_user_by_id(user_id)
    if not user:
        return jsonify({"error": "User not found."}), 404
    if user.role == "admin" and db.count_admins() <= 1:
        return jsonify({"error": "Cannot delete the last remaining Administrator account."}), 400
    db.delete_user(user.id)
    return jsonify({"message": f"Deleted user {user.username}."})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    url = f"http://127.0.0.1:{port}"
    print(f"SecureFileWeb running at {url}")
    print(f"SQLite database: {INSTANCE_DIR / 'securefile.db'}")
    Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=port, debug=False)
