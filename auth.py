"""Authentication & hashing module using Scrypt + per-user random salt."""

from __future__ import annotations

import hmac
import os
from functools import wraps

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from securefile.config import KEY_LENGTH, SALT_SIZE, SCRYPT_N, SCRYPT_P, SCRYPT_R


def hash_secret(secret: str) -> tuple[str, str]:
    """Hash a password or security answer with a fresh 16-byte random salt using Scrypt."""
    if not secret:
        raise ValueError("Secret value cannot be empty.")
    salt = os.urandom(SALT_SIZE)
    kdf = Scrypt(salt=salt, length=KEY_LENGTH, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    derived = kdf.derive(secret.encode("utf-8"))
    return salt.hex(), derived.hex()


def verify_secret(secret: str, salt_hex: str, expected_hash_hex: str) -> bool:
    """Verify a password or security answer against stored (salt_hex, hash_hex) in constant time."""
    if not secret or not salt_hex or not expected_hash_hex:
        return False
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hash_hex)
    except ValueError:
        return False

    kdf = Scrypt(salt=salt, length=KEY_LENGTH, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    candidate = kdf.derive(secret.encode("utf-8"))
    return hmac.compare_digest(candidate, expected)


def normalize_answer(answer: str) -> str:
    """Normalize security question answers so capitalization or extra spaces don't lock users out."""
    return " ".join(answer.strip().lower().split())


def hash_password(password: str) -> tuple[str, str]:
    return hash_secret(password)


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    return verify_secret(password, salt_hex, expected_hash_hex)


def hash_security_answer(answer: str) -> tuple[str, str]:
    return hash_secret(normalize_answer(answer))


def verify_security_answer(answer: str, salt_hex: str, expected_hash_hex: str) -> bool:
    return verify_secret(normalize_answer(answer), salt_hex, expected_hash_hex)


def login_required(fn):
    """Flask decorator ensuring a fully authenticated session (password + security question)."""
    from flask import jsonify, session

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("username"):
            return jsonify({"error": "Authentication required. Please log in."}), 401
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    """Flask decorator ensuring an authenticated administrator session."""
    from flask import jsonify, session

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("username"):
            return jsonify({"error": "Authentication required. Please log in."}), 401
        if session.get("role") != "admin":
            return jsonify({"error": "Administrator access required."}), 403
        return fn(*args, **kwargs)

    return wrapper
