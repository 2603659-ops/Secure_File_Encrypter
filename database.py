"""SQLite database layer for SecureFileWeb: users (with security Q&A) and activity logs."""

from __future__ import annotations

import csv
import io
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class UserRecord:
    id: int
    username: str
    salt: str
    password_hash: str
    security_question: str
    security_answer_salt: str
    security_answer_hash: str
    role: str
    created_at: str


@dataclass(frozen=True)
class ActivityLogRecord:
    id: int
    timestamp: str
    username: str
    operation: str
    input_file: str
    output_file: str
    status: str
    message: str


class Database:
    """Manages SQLite persistence in instance/securefile.db."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    salt TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    security_question TEXT NOT NULL DEFAULT '',
                    security_answer_salt TEXT NOT NULL DEFAULT '',
                    security_answer_hash TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
                    created_at TEXT NOT NULL
                )
                """
            )
            # Migrate older databases safely if missing security question columns
            existing_cols = {
                row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            for col in ("security_question", "security_answer_salt", "security_answer_hash"):
                if col not in existing_cols:
                    conn.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS activity_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    username TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    input_file TEXT NOT NULL,
                    output_file TEXT NOT NULL,
                    status TEXT NOT NULL,
                    message TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def has_admin(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone()
            return row is not None

    def create_user(
        self,
        username: str,
        salt: str,
        password_hash: str,
        security_question: str,
        security_answer_salt: str,
        security_answer_hash: str,
        role: str = "user",
    ) -> UserRecord:
        if role not in ("user", "admin"):
            raise ValueError("Invalid role.")
        now = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        clean_username = username.strip()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (
                    username, salt, password_hash,
                    security_question, security_answer_salt, security_answer_hash,
                    role, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_username,
                    salt,
                    password_hash,
                    security_question.strip(),
                    security_answer_salt,
                    security_answer_hash,
                    role,
                    now,
                ),
            )
            conn.commit()
            user_id = int(cursor.lastrowid)
        return UserRecord(
            user_id,
            clean_username,
            salt,
            password_hash,
            security_question.strip(),
            security_answer_salt,
            security_answer_hash,
            role,
            now,
        )

    def _row_to_user(self, row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            id=row["id"],
            username=row["username"],
            salt=row["salt"],
            password_hash=row["password_hash"],
            security_question=row["security_question"],
            security_answer_salt=row["security_answer_salt"],
            security_answer_hash=row["security_answer_hash"],
            role=row["role"],
            created_at=row["created_at"],
        )

    def get_user_by_username(self, username: str) -> UserRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username.strip(),),
            ).fetchone()
            return self._row_to_user(row) if row else None

    def get_user_by_id(self, user_id: int) -> UserRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row) if row else None

    def list_users(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, role, security_question, created_at FROM users ORDER BY id ASC"
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "username": r["username"],
                    "role": r["role"],
                    "has_security_question": bool(r["security_question"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def update_password(self, user_id: int, salt: str, password_hash: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET salt = ?, password_hash = ? WHERE id = ?",
                (salt, password_hash, user_id),
            )
            conn.commit()

    def update_security_qa(
        self,
        user_id: int,
        security_question: str,
        answer_salt: str,
        answer_hash: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET security_question = ?, security_answer_salt = ?, security_answer_hash = ?
                WHERE id = ?
                """,
                (security_question.strip(), answer_salt, answer_hash, user_id),
            )
            conn.commit()

    def rename_user(self, user_id: int, new_username: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET username = ? WHERE id = ?",
                (new_username.strip(), user_id),
            )
            conn.commit()

    def delete_user(self, user_id: int) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()

    def count_admins(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'").fetchone()
            return int(row["cnt"]) if row else 0

    def add_activity_log(
        self,
        username: str,
        operation: str,
        input_file: str,
        output_file: str,
        status: str,
        message: str,
    ) -> None:
        now = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO activity_logs (timestamp, username, operation, input_file, output_file, status, message)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now, username, operation.upper(), input_file, output_file or "-", status.upper(), message),
            )
            conn.commit()

    def get_activity_logs(self) -> list[ActivityLogRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, timestamp, username, operation, input_file, output_file, status, message
                FROM activity_logs
                ORDER BY id DESC
                """
            ).fetchall()
            return [
                ActivityLogRecord(
                    id=r["id"],
                    timestamp=r["timestamp"],
                    username=r["username"],
                    operation=r["operation"],
                    input_file=r["input_file"],
                    output_file=r["output_file"],
                    status=r["status"],
                    message=r["message"],
                )
                for r in rows
            ]

    def clear_activity_logs(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM activity_logs")
            conn.commit()

    def export_logs_csv(self) -> str:
        logs = self.get_activity_logs()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Timestamp", "Username", "Operation", "Input File", "Output File", "Status", "Message"])
        for log in logs:
            writer.writerow([
                log.id,
                log.timestamp,
                log.username,
                log.operation,
                log.input_file,
                log.output_file,
                log.status,
                log.message,
            ])
        return buf.getvalue()
