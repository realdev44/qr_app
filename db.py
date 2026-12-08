"""SQLite (WAL mode) persistence layer for messages, media metadata, and admin sessions."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any


class VaultDB:
    def __init__(self, db_path: Path, uploads_dir: Path) -> None:
        self.db_path = db_path
        self.uploads_dir = uploads_dir
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    signed_key TEXT UNIQUE NOT NULL,
                    public_url TEXT NOT NULL,
                    palette TEXT NOT NULL,
                    title TEXT NOT NULL,
                    doc_json TEXT NOT NULL,
                    pin_hash TEXT,
                    max_scans INTEGER,
                    scan_count INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_updated ON messages(updated_at DESC);

                CREATE TABLE IF NOT EXISTS media (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    mime TEXT NOT NULL,
                    width INTEGER,
                    height INTEGER,
                    size_bytes INTEGER,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_sessions (
                    token_hash TEXT PRIMARY KEY,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                """
            )
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    # -----------------------------------------------------------------------
    # Admin Sessions
    # -----------------------------------------------------------------------
    def create_session(self, token_hash: str, ttl_seconds: int) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (now,))
            conn.execute(
                "INSERT INTO admin_sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)",
                (token_hash, now, now + ttl_seconds),
            )

    def has_valid_session(self, token_hash: str) -> bool:
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM admin_sessions WHERE token_hash = ? AND expires_at > ?",
                (token_hash, now),
            ).fetchone()
            return row is not None

    def delete_session(self, token_hash: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (token_hash,))

    def delete_all_sessions(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM admin_sessions")
            return cur.rowcount

    # -----------------------------------------------------------------------
    # Media
    # -----------------------------------------------------------------------
    def save_media(self, media_id: str, filename: str, mime: str, width: int, height: int, size_bytes: int) -> None:
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO media (id, filename, mime, width, height, size_bytes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (media_id, filename, mime, width, height, size_bytes, now),
            )

    def get_media(self, media_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM media WHERE id = ?", (media_id,)).fetchone()
            return dict(row) if row else None

    def cleanup_orphan_media(self) -> int:
        """Delete media records & files on disk no longer referenced by any message."""
        with self._connect() as conn:
            rows = conn.execute("SELECT doc_json FROM messages").fetchall()
            used_ids: set[str] = set()
            for r in rows:
                try:
                    doc = json.loads(r["doc_json"])
                    for blk in doc.get("blocks", []):
                        if blk.get("type") == "image" and blk.get("media_id"):
                            used_ids.add(blk["media_id"])
                except Exception:
                    continue
            media_rows = conn.execute("SELECT id, filename FROM media").fetchall()
            uploads_root = self.uploads_dir.resolve()
            removed = 0
            for mr in media_rows:
                if mr["id"] not in used_ids:
                    conn.execute("DELETE FROM media WHERE id = ?", (mr["id"],))
                    fp = (uploads_root / mr["filename"]).resolve()
                    if fp.is_relative_to(uploads_root) and fp.exists():
                        try:
                            fp.unlink()
                        except OSError:
                            pass
                    removed += 1
            return removed

    # -----------------------------------------------------------------------
    # Messages
    # -----------------------------------------------------------------------
    def create_message(
        self,
        msg_id: str,
        signed_key: str,
        public_url: str,
        palette: str,
        doc: dict[str, Any],
        pin_hash: str | None,
        max_scans: int | None,
        expires_at: int | None,
    ) -> dict[str, Any]:
        now = int(time.time())
        doc_json = json.dumps(doc, ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO messages (
                    id, signed_key, public_url, palette, title, doc_json,
                    pin_hash, max_scans, scan_count, expires_at, revoked, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
                """,
                (msg_id, signed_key, public_url, palette, doc["title"], doc_json, pin_hash, max_scans, expires_at, now, now),
            )
        return self.get_message(msg_id)  # type: ignore[return-value]

    def update_message(
        self,
        msg_id: str,
        public_url: str,
        palette: str,
        doc: dict[str, Any],
        pin_hash: str | None,
        clear_pin: bool,
        max_scans: int | None,
        expires_at: int | None,
        revoked: bool,
    ) -> dict[str, Any] | None:
        now = int(time.time())
        doc_json = json.dumps(doc, ensure_ascii=False)
        with self._connect() as conn:
            existing = conn.execute("SELECT pin_hash FROM messages WHERE id = ?", (msg_id,)).fetchone()
            if not existing:
                return None
            final_pin_hash = None if clear_pin else (pin_hash if pin_hash is not None else existing["pin_hash"])
            conn.execute(
                """
                UPDATE messages SET
                    public_url = ?, palette = ?, title = ?, doc_json = ?,
                    pin_hash = ?, max_scans = ?, expires_at = ?, revoked = ?, updated_at = ?
                WHERE id = ?
                """,
                (public_url, palette, doc["title"], doc_json, final_pin_hash, max_scans, expires_at, int(revoked), now, msg_id),
            )
        self.cleanup_orphan_media()
        return self.get_message(msg_id)

    def delete_message(self, msg_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.cleanup_orphan_media()
        return deleted

    def _serialize_row(self, row: sqlite3.Row) -> dict[str, Any]:
        doc = json.loads(row["doc_json"])
        return {
            "id": row["id"],
            "signed_key": row["signed_key"],
            "public_url": row["public_url"],
            "palette": row["palette"],
            "title": row["title"],
            "doc": doc,
            "has_pin": row["pin_hash"] is not None,
            "max_scans": row["max_scans"],
            "scan_count": row["scan_count"],
            "expires_at": row["expires_at"],
            "revoked": bool(row["revoked"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_messages(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM messages ORDER BY updated_at DESC").fetchall()
            return [self._serialize_row(r) for r in rows]

    def get_message(self, msg_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
            return self._serialize_row(row) if row else None

    def get_message_raw(self, msg_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
            return dict(row) if row else None

    def try_consume_scan(self, msg_id: str) -> tuple[str, dict[str, Any] | None]:
        """Atomically check availability and increment scan_count if unlocked.

        Returns (status, serialized_msg) where status is one of:
        'ok', 'not_found', 'revoked', 'expired', 'exhausted'.
        """
        now = int(time.time())
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
            if not row:
                conn.rollback()
                return "not_found", None
            if row["revoked"]:
                conn.rollback()
                return "revoked", None
            if row["expires_at"] is not None and row["expires_at"] <= now:
                conn.rollback()
                return "expired", None
            if row["max_scans"] is not None and row["scan_count"] >= row["max_scans"]:
                conn.rollback()
                return "exhausted", None
            conn.execute("UPDATE messages SET scan_count = scan_count + 1 WHERE id = ?", (msg_id,))
            updated = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
            conn.commit()
            return "ok", self._serialize_row(updated)
