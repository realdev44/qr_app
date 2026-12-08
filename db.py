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

                CREATE TABLE IF NOT EXISTS access_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    ip TEXT NOT NULL,
                    ip_source TEXT NOT NULL DEFAULT 'peer',
                    country TEXT NOT NULL DEFAULT '',
                    cf_ray TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    message_id TEXT,
                    outcome TEXT NOT NULL DEFAULT '',
                    duration_ms INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_access_logs_ts ON access_logs(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_access_logs_ip_ts ON access_logs(ip, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_access_logs_msg_ts ON access_logs(message_id, ts DESC);
                CREATE INDEX IF NOT EXISTS idx_access_logs_event_ts ON access_logs(event_type, ts DESC);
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

    # -----------------------------------------------------------------------
    # Access & IP Logs
    # -----------------------------------------------------------------------
    @staticmethod
    def _build_access_log_where(
        *,
        alias: str = "",
        ip: str | None = None,
        message_id: str | None = None,
        event_type: str | None = None,
        days: int | None = None,
    ) -> tuple[str, list[Any]]:
        prefix = f"{alias}." if alias else ""
        clauses: list[str] = []
        params: list[Any] = []
        if ip:
            clauses.append(f"{prefix}ip = ?")
            params.append(ip)
        if message_id:
            clauses.append(f"{prefix}message_id = ?")
            params.append(message_id)
        if event_type:
            clauses.append(f"{prefix}event_type = ?")
            params.append(event_type)
        if days is not None and days > 0:
            cutoff = int(time.time()) - days * 86400
            clauses.append(f"{prefix}ts >= ?")
            params.append(cutoff)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def record_access_log(
        self,
        *,
        event_type: str,
        method: str,
        path: str,
        status: int,
        ip: str,
        ip_source: str = "peer",
        country: str = "",
        cf_ray: str = "",
        user_agent: str = "",
        message_id: str | None = None,
        outcome: str = "",
        duration_ms: int = 0,
        max_rows: int = 50_000,
        retention_days: int = 90,
    ) -> int:
        """Persist an access event, enforce bounded retention, and return total hits for this IP."""
        now = int(time.time())
        max_rows = max(1, int(max_rows))
        retention_days = max(1, int(retention_days))
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO access_logs (
                    ts, event_type, method, path, status, ip, ip_source,
                    country, cf_ray, user_agent, message_id, outcome, duration_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    event_type,
                    method,
                    path,
                    status,
                    ip,
                    ip_source,
                    country,
                    cf_ray,
                    user_agent,
                    message_id,
                    outcome,
                    duration_ms,
                ),
            )
            row_id = cur.lastrowid or 0
            if max_rows <= 200 or row_id % 100 == 0:
                cutoff_ts = now - retention_days * 86400
                conn.execute("DELETE FROM access_logs WHERE ts < ?", (cutoff_ts,))
                cutoff_row = conn.execute(
                    "SELECT id FROM access_logs ORDER BY id DESC LIMIT 1 OFFSET ?",
                    (max_rows,),
                ).fetchone()
                if cutoff_row is not None:
                    conn.execute("DELETE FROM access_logs WHERE id <= ?", (cutoff_row["id"],))
            row = conn.execute("SELECT COUNT(*) AS cnt FROM access_logs WHERE ip = ?", (ip,)).fetchone()
            return int(row["cnt"]) if row else 0

    def get_access_log_summary(
        self,
        *,
        message_id: str | None = None,
        days: int | None = None,
    ) -> dict[str, Any]:
        """Return aggregate access counters optionally filtered by message_id and recency."""
        where_sql, params = self._build_access_log_where(message_id=message_id, days=days)
        with self._connect() as conn:
            row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_events,
                    COUNT(DISTINCT ip) AS unique_ips,
                    COALESCE(SUM(CASE WHEN event_type = 'page_visit' THEN 1 ELSE 0 END), 0) AS page_visits,
                    COALESCE(SUM(CASE WHEN event_type = 'scan' AND outcome = 'ok' THEN 1 ELSE 0 END), 0) AS scans_ok,
                    COALESCE(SUM(CASE WHEN event_type = 'scan' AND outcome NOT IN ('ok', 'pin_required') THEN 1 ELSE 0 END), 0) AS scans_failed,
                    COALESCE(SUM(CASE WHEN event_type = 'admin_login' AND outcome != 'ok' THEN 1 ELSE 0 END), 0) AS admin_login_failed,
                    MAX(ts) AS last_event_at
                FROM access_logs
                {where_sql}
                """,
                params,
            ).fetchone()
        return {
            "total_events": int(row["total_events"]) if row else 0,
            "unique_ips": int(row["unique_ips"]) if row else 0,
            "page_visits": int(row["page_visits"]) if row else 0,
            "scans_ok": int(row["scans_ok"]) if row else 0,
            "scans_failed": int(row["scans_failed"]) if row else 0,
            "admin_login_failed": int(row["admin_login_failed"]) if row else 0,
            "last_event_at": row["last_event_at"] if row else None,
        }

    def list_access_visitors(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        message_id: str | None = None,
        q: str = "",
        days: int | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate per-IP access counts, latest Cloudflare country/source, and user agent."""
        where_sql, params = self._build_access_log_where(message_id=message_id, days=days)
        search_sql = ""
        search_params: list[Any] = []
        q_clean = q.strip().lower()
        if q_clean:
            escaped = q_clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{escaped}%"
            search_sql = (
                "WHERE (LOWER(a.ip) LIKE ? ESCAPE '\\' "
                "OR LOWER(l.country) LIKE ? ESCAPE '\\' "
                "OR LOWER(l.user_agent) LIKE ? ESCAPE '\\')"
            )
            search_params = [like, like, like]

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                WITH filtered AS (
                    SELECT * FROM access_logs
                    {where_sql}
                ),
                agg AS (
                    SELECT
                        ip,
                        COUNT(*) AS total_hits,
                        SUM(CASE WHEN event_type = 'page_visit' THEN 1 ELSE 0 END) AS page_visits,
                        SUM(CASE WHEN event_type = 'scan' AND outcome = 'ok' THEN 1 ELSE 0 END) AS scans_ok,
                        SUM(CASE WHEN event_type = 'scan' AND outcome NOT IN ('ok', 'pin_required') THEN 1 ELSE 0 END) AS scans_failed,
                        COUNT(DISTINCT CASE WHEN message_id IS NOT NULL AND message_id != '' THEN message_id END) AS unique_messages,
                        MIN(ts) AS first_seen,
                        MAX(ts) AS last_seen,
                        MAX(id) AS last_id
                    FROM filtered
                    GROUP BY ip
                )
                SELECT
                    a.ip,
                    l.ip_source,
                    l.country,
                    a.total_hits,
                    a.page_visits,
                    a.scans_ok,
                    a.scans_failed,
                    a.unique_messages,
                    a.first_seen,
                    a.last_seen,
                    l.user_agent AS last_user_agent
                FROM agg a
                JOIN access_logs l ON l.id = a.last_id
                {search_sql}
                ORDER BY a.total_hits DESC, a.last_seen DESC
                LIMIT ? OFFSET ?
                """,
                [*params, *search_params, limit, offset],
            ).fetchall()
        return [dict(r) for r in rows]

    def list_access_logs(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        ip: str | None = None,
        message_id: str | None = None,
        event_type: str | None = None,
        days: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent access log rows joined with optional message titles."""
        where_sql, params = self._build_access_log_where(
            alias="l",
            ip=ip,
            message_id=message_id,
            event_type=event_type,
            days=days,
        )
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    l.id, l.ts, l.event_type, l.method, l.path, l.status,
                    l.ip, l.ip_source, l.country, l.cf_ray, l.user_agent,
                    l.message_id, l.outcome, l.duration_ms,
                    COALESCE(m.title, '') AS message_title
                FROM access_logs l
                LEFT JOIN messages m ON m.id = l.message_id
                {where_sql}
                ORDER BY l.id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
        return [dict(r) for r in rows]

    def clear_access_logs(self, *, older_than_days: int | None = None) -> int:
        """Delete access logs (all or older than the given days) and return count deleted."""
        with self._connect() as conn:
            if older_than_days is not None and older_than_days > 0:
                cutoff = int(time.time()) - older_than_days * 86400
                cur = conn.execute("DELETE FROM access_logs WHERE ts < ?", (cutoff,))
            else:
                cur = conn.execute("DELETE FROM access_logs")
            return cur.rowcount
