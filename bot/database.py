"""Async SQLite persistence layer for Mekong Protection Bot."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(slots=True)
class GroupSettings:
    chat_id: int
    title: str = ""
    lang: str = "km"
    anti_phishing: bool = True
    block_dangerous_files: bool = True
    anti_impersonator: bool = True
    anti_scam_text: bool = True
    action_mode: str = "delete_warn"  # delete_warn | mute | ban
    whitelist_domains: list[str] = field(default_factory=list)
    threats_blocked: int = 0


@dataclass(slots=True)
class ScamRecord:
    id: int
    entity_type: str  # username | user_id | domain | phone
    value: str
    reason: str
    reported_by: int
    reports_count: int
    verified: bool
    created_at: str
    updated_at: str


@dataclass(slots=True)
class BusinessConnectionRecord:
    connection_id: str
    owner_user_id: int
    owner_chat_id: int
    is_enabled: bool = True
    can_delete_all: bool = False
    can_reply: bool = False
    auto_delete: bool = True
    warn_sender: bool = False
    block_archives: bool = False
    threats_blocked: int = 0


class Database:
    """Async SQLite database wrapper."""

    def __init__(self, db_path: str | Path, default_lang: str = "km") -> None:
        self.db_path = Path(db_path)
        self.default_lang = default_lang
        self._conn: aiosqlite.Connection | None = None

    async def init(self) -> None:
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.executescript(
            """
            PRAGMA journal_mode=WAL;

            CREATE TABLE IF NOT EXISTS users (
                user_id INTEGER PRIMARY KEY,
                username TEXT DEFAULT '',
                lang TEXT NOT NULL,
                audit_score INTEGER DEFAULT NULL,
                audit_answers TEXT DEFAULT '{}',
                scan_count INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS groups (
                chat_id INTEGER PRIMARY KEY,
                title TEXT DEFAULT '',
                lang TEXT NOT NULL,
                anti_phishing INTEGER DEFAULT 1,
                block_dangerous_files INTEGER DEFAULT 1,
                anti_impersonator INTEGER DEFAULT 1,
                anti_scam_text INTEGER DEFAULT 1,
                action_mode TEXT DEFAULT 'delete_warn',
                whitelist_domains TEXT DEFAULT '[]',
                threats_blocked INTEGER DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scam_entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entity_type TEXT NOT NULL,
                value TEXT NOT NULL UNIQUE,
                reason TEXT DEFAULT '',
                reported_by INTEGER DEFAULT 0,
                reports_count INTEGER DEFAULT 1,
                verified INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                chat_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                scan_type TEXT NOT NULL,
                target TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                score INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS business_connections (
                connection_id TEXT PRIMARY KEY,
                owner_user_id INTEGER NOT NULL,
                owner_chat_id INTEGER NOT NULL,
                is_enabled INTEGER DEFAULT 1,
                can_delete_all INTEGER DEFAULT 0,
                can_reply INTEGER DEFAULT 0,
                auto_delete INTEGER DEFAULT 1,
                warn_sender INTEGER DEFAULT 0,
                block_archives INTEGER DEFAULT 0,
                threats_blocked INTEGER DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scam_value ON scam_entities(value);
            CREATE INDEX IF NOT EXISTS idx_scan_logs_chat ON scan_logs(chat_id);
            CREATE INDEX IF NOT EXISTS idx_biz_owner ON business_connections(owner_user_id);
            """
        )
        # Safe lightweight migration for existing SQLite files
        try:
            await self.conn.execute(
                "ALTER TABLE business_connections ADD COLUMN block_archives INTEGER DEFAULT 0"
            )
        except Exception:
            pass
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database not initialized. Call await db.init() first.")
        return self._conn

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------
    async def ensure_user(self, user_id: int, username: str = "") -> dict[str, Any]:
        now = _utc_now()
        cursor = await self.conn.execute(
            "SELECT * FROM users WHERE user_id = ?", (user_id,)
        )
        row = await cursor.fetchone()
        if row is None:
            await self.conn.execute(
                """
                INSERT INTO users (user_id, username, lang, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (user_id, username or "", self.default_lang, now, now),
            )
            await self.conn.commit()
            return {
                "user_id": user_id,
                "username": username or "",
                "lang": self.default_lang,
                "audit_score": None,
                "audit_answers": {},
                "scan_count": 0,
            }

        if username and row["username"] != username:
            await self.conn.execute(
                "UPDATE users SET username = ?, updated_at = ? WHERE user_id = ?",
                (username, now, user_id),
            )
            await self.conn.commit()

        return {
            "user_id": row["user_id"],
            "username": username or row["username"],
            "lang": row["lang"],
            "audit_score": row["audit_score"],
            "audit_answers": json.loads(row["audit_answers"] or "{}"),
            "scan_count": row["scan_count"],
        }

    async def get_user_lang(self, user_id: int) -> str:
        user = await self.ensure_user(user_id)
        return str(user["lang"])

    async def set_user_lang(self, user_id: int, lang: str) -> None:
        await self.ensure_user(user_id)
        await self.conn.execute(
            "UPDATE users SET lang = ?, updated_at = ? WHERE user_id = ?",
            (lang, _utc_now(), user_id),
        )
        await self.conn.commit()

    async def save_audit_result(
        self, user_id: int, score: int, answers: dict[str, bool]
    ) -> None:
        await self.ensure_user(user_id)
        await self.conn.execute(
            """
            UPDATE users
            SET audit_score = ?, audit_answers = ?, updated_at = ?
            WHERE user_id = ?
            """,
            (score, json.dumps(answers), _utc_now(), user_id),
        )
        await self.conn.commit()

    async def increment_user_scan(self, user_id: int) -> None:
        await self.ensure_user(user_id)
        await self.conn.execute(
            "UPDATE users SET scan_count = scan_count + 1, updated_at = ? WHERE user_id = ?",
            (_utc_now(), user_id),
        )
        await self.conn.commit()

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------
    async def get_group(self, chat_id: int, title: str = "") -> GroupSettings:
        now = _utc_now()
        cursor = await self.conn.execute(
            "SELECT * FROM groups WHERE chat_id = ?", (chat_id,)
        )
        row = await cursor.fetchone()
        if row is None:
            await self.conn.execute(
                """
                INSERT INTO groups (chat_id, title, lang, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (chat_id, title or "", self.default_lang, now),
            )
            await self.conn.commit()
            return GroupSettings(chat_id=chat_id, title=title or "", lang=self.default_lang)

        if title and row["title"] != title:
            await self.conn.execute(
                "UPDATE groups SET title = ?, updated_at = ? WHERE chat_id = ?",
                (title, now, chat_id),
            )
            await self.conn.commit()

        return GroupSettings(
            chat_id=row["chat_id"],
            title=title or row["title"],
            lang=row["lang"],
            anti_phishing=bool(row["anti_phishing"]),
            block_dangerous_files=bool(row["block_dangerous_files"]),
            anti_impersonator=bool(row["anti_impersonator"]),
            anti_scam_text=bool(row["anti_scam_text"]),
            action_mode=row["action_mode"],
            whitelist_domains=json.loads(row["whitelist_domains"] or "[]"),
            threats_blocked=row["threats_blocked"],
        )

    async def update_group_setting(self, chat_id: int, field_name: str, value: Any) -> GroupSettings:
        allowed = {
            "lang",
            "anti_phishing",
            "block_dangerous_files",
            "anti_impersonator",
            "anti_scam_text",
            "action_mode",
            "whitelist_domains",
        }
        if field_name not in allowed:
            raise ValueError(f"Unsupported group setting: {field_name}")

        await self.get_group(chat_id)
        db_val = value
        if isinstance(value, bool):
            db_val = 1 if value else 0
        elif field_name == "whitelist_domains":
            db_val = json.dumps(value)

        await self.conn.execute(
            f"UPDATE groups SET {field_name} = ?, updated_at = ? WHERE chat_id = ?",
            (db_val, _utc_now(), chat_id),
        )
        await self.conn.commit()
        return await self.get_group(chat_id)

    async def increment_group_blocked(self, chat_id: int) -> None:
        await self.get_group(chat_id)
        await self.conn.execute(
            "UPDATE groups SET threats_blocked = threats_blocked + 1, updated_at = ? WHERE chat_id = ?",
            (_utc_now(), chat_id),
        )
        await self.conn.commit()

    # ------------------------------------------------------------------
    # Scam Database
    # ------------------------------------------------------------------
    @staticmethod
    def normalize_entity(raw: str) -> tuple[str, str]:
        """Classify and normalize a username, user_id, phone, or domain."""
        cleaned = raw.strip().lower()
        if cleaned.startswith("https://"):
            cleaned = cleaned[8:]
        elif cleaned.startswith("http://"):
            cleaned = cleaned[7:]
        cleaned = cleaned.split("/")[0].strip()

        if cleaned.startswith("@"):
            return "username", cleaned
        if cleaned.startswith("t.me/") or cleaned.startswith("telegram.me/"):
            handle = cleaned.split("/", 1)[1].split("?")[0].strip()
            return "username", f"@{handle}"
        if cleaned.isdigit() and len(cleaned) >= 5:
            return "user_id", cleaned
        if cleaned.startswith("+") and cleaned[1:].replace(" ", "").replace("-", "").isdigit():
            return "phone", cleaned.replace(" ", "").replace("-", "")
        if "." in cleaned:
            return "domain", cleaned.lstrip("www.")
        return "username", f"@{cleaned}"

    async def report_scam(
        self,
        raw_value: str,
        reason: str,
        reported_by: int,
        verified: bool = False,
    ) -> ScamRecord:
        entity_type, normalized = self.normalize_entity(raw_value)
        now = _utc_now()
        cursor = await self.conn.execute(
            "SELECT * FROM scam_entities WHERE value = ?", (normalized,)
        )
        existing = await cursor.fetchone()
        if existing is None:
            await self.conn.execute(
                """
                INSERT INTO scam_entities
                (entity_type, value, reason, reported_by, reports_count, verified, created_at, updated_at)
                VALUES (?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    entity_type,
                    normalized,
                    reason.strip()[:300],
                    reported_by,
                    1 if verified else 0,
                    now,
                    now,
                ),
            )
        else:
            new_verified = 1 if (existing["verified"] or verified) else 0
            new_reason = existing["reason"] or reason.strip()[:300]
            await self.conn.execute(
                """
                UPDATE scam_entities
                SET reports_count = reports_count + 1,
                    verified = ?,
                    reason = ?,
                    updated_at = ?
                WHERE value = ?
                """,
                (new_verified, new_reason, now, normalized),
            )
        await self.conn.commit()
        record = await self.lookup_scam(normalized)
        assert record is not None
        return record

    async def lookup_scam(self, raw_value: str) -> ScamRecord | None:
        _, normalized = self.normalize_entity(raw_value)
        cursor = await self.conn.execute(
            "SELECT * FROM scam_entities WHERE value = ?", (normalized,)
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return ScamRecord(
            id=row["id"],
            entity_type=row["entity_type"],
            value=row["value"],
            reason=row["reason"],
            reported_by=row["reported_by"],
            reports_count=row["reports_count"],
            verified=bool(row["verified"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    async def verify_scam(self, raw_value: str, verified: bool = True) -> ScamRecord | None:
        _, normalized = self.normalize_entity(raw_value)
        await self.conn.execute(
            "UPDATE scam_entities SET verified = ?, updated_at = ? WHERE value = ?",
            (1 if verified else 0, _utc_now(), normalized),
        )
        await self.conn.commit()
        return await self.lookup_scam(normalized)

    # ------------------------------------------------------------------
    # Business Connections (Chat Automation Multi-User Auto-Shield)
    # ------------------------------------------------------------------
    async def upsert_business_connection(
        self,
        *,
        connection_id: str,
        owner_user_id: int,
        owner_chat_id: int,
        is_enabled: bool,
        can_delete_all: bool,
        can_reply: bool,
    ) -> BusinessConnectionRecord:
        now = _utc_now()
        cursor = await self.conn.execute(
            "SELECT * FROM business_connections WHERE connection_id = ?",
            (connection_id,),
        )
        existing = await cursor.fetchone()
        if existing is None:
            await self.conn.execute(
                """
                INSERT INTO business_connections
                (connection_id, owner_user_id, owner_chat_id, is_enabled,
                 can_delete_all, can_reply, auto_delete, warn_sender, threats_blocked, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 1, 0, 0, ?)
                """,
                (
                    connection_id,
                    owner_user_id,
                    owner_chat_id,
                    1 if is_enabled else 0,
                    1 if can_delete_all else 0,
                    1 if can_reply else 0,
                    now,
                ),
            )
        else:
            await self.conn.execute(
                """
                UPDATE business_connections
                SET owner_user_id = ?, owner_chat_id = ?, is_enabled = ?,
                    can_delete_all = ?, can_reply = ?, updated_at = ?
                WHERE connection_id = ?
                """,
                (
                    owner_user_id,
                    owner_chat_id,
                    1 if is_enabled else 0,
                    1 if can_delete_all else 0,
                    1 if can_reply else 0,
                    now,
                    connection_id,
                ),
            )
        await self.conn.commit()
        rec = await self.get_business_connection(connection_id)
        assert rec is not None
        return rec

    @staticmethod
    def _row_to_biz(row: aiosqlite.Row) -> BusinessConnectionRecord:
        keys = row.keys()
        return BusinessConnectionRecord(
            connection_id=row["connection_id"],
            owner_user_id=row["owner_user_id"],
            owner_chat_id=row["owner_chat_id"],
            is_enabled=bool(row["is_enabled"]),
            can_delete_all=bool(row["can_delete_all"]),
            can_reply=bool(row["can_reply"]),
            auto_delete=bool(row["auto_delete"]),
            warn_sender=bool(row["warn_sender"]),
            block_archives=bool(row["block_archives"]) if "block_archives" in keys else False,
            threats_blocked=row["threats_blocked"],
        )

    async def get_business_connection(self, connection_id: str) -> BusinessConnectionRecord | None:
        cursor = await self.conn.execute(
            "SELECT * FROM business_connections WHERE connection_id = ?",
            (connection_id,),
        )
        row = await cursor.fetchone()
        return self._row_to_biz(row) if row is not None else None

    async def get_business_connection_by_owner(
        self, owner_user_id: int
    ) -> BusinessConnectionRecord | None:
        cursor = await self.conn.execute(
            """
            SELECT * FROM business_connections
            WHERE owner_user_id = ?
            ORDER BY is_enabled DESC, updated_at DESC
            LIMIT 1
            """,
            (owner_user_id,),
        )
        row = await cursor.fetchone()
        return self._row_to_biz(row) if row is not None else None

    async def update_business_setting(
        self, connection_id: str, field_name: str, value: bool
    ) -> BusinessConnectionRecord | None:
        if field_name not in ("auto_delete", "warn_sender", "block_archives"):
            raise ValueError(f"Unsupported business setting: {field_name}")
        await self.conn.execute(
            f"UPDATE business_connections SET {field_name} = ?, updated_at = ? WHERE connection_id = ?",
            (1 if value else 0, _utc_now(), connection_id),
        )
        await self.conn.commit()
        return await self.get_business_connection(connection_id)

    async def increment_business_blocked(self, connection_id: str) -> None:
        await self.conn.execute(
            """
            UPDATE business_connections
            SET threats_blocked = threats_blocked + 1, updated_at = ?
            WHERE connection_id = ?
            """,
            (_utc_now(), connection_id),
        )
        await self.conn.commit()

    # ------------------------------------------------------------------
    # Scan Logs & Stats
    # ------------------------------------------------------------------
    async def log_scan(
        self,
        chat_id: int,
        user_id: int,
        scan_type: str,
        target: str,
        risk_level: str,
        score: int,
    ) -> None:
        await self.conn.execute(
            """
            INSERT INTO scan_logs (chat_id, user_id, scan_type, target, risk_level, score, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (chat_id, user_id, scan_type, target[:300], risk_level, score, _utc_now()),
        )
        await self.conn.commit()

    async def get_stats(self) -> dict[str, int]:
        stats: dict[str, int] = {}
        queries = {
            "users": "SELECT COUNT(*) FROM users",
            "groups": "SELECT COUNT(*) FROM groups",
            "scam_records": "SELECT COUNT(*) FROM scam_entities",
            "verified_scams": "SELECT COUNT(*) FROM scam_entities WHERE verified = 1",
            "total_scans": "SELECT COUNT(*) FROM scan_logs",
            "dangerous_scans": "SELECT COUNT(*) FROM scan_logs WHERE risk_level = 'DANGEROUS'",
        }
        for key, sql in queries.items():
            cursor = await self.conn.execute(sql)
            row = await cursor.fetchone()
            stats[key] = int(row[0]) if row else 0
        return stats
