"""Telegram Topic Auto Forwarder — Render-ready single-file production service.

Aiogram 3 + Telethon MTProto + Async SQLite (WAL) + Render Early HTTP Health Server.
"""

from __future__ import annotations

import os
import sys
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# ==============================================================================
# 1. EARLY ENV PRELOAD & RENDER HEALTH SERVER (MUST BIND $PORT IMMEDIATELY)
# ==============================================================================

def _preload_env_file(env_path: str = ".env") -> None:
    """Load simple KEY=VALUE pairs from .env before heavy imports."""
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


class _HealthHandler(BaseHTTPRequestHandler):
    """Lightweight Render health-check handler responding on / and /health."""

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/health", "/healthz"):
            body = json.dumps(
                {"status": "ok", "service": "telegram-topic-forwarder"}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        self.send_response(200 if self.path in ("/", "/health", "/healthz") else 404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def start_health_server_early() -> ThreadingHTTPServer | None:
    """Bind 0.0.0.0:$PORT immediately so Render port scan never times out."""
    port_raw = os.environ.get("PORT", "").strip()
    port_explicit = bool(port_raw)
    port = int(port_raw) if port_raw.isdigit() else 8080
    try:
        server = ThreadingHTTPServer(("0.0.0.0", port), _HealthHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        print(f"[1/6] Health server ishga tushdi: 0.0.0.0:{port}", flush=True)
        return server
    except OSError as exc:
        if port_explicit:
            print(f"XATO: PORT={port} band yoki ochib bo'lmadi: {exc}", flush=True)
            sys.exit(1)
        print(f"[1/6] Lokal port {port} band, health server o'tkazildi.", flush=True)
        return None


_preload_env_file()
_HEALTH_SERVER: ThreadingHTTPServer | None = None
if __name__ == "__main__":
    _HEALTH_SERVER = start_health_server_early()


# ==============================================================================
# 2. STANDARD & THIRD-PARTY IMPORTS
# ==============================================================================

import asyncio
import base64
import hashlib
import html
import logging
import re
import signal
import time
import unicodedata
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any, Iterable, Optional

import aiosqlite
from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ChatMemberStatus, ParseMode
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from telethon import TelegramClient, errors as tg_errors, functions, types, utils
from telethon.sessions import StringSession


DEFAULT_FINAL_MESSAGE = "ʏᴜᴋʟᴀɴɢᴀɴ ☑️"
DEFAULT_FORBIDDEN_TOPICS = ("Muhokama", "Chat", "Kino topamiz")
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
URL_RE = re.compile(r"https?://[^\s<>\]\)\"']+", re.IGNORECASE)
WWW_RE = re.compile(
    r"(?<!\w)www\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s<>\]\)\"']*)?",
    re.IGNORECASE,
)
MENTION_RE = re.compile(r"(?<![A-Za-z0-9_.])@[A-Za-z0-9_]{3,64}")
NON_WORD_SPACE_RE = re.compile(r"[^\w\s]+", re.UNICODE)
BOT_TOKEN_SECRET_RE = re.compile(r"\b\d{6,15}:[A-Za-z0-9_-]{20,}\b")
PHONE_SECRET_RE = re.compile(r"\+\d{7,15}")

TOPIC_LIST_PAGE_SIZE = 8
LOG_LIST_PAGE_SIZE = 10
SOURCE_LIST_PAGE_SIZE = 8


# ==============================================================================
# 3. CONFIGURATION, LOGGING & SECRET PROTECTION
# ==============================================================================

class SecretRedactingFilter(logging.Filter):
    """Redact bot tokens, API hashes, session strings, and phone numbers from logs."""

    def __init__(self, extra_secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = [s for s in extra_secrets if s and len(s) >= 6]

    def _scrub(self, text: str) -> str:
        out = BOT_TOKEN_SECRET_RE.sub("[REDACTED_TOKEN]", text)
        out = PHONE_SECRET_RE.sub("[REDACTED_PHONE]", out)
        for sec in self._secrets:
            if sec in out:
                out = out.replace(sec, "[REDACTED]")
        return out

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self._scrub(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    self._scrub(a) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: (self._scrub(v) if isinstance(v, str) else v)
                    for k, v in record.args.items()
                }
        return True


def setup_logging(logs_dir: str, extra_secrets: Iterable[str] = ()) -> logging.Logger:
    """Configure stdout-first logging (Render compatible) plus rotating log file."""
    os.makedirs(logs_dir, exist_ok=True)
    logger = logging.getLogger("forwarder")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )
    redactor = SecretRedactingFilter(extra_secrets)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(fmt)
    stream_handler.addFilter(redactor)
    logger.addHandler(stream_handler)

    file_handler = RotatingFileHandler(
        os.path.join(logs_dir, "bot.log"),
        maxBytes=2 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setFormatter(fmt)
    file_handler.addFilter(redactor)
    logger.addHandler(file_handler)

    logging.getLogger("aiogram").setLevel(logging.WARNING)
    logging.getLogger("telethon").setLevel(logging.WARNING)
    return logger


@dataclass(frozen=True)
class Config:
    """Runtime configuration parsed from environment variables."""

    bot_token: str
    api_id: int
    api_hash: str
    allowed_user_ids: tuple[int, ...]
    session_secret: str
    db_path: str
    sessions_dir: str
    logs_dir: str
    default_delay_seconds: float
    min_media_size_mb: int
    min_large_media_count: int

    @classmethod
    def from_env(cls) -> "Config":
        load_dotenv()
        bot_token = os.getenv("BOT_TOKEN", "").strip()
        api_id_raw = os.getenv("API_ID", "").strip()
        api_hash = os.getenv("API_HASH", "").strip()

        if not bot_token or ":" not in bot_token:
            raise ValueError("BOT_TOKEN topilmadi yoki noto'g'ri formatda.")
        if not api_id_raw.isdigit():
            raise ValueError("API_ID butun son bo'lishi shart (my.telegram.org).")
        if not api_hash or len(api_hash) < 16:
            raise ValueError("API_HASH topilmadi yoki juda qisqa.")

        allowed_raw = os.getenv("ALLOWED_USER_IDS", "").strip()
        allowed_ids: list[int] = []
        for chunk in allowed_raw.split(","):
            val = chunk.strip()
            if val and val.lstrip("-").isdigit():
                allowed_ids.append(int(val))

        session_secret = os.getenv("SESSION_SECRET", "").strip()
        if not session_secret:
            session_secret = f"{api_hash}:{bot_token}"

        db_path = os.getenv("DB_PATH", "data/forwarder.db").strip() or "data/forwarder.db"
        sessions_dir = os.getenv("SESSIONS_DIR", "sessions").strip() or "sessions"
        logs_dir = os.getenv("LOGS_DIR", "logs").strip() or "logs"

        try:
            delay = max(0.0, float(os.getenv("DEFAULT_DELAY_SECONDS", "3").strip()))
        except ValueError:
            delay = 3.0
        try:
            min_mb = max(1, int(os.getenv("MIN_MEDIA_SIZE_MB", "100").strip()))
        except ValueError:
            min_mb = 100
        try:
            min_cnt = max(0, int(os.getenv("MIN_LARGE_MEDIA_COUNT", "3").strip()))
        except ValueError:
            min_cnt = 3

        return cls(
            bot_token=bot_token,
            api_id=int(api_id_raw),
            api_hash=api_hash,
            allowed_user_ids=tuple(dict.fromkeys(allowed_ids)),
            session_secret=session_secret,
            db_path=db_path,
            sessions_dir=sessions_dir,
            logs_dir=logs_dir,
            default_delay_seconds=delay,
            min_media_size_mb=min_mb,
            min_large_media_count=min_cnt,
        )


class SecretBox:
    """Symmetric Fernet encryption for Telethon StringSessions."""

    def __init__(self, secret_material: str) -> None:
        digest = hashlib.sha256(secret_material.encode("utf-8")).digest()
        key = base64.urlsafe_b64encode(digest)
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Session shifrini ochib bo'lmadi (kalit mos emas).") from exc


# ==============================================================================
# 4. PURE TEXT, FILTER & CHAT PARSING HELPERS
# ==============================================================================

def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone or "")
    if len(digits) < 6:
        return "***"
    prefix = "+" if (phone or "").strip().startswith("+") else ""
    return f"{prefix}{digits[:4]}***{digits[-3:]}"


def clean_caption(text: str | None) -> str:
    """Remove @username, http(s):// links, and www.* domains while keeping useful text."""
    if not text:
        return ""
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        item = URL_RE.sub("", line)
        item = WWW_RE.sub("", item)
        item = MENTION_RE.sub("", item)
        item = re.sub(r"[ \t]{2,}", " ", item).strip()
        if item:
            cleaned_lines.append(item)
    result = "\n".join(cleaned_lines).strip()
    result = re.sub(r"\n{3,}", "\n\n", result)
    return result


def normalize_topic_title(title: str | None) -> str:
    """Normalize topic title so 'IzTopar', 'iztopar', 'IZTOPAR' match identically."""
    if not title:
        return ""
    text = unicodedata.normalize("NFKC", title)
    text = ZERO_WIDTH_RE.sub("", text)
    text = " ".join(text.split())
    return text.casefold()


def clean_display_title(title: str | None) -> str:
    """Clean excessive whitespace while preserving original display lettering."""
    if not title:
        return "Nomsiz mavzu"
    text = unicodedata.normalize("NFKC", title)
    text = ZERO_WIDTH_RE.sub("", text)
    cleaned = " ".join(text.split())
    return cleaned or "Nomsiz mavzu"


def forbidden_match_keys(title: str | None) -> tuple[str, str]:
    """Return exact normalized key and punctuation-stripped key for robust matching."""
    norm = normalize_topic_title(title)
    stripped = " ".join(NON_WORD_SPACE_RE.sub(" ", norm).split())
    return norm, stripped


def split_caption_overflow(caption: str, limit: int = 1024) -> tuple[str, str]:
    """Split captions exceeding Telegram's 1024-char media limit cleanly."""
    if not caption or len(caption) <= limit:
        return caption, ""
    cut = caption.rfind("\n", 0, limit)
    if cut < limit // 2:
        cut = caption.rfind(" ", 0, limit)
    if cut < limit // 2:
        cut = limit
    return caption[:cut].rstrip(), caption[cut:].lstrip()


@dataclass(frozen=True)
class ParsedChatRef:
    kind: str  # "id" | "username" | "invite"
    value: Any
    raw: str


def parse_chat_reference(raw_input: str) -> ParsedChatRef:
    """Parse chat ID, @username, t.me link, t.me/c/... link, or invite link."""
    raw = (raw_input or "").strip()
    if not raw:
        raise ValueError("Kanal ID yoki havola bo'sh bo'lishi mumkin emas.")

    # Direct integer ID
    if raw.lstrip("-").isdigit():
        num = int(raw)
        return ParsedChatRef("id", num, raw)

    # Invite links: t.me/+hash or t.me/joinchat/hash
    invite_match = re.search(
        r"(?:https?://)?(?:t\.me|telegram\.me)/(?:\+|joinchat/)([A-Za-z0-9_-]+)",
        raw,
        re.IGNORECASE,
    )
    if invite_match:
        return ParsedChatRef("invite", invite_match.group(1), raw)

    # Private supergroup post/topic link: t.me/c/1234567890(/12)
    c_match = re.search(
        r"(?:https?://)?(?:t\.me|telegram\.me)/c/(\d+)(?:/\d+)*",
        raw,
        re.IGNORECASE,
    )
    if c_match:
        channel_id = int(f"-100{c_match.group(1)}")
        return ParsedChatRef("id", channel_id, raw)

    # Public link: t.me/username(/12)
    u_match = re.search(
        r"(?:https?://)?(?:t\.me|telegram\.me)/([A-Za-z][A-Za-z0-9_]{3,})(?:/\d+)*",
        raw,
        re.IGNORECASE,
    )
    if u_match:
        return ParsedChatRef("username", u_match.group(1), raw)

    # @username
    if raw.startswith("@") and len(raw) >= 4:
        return ParsedChatRef("username", raw[1:].strip(), raw)

    # Plain username without @
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{3,}", raw):
        return ParsedChatRef("username", raw, raw)

    raise ValueError(
        "Noto'g'ri format. ID (-100...), @username yoki t.me havolasini yuboring."
    )


def get_message_media_size_bytes(msg: types.Message) -> int:
    """Inspect media size in bytes purely from MTProto metadata (zero downloads)."""
    media = getattr(msg, "media", None)
    if media is None:
        return 0
    if isinstance(media, types.MessageMediaDocument) and media.document:
        return int(getattr(media.document, "size", 0) or 0)
    if isinstance(media, types.MessageMediaPhoto) and media.photo:
        sizes = getattr(media.photo, "sizes", None) or []
        best = 0
        for s in sizes:
            sz = getattr(s, "size", None)
            if isinstance(sz, int) and sz > best:
                best = sz
            elif getattr(s, "sizes", None):
                best = max(best, max(s.sizes))
        return best
    return 0


def is_forwardable_media(msg: types.Message) -> bool:
    """Return True if message contains media counted as forwardable Telegram media."""
    media = getattr(msg, "media", None)
    if media is None:
        return False
    return isinstance(
        media,
        (
            types.MessageMediaPhoto,
            types.MessageMediaDocument,
            types.MessageMediaGeo,
            types.MessageMediaGeoLive,
            types.MessageMediaContact,
            types.MessageMediaVenue,
            types.MessageMediaPoll,
            types.MessageMediaDice,
        ),
    )


def is_sticker_message(msg: types.Message) -> bool:
    media = getattr(msg, "media", None)
    if isinstance(media, types.MessageMediaDocument) and isinstance(
        media.document, types.Document
    ):
        return any(
            isinstance(attr, types.DocumentAttributeSticker)
            for attr in (media.document.attributes or ())
        )
    return False


def extract_msg_topic_id(msg: types.Message) -> int:
    """Determine the forum topic ID for a Telethon Message (1 = General topic)."""
    reply_to = getattr(msg, "reply_to", None)
    if not reply_to:
        return 1
    if getattr(reply_to, "forum_topic", False):
        top_id = getattr(reply_to, "reply_to_top_id", None)
        if top_id:
            return int(top_id)
        reply_msg_id = getattr(reply_to, "reply_to_msg_id", None)
        if reply_msg_id:
            return int(reply_msg_id)
    else:
        top_id = getattr(reply_to, "reply_to_top_id", None)
        if top_id:
            return int(top_id)
    return 1


def format_duration(seconds: float) -> str:
    total = max(0, int(seconds))
    hrs, rem = divmod(total, 3600)
    mins, secs = divmod(rem, 60)
    return f"{hrs:02d}:{mins:02d}:{secs:02d}"


def build_progress_bar(percent: float, width: int = 12) -> str:
    pct = max(0.0, min(100.0, percent))
    filled = int(round((pct / 100.0) * width))
    return f"[{'█' * filled}{'░' * (width - filled)}] {pct:.1f}%"


def parse_telegram_code(text: str) -> str:
    """Extract digits from a verification code (supports '1 2 3 4 5' or '1-2-3-4-5')."""
    return re.sub(r"\D", "", text or "")


# ==============================================================================
# 5. ASYNC SQLITE DATABASE LAYER (PER-USER ISOLATION + CHECKPOINTS)
# ==============================================================================

class Database:
    """SQLite persistence layer with per-user isolation and WAL concurrency."""

    def __init__(self, db_path: str, config: Config) -> None:
        self.db_path = db_path
        self.config = config
        self._conn: Optional[aiosqlite.Connection] = None
        self._write_lock = asyncio.Lock()

    async def init(self) -> None:
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA synchronous=NORMAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")
        await self._create_schema()
        await self._seed_env_users()
        await self._recover_interrupted_jobs()

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database initialized emas.")
        return self._conn

    async def _create_schema(self) -> None:
        async with self._write_lock:
            await self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS allowed_users (
                    user_id INTEGER PRIMARY KEY,
                    username TEXT DEFAULT '',
                    first_name TEXT DEFAULT '',
                    added_by INTEGER DEFAULT 0,
                    added_at TEXT NOT NULL,
                    last_active_at TEXT,
                    actions_count INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS pending_allowed_usernames (
                    username TEXT PRIMARY KEY,
                    added_by INTEGER DEFAULT 0,
                    added_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_settings (
                    user_id INTEGER PRIMARY KEY,
                    delay_seconds REAL DEFAULT 3.0,
                    final_message TEXT DEFAULT 'ʏᴜᴋʟᴀɴɢᴀɴ ☑️',
                    final_message_draft TEXT DEFAULT 'ʏᴜᴋʟᴀɴɢᴀɴ ☑️',
                    final_message_enabled INTEGER DEFAULT 1,
                    drop_author INTEGER DEFAULT 1,
                    mode TEXT DEFAULT 'once',
                    sync_interval_sec INTEGER DEFAULT 30,
                    min_large_size_mb INTEGER DEFAULT 100,
                    min_large_count INTEGER DEFAULT 3,
                    size_filter_enabled INTEGER DEFAULT 1,
                    dest_chat_id INTEGER,
                    dest_title TEXT DEFAULT '',
                    dest_input TEXT DEFAULT '',
                    onboarding_done INTEGER DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tg_sessions (
                    user_id INTEGER PRIMARY KEY,
                    encrypted_session TEXT NOT NULL,
                    tg_account_id INTEGER NOT NULL,
                    tg_name TEXT DEFAULT '',
                    tg_username TEXT DEFAULT '',
                    masked_phone TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sources (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    chat_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    input_ref TEXT NOT NULL,
                    is_active INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL,
                    UNIQUE(user_id, chat_id)
                );

                CREATE TABLE IF NOT EXISTS forbidden_topics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    raw_name TEXT NOT NULL,
                    normalized_name TEXT NOT NULL,
                    UNIQUE(user_id, normalized_name)
                );

                CREATE TABLE IF NOT EXISTS topic_mappings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    dest_chat_id INTEGER NOT NULL,
                    normalized_title TEXT NOT NULL,
                    dest_topic_id INTEGER NOT NULL,
                    dest_topic_title TEXT NOT NULL,
                    final_message_sent INTEGER DEFAULT 0,
                    final_message_id INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    UNIQUE(user_id, dest_chat_id, normalized_title)
                );

                CREATE TABLE IF NOT EXISTS source_topic_links (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    source_chat_id INTEGER NOT NULL,
                    source_topic_id INTEGER NOT NULL,
                    source_topic_title TEXT NOT NULL,
                    normalized_title TEXT NOT NULL,
                    dest_chat_id INTEGER NOT NULL,
                    dest_topic_id INTEGER DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'pending',
                    filter_reason TEXT DEFAULT '',
                    total_items INTEGER DEFAULT 0,
                    large_media_count INTEGER DEFAULT 0,
                    last_forwarded_msg_id INTEGER DEFAULT 0,
                    copied_media INTEGER DEFAULT 0,
                    skipped_media INTEGER DEFAULT 0,
                    errors_count INTEGER DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    UNIQUE(user_id, source_chat_id, source_topic_id, dest_chat_id)
                );

                CREATE TABLE IF NOT EXISTS forwarded_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    source_chat_id INTEGER NOT NULL,
                    source_topic_id INTEGER NOT NULL,
                    source_msg_id INTEGER NOT NULL,
                    dest_chat_id INTEGER NOT NULL,
                    dest_topic_id INTEGER NOT NULL,
                    dest_msg_id INTEGER DEFAULT 0,
                    grouped_id INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL,
                    UNIQUE(user_id, source_chat_id, source_msg_id, dest_chat_id)
                );

                CREATE TABLE IF NOT EXISTS forward_jobs (
                    user_id INTEGER PRIMARY KEY,
                    status TEXT NOT NULL DEFAULT 'idle',
                    mode TEXT NOT NULL DEFAULT 'once',
                    current_source_id INTEGER DEFAULT 0,
                    current_source_title TEXT DEFAULT '',
                    current_topic_id INTEGER DEFAULT 0,
                    current_topic_title TEXT DEFAULT '',
                    current_msg_id INTEGER DEFAULT 0,
                    total_topics INTEGER DEFAULT 0,
                    processed_topics INTEGER DEFAULT 0,
                    total_items INTEGER DEFAULT 0,
                    processed_items INTEGER DEFAULT 0,
                    copied_media INTEGER DEFAULT 0,
                    skipped_media INTEGER DEFAULT 0,
                    errors_count INTEGER DEFAULT 0,
                    started_at TEXT DEFAULT '',
                    finished_at TEXT DEFAULT '',
                    elapsed_seconds REAL DEFAULT 0.0,
                    last_error TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS error_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    context TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS test_reports (
                    user_id INTEGER PRIMARY KEY,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_fwd_lookup
                    ON forwarded_messages(user_id, source_chat_id, dest_chat_id, source_msg_id);
                CREATE INDEX IF NOT EXISTS idx_stl_lookup
                    ON source_topic_links(user_id, dest_chat_id, status);
                """
            )
            await self.conn.commit()

    async def _seed_env_users(self) -> None:
        now = utc_now_iso()
        for uid in self.config.allowed_user_ids:
            await self.add_allowed_user(uid, added_by=0, now=now)

    async def _recover_interrupted_jobs(self) -> None:
        """Convert any stale 'running' jobs after server restart into 'paused' for safe resume."""
        async with self._write_lock:
            await self.conn.execute(
                """
                UPDATE forward_jobs
                SET status = 'paused',
                    last_error = COALESCE(NULLIF(last_error, ''), 'Server qayta ishga tushdi — davom ettirishga tayyor')
                WHERE status IN ('running', 'waiting_session')
                """
            )
            await self.conn.commit()

    async def ensure_user_initialized(self, user_id: int) -> None:
        now = utc_now_iso()
        async with self._write_lock:
            cur = await self.conn.execute(
                "SELECT user_id FROM user_settings WHERE user_id = ?", (user_id,)
            )
            exists = await cur.fetchone()
            if not exists:
                await self.conn.execute(
                    """
                    INSERT INTO user_settings (
                        user_id, delay_seconds, final_message, final_message_draft,
                        min_large_size_mb, min_large_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        self.config.default_delay_seconds,
                        DEFAULT_FINAL_MESSAGE,
                        DEFAULT_FINAL_MESSAGE,
                        self.config.min_media_size_mb,
                        self.config.min_large_media_count,
                        now,
                    ),
                )
                for topic in DEFAULT_FORBIDDEN_TOPICS:
                    norm = normalize_topic_title(topic)
                    await self.conn.execute(
                        """
                        INSERT OR IGNORE INTO forbidden_topics (user_id, raw_name, normalized_name)
                        VALUES (?, ?, ?)
                        """,
                        (user_id, topic, norm),
                    )
                await self.conn.execute(
                    "INSERT OR IGNORE INTO forward_jobs (user_id) VALUES (?)",
                    (user_id,),
                )
                await self.conn.commit()

    # -- Access control --

    async def has_any_allowed_users(self) -> bool:
        cur = await self.conn.execute("SELECT COUNT(*) FROM allowed_users")
        c1 = (await cur.fetchone())[0]
        cur2 = await self.conn.execute("SELECT COUNT(*) FROM pending_allowed_usernames")
        c2 = (await cur2.fetchone())[0]
        return (c1 + c2) > 0

    async def authorize_and_touch(
        self, user_id: int, username: str | None, first_name: str | None
    ) -> bool:
        """Check whether user_id or @username is authorized; record activity."""
        now = utc_now_iso()
        uname = (username or "").lstrip("@").strip().casefold()
        fname = (first_name or "").strip()[:120]

        async with self._write_lock:
            cur = await self.conn.execute(
                "SELECT user_id FROM allowed_users WHERE user_id = ?", (user_id,)
            )
            row = await cur.fetchone()
            if row:
                await self.conn.execute(
                    """
                    UPDATE allowed_users
                    SET username = COALESCE(NULLIF(?, ''), username),
                        first_name = COALESCE(NULLIF(?, ''), first_name),
                        last_active_at = ?,
                        actions_count = actions_count + 1
                    WHERE user_id = ?
                    """,
                    (uname, fname, now, user_id),
                )
                await self.conn.commit()
                await self._ensure_settings_unlocked(user_id, now)
                return True

            if uname:
                cur_p = await self.conn.execute(
                    "SELECT username, added_by FROM pending_allowed_usernames WHERE username = ?",
                    (uname,),
                )
                pending = await cur_p.fetchone()
                if pending:
                    await self.conn.execute(
                        """
                        INSERT OR REPLACE INTO allowed_users
                        (user_id, username, first_name, added_by, added_at, last_active_at, actions_count)
                        VALUES (?, ?, ?, ?, ?, ?, 1)
                        """,
                        (user_id, uname, fname, pending["added_by"], now, now),
                    )
                    await self.conn.execute(
                        "DELETE FROM pending_allowed_usernames WHERE username = ?",
                        (uname,),
                    )
                    await self.conn.commit()
                    await self._ensure_settings_unlocked(user_id, now)
                    return True
        return False

    async def _ensure_settings_unlocked(self, user_id: int, now: str) -> None:
        cur = await self.conn.execute(
            "SELECT user_id FROM user_settings WHERE user_id = ?", (user_id,)
        )
        if not await cur.fetchone():
            await self.conn.execute(
                """
                INSERT INTO user_settings (
                    user_id, delay_seconds, final_message, final_message_draft,
                    min_large_size_mb, min_large_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    self.config.default_delay_seconds,
                    DEFAULT_FINAL_MESSAGE,
                    DEFAULT_FINAL_MESSAGE,
                    self.config.min_media_size_mb,
                    self.config.min_large_media_count,
                    now,
                ),
            )
            for topic in DEFAULT_FORBIDDEN_TOPICS:
                await self.conn.execute(
                    """
                    INSERT OR IGNORE INTO forbidden_topics (user_id, raw_name, normalized_name)
                    VALUES (?, ?, ?)
                    """,
                    (user_id, topic, normalize_topic_title(topic)),
                )
            await self.conn.execute(
                "INSERT OR IGNORE INTO forward_jobs (user_id) VALUES (?)",
                (user_id,),
            )
            await self.conn.commit()

    async def add_allowed_user(
        self,
        user_id: int,
        added_by: int,
        username: str = "",
        first_name: str = "",
        now: str | None = None,
    ) -> None:
        ts = now or utc_now_iso()
        uname = username.lstrip("@").strip().casefold()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT OR IGNORE INTO allowed_users
                (user_id, username, first_name, added_by, added_at, last_active_at, actions_count)
                VALUES (?, ?, ?, ?, ?, NULL, 0)
                """,
                (user_id, uname, first_name, added_by, ts),
            )
            if uname:
                await self.conn.execute(
                    "DELETE FROM pending_allowed_usernames WHERE username = ?",
                    (uname,),
                )
            await self.conn.commit()
        await self.ensure_user_initialized(user_id)

    async def add_pending_username(self, username: str, added_by: int) -> None:
        uname = username.lstrip("@").strip().casefold()
        now = utc_now_iso()
        async with self._write_lock:
            cur = await self.conn.execute(
                "SELECT user_id FROM allowed_users WHERE LOWER(username) = ?", (uname,)
            )
            if await cur.fetchone():
                return
            await self.conn.execute(
                """
                INSERT OR REPLACE INTO pending_allowed_usernames (username, added_by, added_at)
                VALUES (?, ?, ?)
                """,
                (uname, added_by, now),
            )
            await self.conn.commit()

    async def remove_allowed_user_or_username(self, target: str) -> bool:
        clean = target.strip()
        async with self._write_lock:
            if clean.lstrip("-").isdigit():
                cur = await self.conn.execute(
                    "DELETE FROM allowed_users WHERE user_id = ?", (int(clean),)
                )
                await self.conn.commit()
                return cur.rowcount > 0
            uname = clean.lstrip("@").casefold()
            c1 = await self.conn.execute(
                "DELETE FROM allowed_users WHERE LOWER(username) = ?", (uname,)
            )
            c2 = await self.conn.execute(
                "DELETE FROM pending_allowed_usernames WHERE username = ?", (uname,)
            )
            await self.conn.commit()
            return (c1.rowcount + c2.rowcount) > 0

    async def list_allowed_users(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        cur1 = await self.conn.execute(
            "SELECT * FROM allowed_users ORDER BY added_at ASC"
        )
        users = [dict(r) for r in await cur1.fetchall()]
        cur2 = await self.conn.execute(
            "SELECT * FROM pending_allowed_usernames ORDER BY added_at ASC"
        )
        pending = [dict(r) for r in await cur2.fetchall()]
        return users, pending

    # -- Settings & Sessions --

    async def get_settings(self, user_id: int) -> dict[str, Any]:
        await self.ensure_user_initialized(user_id)
        cur = await self.conn.execute(
            "SELECT * FROM user_settings WHERE user_id = ?", (user_id,)
        )
        row = await cur.fetchone()
        return dict(row)

    async def update_settings(self, user_id: int, **fields: Any) -> None:
        if not fields:
            return
        await self.ensure_user_initialized(user_id)
        fields["updated_at"] = utc_now_iso()
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [user_id]
        async with self._write_lock:
            await self.conn.execute(
                f"UPDATE user_settings SET {cols} WHERE user_id = ?", vals
            )
            await self.conn.commit()

    async def save_tg_session(
        self,
        user_id: int,
        encrypted_session: str,
        tg_account_id: int,
        tg_name: str,
        tg_username: str,
        masked_phone: str,
    ) -> None:
        now = utc_now_iso()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT OR REPLACE INTO tg_sessions
                (user_id, encrypted_session, tg_account_id, tg_name, tg_username, masked_phone, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    encrypted_session,
                    tg_account_id,
                    tg_name,
                    tg_username,
                    masked_phone,
                    now,
                ),
            )
            await self.conn.commit()

    async def get_tg_session(self, user_id: int) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            "SELECT * FROM tg_sessions WHERE user_id = ?", (user_id,)
        )
        row = await cur.fetchone()
        return dict(row) if row else None

    async def delete_tg_session(self, user_id: int) -> None:
        async with self._write_lock:
            await self.conn.execute(
                "DELETE FROM tg_sessions WHERE user_id = ?", (user_id,)
            )
            await self.conn.commit()

    # -- Sources --

    async def add_source(
        self, user_id: int, chat_id: int, title: str, input_ref: str
    ) -> None:
        now = utc_now_iso()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO sources (user_id, chat_id, title, input_ref, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                ON CONFLICT(user_id, chat_id) DO UPDATE SET
                    title = excluded.title,
                    input_ref = excluded.input_ref,
                    is_active = 1
                """,
                (user_id, chat_id, title, input_ref, now),
            )
            await self.conn.commit()

    async def replace_source(
        self, user_id: int, old_source_id: int, new_chat_id: int, title: str, input_ref: str
    ) -> None:
        now = utc_now_iso()
        async with self._write_lock:
            await self.conn.execute(
                "DELETE FROM sources WHERE user_id = ? AND id = ?",
                (user_id, old_source_id),
            )
            await self.conn.execute(
                """
                INSERT INTO sources (user_id, chat_id, title, input_ref, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                ON CONFLICT(user_id, chat_id) DO UPDATE SET
                    title = excluded.title,
                    input_ref = excluded.input_ref,
                    is_active = 1
                """,
                (user_id, new_chat_id, title, input_ref, now),
            )
            await self.conn.commit()

    async def delete_source(self, user_id: int, source_id: int) -> bool:
        async with self._write_lock:
            cur = await self.conn.execute(
                "DELETE FROM sources WHERE user_id = ? AND id = ?",
                (user_id, source_id),
            )
            await self.conn.commit()
            return cur.rowcount > 0

    async def list_sources(self, user_id: int) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            "SELECT * FROM sources WHERE user_id = ? AND is_active = 1 ORDER BY id ASC",
            (user_id,),
        )
        return [dict(r) for r in await cur.fetchall()]

    async def get_source(self, user_id: int, source_id: int) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            "SELECT * FROM sources WHERE user_id = ? AND id = ?",
            (user_id, source_id),
        )
        row = await cur.fetchone()
        return dict(row) if row else None

    # -- Forbidden topics --

    async def list_forbidden_topics(self, user_id: int) -> list[dict[str, Any]]:
        await self.ensure_user_initialized(user_id)
        cur = await self.conn.execute(
            "SELECT * FROM forbidden_topics WHERE user_id = ? ORDER BY id ASC",
            (user_id,),
        )
        return [dict(r) for r in await cur.fetchall()]

    async def add_forbidden_topic(self, user_id: int, raw_name: str) -> bool:
        norm = normalize_topic_title(raw_name)
        if not norm:
            return False
        async with self._write_lock:
            cur = await self.conn.execute(
                """
                INSERT OR IGNORE INTO forbidden_topics (user_id, raw_name, normalized_name)
                VALUES (?, ?, ?)
                """,
                (user_id, clean_display_title(raw_name), norm),
            )
            await self.conn.commit()
            return cur.rowcount > 0

    async def delete_forbidden_topic(self, user_id: int, item_id: int) -> bool:
        async with self._write_lock:
            cur = await self.conn.execute(
                "DELETE FROM forbidden_topics WHERE user_id = ? AND id = ?",
                (user_id, item_id),
            )
            await self.conn.commit()
            return cur.rowcount > 0

    # -- Topic mappings & deduplication --

    async def upsert_topic_mapping(
        self,
        user_id: int,
        dest_chat_id: int,
        normalized_title: str,
        dest_topic_id: int,
        dest_topic_title: str,
    ) -> None:
        now = utc_now_iso()
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO topic_mappings
                (user_id, dest_chat_id, normalized_title, dest_topic_id, dest_topic_title, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, dest_chat_id, normalized_title) DO UPDATE SET
                    dest_topic_id = excluded.dest_topic_id,
                    dest_topic_title = excluded.dest_topic_title
                """,
                (
                    user_id,
                    dest_chat_id,
                    normalized_title,
                    dest_topic_id,
                    dest_topic_title,
                    now,
                ),
            )
            await self.conn.commit()

    async def get_topic_mapping(
        self, user_id: int, dest_chat_id: int, normalized_title: str
    ) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            """
            SELECT * FROM topic_mappings
            WHERE user_id = ? AND dest_chat_id = ? AND normalized_title = ?
            """,
            (user_id, dest_chat_id, normalized_title),
        )
        row = await cur.fetchone()
        return dict(row) if row else None

    async def mark_dest_final_message_sent(
        self, user_id: int, dest_chat_id: int, normalized_title: str, msg_id: int
    ) -> None:
        async with self._write_lock:
            await self.conn.execute(
                """
                UPDATE topic_mappings
                SET final_message_sent = 1, final_message_id = ?
                WHERE user_id = ? AND dest_chat_id = ? AND normalized_title = ?
                """,
                (msg_id, user_id, dest_chat_id, normalized_title),
            )
            await self.conn.commit()

    async def list_topic_mappings(
        self, user_id: int, dest_chat_id: int
    ) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT * FROM topic_mappings
            WHERE user_id = ? AND dest_chat_id = ?
            ORDER BY dest_topic_id ASC
            """,
            (user_id, dest_chat_id),
        )
        return [dict(r) for r in await cur.fetchall()]

    # -- Source-topic links & checkpoints --

    async def upsert_source_topic_link(
        self,
        user_id: int,
        source_chat_id: int,
        source_topic_id: int,
        source_topic_title: str,
        normalized_title: str,
        dest_chat_id: int,
        dest_topic_id: int = 0,
        status: str | None = None,
        filter_reason: str | None = None,
        total_items: int | None = None,
        large_media_count: int | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        async with self._write_lock:
            cur = await self.conn.execute(
                """
                SELECT * FROM source_topic_links
                WHERE user_id = ? AND source_chat_id = ? AND source_topic_id = ? AND dest_chat_id = ?
                """,
                (user_id, source_chat_id, source_topic_id, dest_chat_id),
            )
            existing = await cur.fetchone()
            if not existing:
                await self.conn.execute(
                    """
                    INSERT INTO source_topic_links (
                        user_id, source_chat_id, source_topic_id, source_topic_title,
                        normalized_title, dest_chat_id, dest_topic_id, status,
                        filter_reason, total_items, large_media_count, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        source_chat_id,
                        source_topic_id,
                        source_topic_title,
                        normalized_title,
                        dest_chat_id,
                        dest_topic_id,
                        status or "pending",
                        filter_reason or "",
                        total_items or 0,
                        large_media_count or 0,
                        now,
                    ),
                )
            else:
                updates: dict[str, Any] = {
                    "source_topic_title": source_topic_title,
                    "normalized_title": normalized_title,
                    "updated_at": now,
                }
                if dest_topic_id:
                    updates["dest_topic_id"] = dest_topic_id
                if status is not None:
                    updates["status"] = status
                if filter_reason is not None:
                    updates["filter_reason"] = filter_reason
                if total_items is not None:
                    updates["total_items"] = total_items
                if large_media_count is not None:
                    updates["large_media_count"] = large_media_count
                cols = ", ".join(f"{k} = ?" for k in updates)
                await self.conn.execute(
                    f"""
                    UPDATE source_topic_links SET {cols}
                    WHERE user_id = ? AND source_chat_id = ? AND source_topic_id = ? AND dest_chat_id = ?
                    """,
                    list(updates.values())
                    + [user_id, source_chat_id, source_topic_id, dest_chat_id],
                )
            await self.conn.commit()
            cur2 = await self.conn.execute(
                """
                SELECT * FROM source_topic_links
                WHERE user_id = ? AND source_chat_id = ? AND source_topic_id = ? AND dest_chat_id = ?
                """,
                (user_id, source_chat_id, source_topic_id, dest_chat_id),
            )
            return dict(await cur2.fetchone())

    async def update_source_topic_progress(
        self,
        user_id: int,
        source_chat_id: int,
        source_topic_id: int,
        dest_chat_id: int,
        *,
        status: str | None = None,
        dest_topic_id: int | None = None,
        last_forwarded_msg_id: int | None = None,
        copied_delta: int = 0,
        skipped_delta: int = 0,
        error_delta: int = 0,
        filter_reason: str | None = None,
    ) -> None:
        now = utc_now_iso()
        async with self._write_lock:
            sets = [
                "updated_at = ?",
                "copied_media = copied_media + ?",
                "skipped_media = skipped_media + ?",
                "errors_count = errors_count + ?",
            ]
            params: list[Any] = [now, copied_delta, skipped_delta, error_delta]
            if status is not None:
                sets.append("status = ?")
                params.append(status)
            if dest_topic_id is not None:
                sets.append("dest_topic_id = ?")
                params.append(dest_topic_id)
            if last_forwarded_msg_id is not None:
                sets.append("last_forwarded_msg_id = MAX(last_forwarded_msg_id, ?)")
                params.append(last_forwarded_msg_id)
            if filter_reason is not None:
                sets.append("filter_reason = ?")
                params.append(filter_reason)
            params.extend([user_id, source_chat_id, source_topic_id, dest_chat_id])
            await self.conn.execute(
                f"""
                UPDATE source_topic_links SET {', '.join(sets)}
                WHERE user_id = ? AND source_chat_id = ? AND source_topic_id = ? AND dest_chat_id = ?
                """,
                params,
            )
            await self.conn.commit()

    async def list_source_topic_links(
        self, user_id: int, status: str | None = None
    ) -> list[dict[str, Any]]:
        if status:
            cur = await self.conn.execute(
                """
                SELECT * FROM source_topic_links
                WHERE user_id = ? AND status = ?
                ORDER BY updated_at DESC, id DESC
                """,
                (user_id, status),
            )
        else:
            cur = await self.conn.execute(
                """
                SELECT * FROM source_topic_links
                WHERE user_id = ?
                ORDER BY updated_at DESC, id DESC
                """,
                (user_id,),
            )
        return [dict(r) for r in await cur.fetchall()]

    # -- Message deduplication --

    async def get_forwarded_msg_ids(
        self, user_id: int, source_chat_id: int, dest_chat_id: int
    ) -> set[int]:
        cur = await self.conn.execute(
            """
            SELECT source_msg_id FROM forwarded_messages
            WHERE user_id = ? AND source_chat_id = ? AND dest_chat_id = ?
            """,
            (user_id, source_chat_id, dest_chat_id),
        )
        return {int(r[0]) for r in await cur.fetchall()}

    async def record_forwarded_messages(
        self,
        user_id: int,
        source_chat_id: int,
        source_topic_id: int,
        dest_chat_id: int,
        dest_topic_id: int,
        items: list[tuple[int, int, int]],  # (source_msg_id, dest_msg_id, grouped_id)
    ) -> None:
        now = utc_now_iso()
        async with self._write_lock:
            await self.conn.executemany(
                """
                INSERT OR IGNORE INTO forwarded_messages (
                    user_id, source_chat_id, source_topic_id, source_msg_id,
                    dest_chat_id, dest_topic_id, dest_msg_id, grouped_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        user_id,
                        source_chat_id,
                        source_topic_id,
                        s_id,
                        dest_chat_id,
                        dest_topic_id,
                        d_id,
                        g_id or 0,
                        now,
                    )
                    for s_id, d_id, g_id in items
                ],
            )
            await self.conn.commit()

    # -- Jobs, Stats, Errors, Test Reports --

    async def get_job(self, user_id: int) -> dict[str, Any]:
        await self.ensure_user_initialized(user_id)
        cur = await self.conn.execute(
            "SELECT * FROM forward_jobs WHERE user_id = ?", (user_id,)
        )
        return dict(await cur.fetchone())

    async def update_job(self, user_id: int, **fields: Any) -> None:
        if not fields:
            return
        await self.ensure_user_initialized(user_id)
        cols = ", ".join(f"{k} = ?" for k in fields)
        vals = list(fields.values()) + [user_id]
        async with self._write_lock:
            await self.conn.execute(
                f"UPDATE forward_jobs SET {cols} WHERE user_id = ?", vals
            )
            await self.conn.commit()

    async def add_error_log(self, user_id: int, context: str, message: str) -> None:
        now = utc_now_iso()
        safe_msg = BOT_TOKEN_SECRET_RE.sub("[REDACTED]", message or "")
        safe_msg = PHONE_SECRET_RE.sub("[REDACTED]", safe_msg)[:800]
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT INTO error_logs (user_id, context, message, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (user_id, context[:120], safe_msg, now),
            )
            await self.conn.commit()

    async def list_error_logs(self, user_id: int, limit: int = 20) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT * FROM error_logs
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, limit),
        )
        return [dict(r) for r in await cur.fetchall()]

    async def clear_error_logs(self, user_id: int) -> None:
        async with self._write_lock:
            await self.conn.execute(
                "DELETE FROM error_logs WHERE user_id = ?", (user_id,)
            )
            await self.conn.commit()

    async def save_test_report(self, user_id: int, report: dict[str, Any]) -> None:
        now = utc_now_iso()
        payload = json.dumps(report, ensure_ascii=False)
        async with self._write_lock:
            await self.conn.execute(
                """
                INSERT OR REPLACE INTO test_reports (user_id, report_json, created_at)
                VALUES (?, ?, ?)
                """,
                (user_id, payload, now),
            )
            await self.conn.commit()

    async def get_test_report(self, user_id: int) -> dict[str, Any] | None:
        cur = await self.conn.execute(
            "SELECT report_json, created_at FROM test_reports WHERE user_id = ?",
            (user_id,),
        )
        row = await cur.fetchone()
        if not row:
            return None
        data = json.loads(row["report_json"])
        data["created_at"] = row["created_at"]
        return data

    async def get_statistics(self, user_id: int) -> dict[str, Any]:
        settings = await self.get_settings(user_id)
        job = await self.get_job(user_id)
        sources = await self.list_sources(user_id)
        links = await self.list_source_topic_links(user_id)
        cur_err = await self.conn.execute(
            "SELECT COUNT(*) FROM error_logs WHERE user_id = ?", (user_id,)
        )
        total_errors_logged = (await cur_err.fetchone())[0]
        cur_fwd = await self.conn.execute(
            """
            SELECT COUNT(*) FROM forwarded_messages
            WHERE user_id = ? AND (? IS NULL OR dest_chat_id = ?)
            """,
            (user_id, settings.get("dest_chat_id"), settings.get("dest_chat_id")),
        )
        total_forwarded_msgs = (await cur_fwd.fetchone())[0]

        dest_id = settings.get("dest_chat_id")
        dest_links = (
            [l for l in links if l["dest_chat_id"] == dest_id] if dest_id else links
        )
        completed_topics = sum(1 for l in dest_links if l["status"] == "completed")
        filtered_topics = sum(1 for l in dest_links if l["status"] == "filtered_out")
        unfinished_topics = sum(
            1
            for l in dest_links
            if l["status"] in ("pending", "in_progress", "failed")
        )
        copied_total = sum(l["copied_media"] for l in dest_links) or job["copied_media"]
        skipped_total = sum(l["skipped_media"] for l in dest_links) or job["skipped_media"]

        total_items = max(1, job["total_items"]) if job["total_items"] > 0 else 0
        pct = (job["processed_items"] / total_items * 100.0) if total_items else 0.0
        if job["status"] == "completed" and total_items == 0:
            pct = 100.0

        return {
            "total_sources": len(sources),
            "found_topics": len(dest_links) or job["total_topics"],
            "migrated_topics": completed_topics,
            "completed_topics": completed_topics,
            "unfinished_topics": unfinished_topics,
            "filtered_topics": filtered_topics,
            "copied_media": max(copied_total, total_forwarded_msgs),
            "skipped_media": skipped_total,
            "errors_count": max(job["errors_count"], total_errors_logged),
            "progress_pct": pct,
            "elapsed_seconds": job["elapsed_seconds"],
            "job_status": job["status"],
        }

    async def export_user_backup(self, user_id: int) -> dict[str, Any]:
        """Export user settings, sources, filters, mappings & session (still encrypted)."""
        settings = await self.get_settings(user_id)
        sources = await self.list_sources(user_id)
        forbidden = await self.list_forbidden_topics(user_id)
        session = await self.get_tg_session(user_id)
        cur_tm = await self.conn.execute(
            "SELECT * FROM topic_mappings WHERE user_id = ?", (user_id,)
        )
        mappings = [dict(r) for r in await cur_tm.fetchall()]
        cur_fm = await self.conn.execute(
            """
            SELECT source_chat_id, source_topic_id, source_msg_id,
                   dest_chat_id, dest_topic_id, dest_msg_id, grouped_id, created_at
            FROM forwarded_messages WHERE user_id = ?
            """,
            (user_id,),
        )
        forwarded = [dict(r) for r in await cur_fm.fetchall()]
        return {
            "version": 1,
            "exported_at": utc_now_iso(),
            "user_settings": settings,
            "sources": sources,
            "forbidden_topics": forbidden,
            "tg_session": session,
            "topic_mappings": mappings,
            "forwarded_messages": forwarded,
        }

    async def import_user_backup(self, user_id: int, data: dict[str, Any]) -> None:
        """Restore user configuration and deduplication state from exported JSON."""
        await self.ensure_user_initialized(user_id)
        now = utc_now_iso()
        s = data.get("user_settings") or {}
        if s:
            await self.update_settings(
                user_id,
                delay_seconds=float(s.get("delay_seconds", 3.0)),
                final_message=str(s.get("final_message", DEFAULT_FINAL_MESSAGE)),
                final_message_draft=str(
                    s.get("final_message_draft", DEFAULT_FINAL_MESSAGE)
                ),
                final_message_enabled=int(s.get("final_message_enabled", 1)),
                drop_author=int(s.get("drop_author", 1)),
                mode=str(s.get("mode", "once")),
                sync_interval_sec=int(s.get("sync_interval_sec", 30)),
                min_large_size_mb=int(s.get("min_large_size_mb", 100)),
                min_large_count=int(s.get("min_large_count", 3)),
                size_filter_enabled=int(s.get("size_filter_enabled", 1)),
                dest_chat_id=s.get("dest_chat_id"),
                dest_title=str(s.get("dest_title", "")),
                dest_input=str(s.get("dest_input", "")),
                onboarding_done=int(s.get("onboarding_done", 0)),
            )
        for src in data.get("sources") or []:
            await self.add_source(
                user_id,
                int(src["chat_id"]),
                str(src["title"]),
                str(src.get("input_ref", src["chat_id"])),
            )
        async with self._write_lock:
            for ft in data.get("forbidden_topics") or []:
                await self.conn.execute(
                    """
                    INSERT OR IGNORE INTO forbidden_topics (user_id, raw_name, normalized_name)
                    VALUES (?, ?, ?)
                    """,
                    (user_id, str(ft["raw_name"]), str(ft["normalized_name"])),
                )
            sess = data.get("tg_session")
            if sess and sess.get("encrypted_session"):
                await self.conn.execute(
                    """
                    INSERT OR REPLACE INTO tg_sessions
                    (user_id, encrypted_session, tg_account_id, tg_name, tg_username, masked_phone, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        sess["encrypted_session"],
                        int(sess["tg_account_id"]),
                        str(sess.get("tg_name", "")),
                        str(sess.get("tg_username", "")),
                        str(sess.get("masked_phone", "")),
                        now,
                    ),
                )
            for tm in data.get("topic_mappings") or []:
                await self.conn.execute(
                    """
                    INSERT OR IGNORE INTO topic_mappings
                    (user_id, dest_chat_id, normalized_title, dest_topic_id, dest_topic_title,
                     final_message_sent, final_message_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        int(tm["dest_chat_id"]),
                        str(tm["normalized_title"]),
                        int(tm["dest_topic_id"]),
                        str(tm["dest_topic_title"]),
                        int(tm.get("final_message_sent", 0)),
                        int(tm.get("final_message_id", 0)),
                        str(tm.get("created_at", now)),
                    ),
                )
            for fm in data.get("forwarded_messages") or []:
                await self.conn.execute(
                    """
                    INSERT OR IGNORE INTO forwarded_messages (
                        user_id, source_chat_id, source_topic_id, source_msg_id,
                        dest_chat_id, dest_topic_id, dest_msg_id, grouped_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        int(fm["source_chat_id"]),
                        int(fm["source_topic_id"]),
                        int(fm["source_msg_id"]),
                        int(fm["dest_chat_id"]),
                        int(fm["dest_topic_id"]),
                        int(fm.get("dest_msg_id", 0)),
                        int(fm.get("grouped_id", 0)),
                        str(fm.get("created_at", now)),
                    ),
                )
            await self.conn.commit()


# ==============================================================================
# 6. TELETHON SESSION COORDINATOR & MTProto FORUM/MEDIA HELPERS
# ==============================================================================

@dataclass
class PendingAuth:
    client: TelegramClient
    phone: str
    phone_code_hash: str


class SessionCoordinator:
    """Manages encrypted per-user Telethon clients and per-account concurrency locks."""

    def __init__(
        self, config: Config, db: Database, secret_box: SecretBox, logger: logging.Logger
    ) -> None:
        self.config = config
        self.db = db
        self.secret_box = secret_box
        self.logger = logger
        os.makedirs(self.config.sessions_dir, exist_ok=True)
        self._pending_auth: dict[int, PendingAuth] = {}
        self._clients: dict[int, TelegramClient] = {}
        self._client_locks: dict[int, asyncio.Lock] = {}
        self._account_locks: dict[int, asyncio.Lock] = {}
        self._active_account_owners: dict[int, int] = {}

    def _session_file_path(self, user_id: int) -> str:
        return os.path.join(self.config.sessions_dir, f"user_{user_id}.session.enc")

    def _write_encrypted_session_file(self, user_id: int, encrypted: str) -> None:
        path = self._session_file_path(user_id)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(encrypted)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _delete_session_file(self, user_id: int) -> None:
        path = self._session_file_path(user_id)
        if os.path.isfile(path):
            try:
                os.remove(path)
            except OSError:
                pass

    def _get_client_lock(self, user_id: int) -> asyncio.Lock:
        if user_id not in self._client_locks:
            self._client_locks[user_id] = asyncio.Lock()
        return self._client_locks[user_id]

    def get_account_lock(self, tg_account_id: int) -> asyncio.Lock:
        if tg_account_id not in self._account_locks:
            self._account_locks[tg_account_id] = asyncio.Lock()
        return self._account_locks[tg_account_id]

    def is_account_busy_for_other(self, tg_account_id: int, user_id: int) -> int | None:
        owner = self._active_account_owners.get(tg_account_id)
        if owner is not None and owner != user_id:
            return owner
        return None

    @asynccontextmanager
    async def acquire_account(self, tg_account_id: int, user_id: int):
        """Serialize conflicting jobs if two bot users share the same Telegram account."""
        lock = self.get_account_lock(tg_account_id)
        await lock.acquire()
        self._active_account_owners[tg_account_id] = user_id
        try:
            yield
        finally:
            self._active_account_owners.pop(tg_account_id, None)
            lock.release()

    async def get_client(self, user_id: int) -> TelegramClient:
        """Return a connected, authorized TelegramClient for this bot user."""
        async with self._get_client_lock(user_id):
            existing = self._clients.get(user_id)
            if existing is not None:
                if not existing.is_connected():
                    await existing.connect()
                if await existing.is_user_authorized():
                    return existing

            row = await self.db.get_tg_session(user_id)
            if not row:
                raise RuntimeError("Telegram akkaunt ulanmagan. Avval akkauntga kiring.")
            session_str = self.secret_box.decrypt(row["encrypted_session"])
            client = TelegramClient(
                StringSession(session_str),
                self.config.api_id,
                self.config.api_hash,
                device_model="TopicForwarder",
                system_version="RenderLinux",
                app_version="2.0",
            )
            await client.connect()
            if not await client.is_user_authorized():
                await client.disconnect()
                raise RuntimeError(
                    "Telegram session muddati tugagan. Iltimos, qayta kiring."
                )
            self._clients[user_id] = client
            return client

    async def cancel_pending_auth(self, user_id: int) -> None:
        pending = self._pending_auth.pop(user_id, None)
        if pending:
            try:
                await pending.client.disconnect()
            except Exception:
                pass

    async def start_login(self, user_id: int, phone: str) -> str:
        """Initiate phone login and send Telegram verification code."""
        await self.cancel_pending_auth(user_id)
        clean_phone = re.sub(r"[^\d+]", "", phone.strip())
        if not clean_phone.startswith("+"):
            clean_phone = f"+{clean_phone}"
        if len(re.sub(r"\D", "", clean_phone)) < 8:
            raise ValueError("Telefon raqami noto'g'ri. Masalan: +998901234567")

        client = TelegramClient(
            StringSession(),
            self.config.api_id,
            self.config.api_hash,
            device_model="TopicForwarder",
            system_version="RenderLinux",
            app_version="2.0",
        )
        await client.connect()
        try:
            sent = await client.send_code_request(clean_phone)
        except Exception:
            await client.disconnect()
            raise

        self._pending_auth[user_id] = PendingAuth(
            client=client,
            phone=clean_phone,
            phone_code_hash=sent.phone_code_hash,
        )
        return mask_phone(clean_phone)

    async def resend_code(self, user_id: int) -> str:
        pending = self._pending_auth.get(user_id)
        if not pending:
            raise RuntimeError("Faol kirish jarayoni topilmadi. Telefon raqamini qayta kiriting.")
        sent = await pending.client.send_code_request(pending.phone)
        pending.phone_code_hash = sent.phone_code_hash
        return mask_phone(pending.phone)

    async def submit_code(self, user_id: int, raw_code: str) -> str:
        """Submit verification code; returns 'ok' or '2fa_required'."""
        pending = self._pending_auth.get(user_id)
        if not pending:
            raise RuntimeError("Faol kirish jarayoni topilmadi.")
        code = parse_telegram_code(raw_code)
        if len(code) < 4:
            raise ValueError("Kod raqamlardan iborat bo'lishi kerak.")
        try:
            await pending.client.sign_in(
                phone=pending.phone,
                code=code,
                phone_code_hash=pending.phone_code_hash,
            )
        except tg_errors.SessionPasswordNeededError:
            return "2fa_required"

        await self._finalize_login(user_id, pending)
        return "ok"

    async def submit_2fa_password(self, user_id: int, password: str) -> None:
        pending = self._pending_auth.get(user_id)
        if not pending:
            raise RuntimeError("Faol kirish jarayoni topilmadi.")
        await pending.client.sign_in(password=password)
        await self._finalize_login(user_id, pending)

    async def _finalize_login(self, user_id: int, pending: PendingAuth) -> None:
        me = await pending.client.get_me()
        session_str = pending.client.session.save()
        encrypted = self.secret_box.encrypt(session_str)
        tg_name = " ".join(
            part for part in (getattr(me, "first_name", ""), getattr(me, "last_name", "")) if part
        ).strip()
        tg_username = getattr(me, "username", "") or ""
        masked = mask_phone(getattr(me, "phone", "") or pending.phone)

        # Disconnect any previous client for this user cleanly
        old = self._clients.pop(user_id, None)
        if old and old is not pending.client:
            try:
                await old.disconnect()
            except Exception:
                pass

        self._clients[user_id] = pending.client
        self._pending_auth.pop(user_id, None)
        await self.db.save_tg_session(
            user_id=user_id,
            encrypted_session=encrypted,
            tg_account_id=int(me.id),
            tg_name=tg_name,
            tg_username=tg_username,
            masked_phone=masked,
        )
        self._write_encrypted_session_file(user_id, encrypted)
        self.logger.info("User %s Telegram akkauntini muvaffaqiyatli uladi (tg_id=%s)", user_id, me.id)

    async def logout(self, user_id: int) -> None:
        await self.cancel_pending_auth(user_id)
        client = self._clients.pop(user_id, None)
        if client is None:
            try:
                client = await self.get_client(user_id)
                self._clients.pop(user_id, None)
            except Exception:
                client = None
        if client is not None:
            try:
                if not client.is_connected():
                    await client.connect()
                await client.log_out()
            except Exception:
                try:
                    await client.disconnect()
                except Exception:
                    pass
        await self.db.delete_tg_session(user_id)
        self._delete_session_file(user_id)

    async def get_account_status(self, user_id: int) -> dict[str, Any] | None:
        row = await self.db.get_tg_session(user_id)
        if not row:
            return None
        online = False
        try:
            client = await self.get_client(user_id)
            me = await client.get_me()
            if me:
                online = True
        except Exception:
            online = False
        return {**row, "online": online}

    async def disconnect_all(self) -> None:
        for uid in list(self._pending_auth.keys()):
            await self.cancel_pending_auth(uid)
        for client in self._clients.values():
            try:
                await client.disconnect()
            except Exception:
                pass
        self._clients.clear()

    # -- Forum supergroup validation & MTProto helpers --

    async def resolve_and_validate_forum(
        self, client: TelegramClient, raw_ref: str
    ) -> tuple[int, str, types.Channel]:
        """Resolve ID/link/@username and enforce that it is a Topics-enabled forum supergroup."""
        parsed = parse_chat_reference(raw_ref)
        entity: Any = None

        if parsed.kind == "invite":
            res = await client(functions.messages.CheckChatInviteRequest(parsed.value))
            if isinstance(res, types.ChatInviteAlready):
                entity = res.chat
            elif isinstance(res, types.ChatInvite):
                if not getattr(res, "megagroup", False):
                    raise ValueError(
                        "Bu oddiy kanal yoki guruh! Faqat Topics yoqilgan forum superguruhlar qabul qilinadi."
                    )
                if getattr(res, "request_needed", False):
                    raise ValueError(
                        "Bu guruhga qo'shilish uchun admin tasdig'i talab qilinadi. Avval akkaunt bilan guruhga kiring."
                    )
                updates = await client(functions.messages.ImportChatInviteRequest(parsed.value))
                if getattr(updates, "chats", None):
                    entity = updates.chats[0]
            if entity is None:
                raise ValueError("Taklif havolasi orqali guruhni ochib bo'lmadi.")
        elif parsed.kind == "id":
            try:
                entity = await client.get_entity(parsed.value)
            except Exception:
                # Try refreshing dialogs cache once when resolving numeric IDs
                await client.get_dialogs(limit=100)
                entity = await client.get_entity(parsed.value)
        else:
            entity = await client.get_entity(parsed.value)

        if not isinstance(entity, types.Channel):
            raise ValueError(
                "Bu chat oddiy guruh yoki shaxsiy chat. Faqat Topics yoqilgan forum superguruh qabul qilinadi."
            )
        if not getattr(entity, "megagroup", False):
            raise ValueError(
                "Oddiy mavzusiz kanallar qabul qilinmaydi! Faqat forum superguruh kiriting."
            )
        if not getattr(entity, "forum", False):
            raise ValueError(
                "Bu superguruhda Topics (Mavzular) yoqilmagan! Faqat Topics yoqilgan forum superguruh qabul qilinadi."
            )

        bot_api_id = utils.get_peer_id(entity)
        title = clean_display_title(getattr(entity, "title", str(bot_api_id)))
        return int(bot_api_id), title, entity

    async def fetch_all_forum_topics(
        self, client: TelegramClient, chat_entity: Any
    ) -> list[types.ForumTopic]:
        """Fetch every active ForumTopic sorted oldest-to-newest by topic ID."""
        peer = await client.get_input_entity(chat_entity)
        topics: list[types.ForumTopic] = []
        seen_ids: set[int] = set()
        offset_date: Any = None
        offset_id = 0
        offset_topic = 0

        while True:
            result = await client(
                functions.messages.GetForumTopicsRequest(
                    peer=peer,
                    offset_date=offset_date,
                    offset_id=offset_id,
                    offset_topic=offset_topic,
                    limit=100,
                )
            )
            batch = result.topics or []
            if not batch:
                break

            added = 0
            for item in batch:
                if isinstance(item, types.ForumTopic) and item.id not in seen_ids:
                    seen_ids.add(item.id)
                    topics.append(item)
                    added += 1

            last = batch[-1]
            if last.id == offset_topic or added == 0:
                break
            offset_topic = last.id
            offset_id = getattr(last, "top_message", 0) or 0
            msg_dates = {m.id: m.date for m in (result.messages or [])}
            offset_date = msg_dates.get(offset_id)

            total_count = getattr(result, "count", None)
            if total_count is not None and len(seen_ids) >= total_count:
                break

        topics.sort(key=lambda t: t.id)
        return topics

    async def sync_destination_topics(
        self, user_id: int, client: TelegramClient, dest_chat_id: int
    ) -> list[types.ForumTopic]:
        """Discover existing destination topics and register their normalized names."""
        dest_entity = await client.get_entity(dest_chat_id)
        topics = await self.fetch_all_forum_topics(client, dest_entity)
        for topic in topics:
            if getattr(topic, "hidden", False):
                continue
            norm = normalize_topic_title(topic.title)
            if norm:
                await self.db.upsert_topic_mapping(
                    user_id=user_id,
                    dest_chat_id=dest_chat_id,
                    normalized_title=norm,
                    dest_topic_id=int(topic.id),
                    dest_topic_title=clean_display_title(topic.title),
                )
        return topics

    async def get_or_create_destination_topic(
        self,
        user_id: int,
        client: TelegramClient,
        dest_entity: Any,
        dest_chat_id: int,
        source_topic: types.ForumTopic,
    ) -> tuple[int, str]:
        """Return canonical destination topic ID for a normalized title, creating only if missing."""
        display = clean_display_title(source_topic.title)[:128]
        norm = normalize_topic_title(display)

        mapping = await self.db.get_topic_mapping(user_id, dest_chat_id, norm)
        if mapping and mapping["dest_topic_id"]:
            return int(mapping["dest_topic_id"]), str(mapping["dest_topic_title"])

        # Re-check destination forum live before creating to prevent duplicates
        existing_topics = await self.sync_destination_topics(user_id, client, dest_chat_id)
        for t in existing_topics:
            if not getattr(t, "hidden", False) and normalize_topic_title(t.title) == norm:
                return int(t.id), clean_display_title(t.title)

        # If source topic is General (id == 1) and destination has active General topic
        if source_topic.id == 1:
            for t in existing_topics:
                if t.id == 1 and not getattr(t, "hidden", False):
                    await self.db.upsert_topic_mapping(
                        user_id, dest_chat_id, norm, 1, clean_display_title(t.title)
                    )
                    return 1, clean_display_title(t.title)

        peer = await client.get_input_entity(dest_entity)
        icon_emoji_id = getattr(source_topic, "icon_emoji_id", None)
        icon_color = getattr(source_topic, "icon_color", None)
        res = await client(
            functions.messages.CreateForumTopicRequest(
                peer=peer,
                title=display,
                icon_color=icon_color if not icon_emoji_id else None,
                icon_emoji_id=icon_emoji_id,
            )
        )
        new_topic_id: int | None = None
        for upd in getattr(res, "updates", []) or []:
            msg_obj = getattr(upd, "message", None)
            if msg_obj and isinstance(
                getattr(msg_obj, "action", None), types.MessageActionTopicCreate
            ):
                new_topic_id = int(msg_obj.id)
                break
        if new_topic_id is None:
            for upd in getattr(res, "updates", []) or []:
                if isinstance(upd, types.UpdateMessageID):
                    new_topic_id = int(upd.id)
                    break
        if new_topic_id is None:
            refreshed = await self.fetch_all_forum_topics(client, dest_entity)
            for t in refreshed:
                if normalize_topic_title(t.title) == norm:
                    new_topic_id = int(t.id)
                    break
        if new_topic_id is None:
            raise RuntimeError(f"Mavzu yaratildi, lekin ID aniqlanmadi: {display}")

        await self.db.upsert_topic_mapping(
            user_id, dest_chat_id, norm, new_topic_id, display
        )
        return new_topic_id, display

    async def check_destination_permissions(
        self, user_id: int, bot: Bot, dest_chat_id: int
    ) -> dict[str, Any]:
        """Check both Telethon user account permissions and Aiogram bot permissions."""
        client = await self.get_client(user_id)
        entity = await client.get_entity(dest_chat_id)
        perms = await client.get_permissions(entity, "me")

        user_ok = bool(
            perms.is_admin
            or (
                getattr(perms, "send_messages", False)
                and getattr(perms, "send_media", True)
            )
        )
        can_manage_topics = bool(
            perms.is_creator
            or (perms.is_admin and getattr(perms.participant.admin_rights, "manage_topics", False))
        )

        bot_status = "Noma'lum"
        bot_ok = False
        try:
            me_bot = await bot.get_me()
            member = await bot.get_chat_member(dest_chat_id, me_bot.id)
            bot_ok = member.status in (
                ChatMemberStatus.ADMINISTRATOR,
                ChatMemberStatus.CREATOR,
                ChatMemberStatus.MEMBER,
            )
            bot_status = member.status.value
        except Exception as exc:
            bot_status = f"Tekshirib bo'lmadi ({type(exc).__name__})"

        return {
            "user_can_send": user_ok,
            "user_is_admin": bool(perms.is_admin),
            "user_can_manage_topics": can_manage_topics,
            "bot_ok": bot_ok,
            "bot_status": bot_status,
        }


# ==============================================================================
# 7. FORWARDER ENGINE (FILTERING, TEST MODE, ZERO-DUPLICATE COPY, SYNC)
# ==============================================================================

@dataclass
class TopicScanSummary:
    source_chat_id: int
    source_title: str
    topic: types.ForumTopic
    norm_title: str
    display_title: str
    item_entries: list[tuple[int, int]]  # [(msg_id, grouped_id), ...] oldest->newest
    media_count: int
    large_media_count: int
    pending_count: int
    forbidden_reason: str = ""
    size_filter_failed: bool = False
    exists_in_dest: bool = False


class JobCancelledError(Exception):
    """Raised internally when user cancels a running forwarder job."""


@dataclass
class JobControl:
    task: asyncio.Task[Any] | None = None
    pause_event: asyncio.Event = field(default_factory=asyncio.Event)
    cancel_requested: bool = False

    def __post_init__(self) -> None:
        self.pause_event.set()


class ForwarderManager:
    """Per-user isolated forwarder & sync job orchestrator."""

    def __init__(
        self,
        db: Database,
        sessions: SessionCoordinator,
        bot: Bot,
        logger: logging.Logger,
    ) -> None:
        self.db = db
        self.sessions = sessions
        self.bot = bot
        self.logger = logger
        self._controls: dict[int, JobControl] = {}

    def _get_ctrl(self, user_id: int) -> JobControl:
        if user_id not in self._controls:
            self._controls[user_id] = JobControl()
        return self._controls[user_id]

    def is_running(self, user_id: int) -> bool:
        ctrl = self._controls.get(user_id)
        return bool(ctrl and ctrl.task and not ctrl.task.done())

    async def _wait_if_paused_or_cancelled(
        self, user_id: int, ctrl: JobControl, seconds: float = 0.0
    ) -> None:
        """Interruptible sleep honoring pause and cancel immediately."""
        deadline = time.monotonic() + max(0.0, seconds)
        while True:
            if ctrl.cancel_requested:
                raise JobCancelledError()
            if not ctrl.pause_event.is_set():
                await self.db.update_job(user_id, status="paused")
                while not ctrl.pause_event.is_set():
                    if ctrl.cancel_requested:
                        raise JobCancelledError()
                    await asyncio.sleep(0.25)
                await self.db.update_job(user_id, status="running")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            await asyncio.sleep(min(0.4, remaining))

    async def start_job(
        self, user_id: int, mode: str = "once", resume: bool = False
    ) -> str:
        if self.is_running(user_id):
            ctrl = self._get_ctrl(user_id)
            if not ctrl.pause_event.is_set():
                ctrl.pause_event.set()
                await self.db.update_job(user_id, status="running")
                return "resumed"
            return "already_running"

        settings = await self.db.get_settings(user_id)
        if not settings.get("dest_chat_id"):
            raise ValueError("Manzil forum superguruhi tanlanmagan!")
        sources = await self.db.list_sources(user_id)
        if not sources:
            raise ValueError("Kamida bitta manba forum superguruhini qo'shing!")
        sess = await self.db.get_tg_session(user_id)
        if not sess:
            raise ValueError("Telegram akkaunt ulanmagan!")

        ctrl = self._get_ctrl(user_id)
        ctrl.cancel_requested = False
        ctrl.pause_event.set()

        if not resume:
            await self.db.update_job(
                user_id,
                status="running",
                mode=mode,
                current_source_id=0,
                current_source_title="",
                current_topic_id=0,
                current_topic_title="",
                current_msg_id=0,
                total_topics=0,
                processed_topics=0,
                total_items=0,
                processed_items=0,
                copied_media=0,
                skipped_media=0,
                errors_count=0,
                started_at=utc_now_iso(),
                finished_at="",
                elapsed_seconds=0.0,
                last_error="",
            )
        else:
            job = await self.db.get_job(user_id)
            await self.db.update_job(
                user_id,
                status="running",
                mode=mode or job.get("mode", "once"),
                last_error="",
            )

        ctrl.task = asyncio.create_task(
            self._run_job_wrapper(user_id, mode, resume, ctrl)
        )
        return "started"

    async def pause_job(self, user_id: int) -> bool:
        ctrl = self._controls.get(user_id)
        if ctrl and ctrl.task and not ctrl.task.done():
            ctrl.pause_event.clear()
            await self.db.update_job(user_id, status="paused")
            return True
        return False

    async def resume_job(self, user_id: int) -> str:
        ctrl = self._controls.get(user_id)
        if ctrl and ctrl.task and not ctrl.task.done():
            ctrl.pause_event.set()
            await self.db.update_job(user_id, status="running")
            return "resumed"
        job = await self.db.get_job(user_id)
        return await self.start_job(user_id, mode=job.get("mode", "once"), resume=True)

    async def cancel_job(self, user_id: int) -> bool:
        ctrl = self._controls.get(user_id)
        if ctrl and ctrl.task and not ctrl.task.done():
            ctrl.cancel_requested = True
            ctrl.pause_event.set()
            return True
        job = await self.db.get_job(user_id)
        if job["status"] == "paused":
            await self.db.update_job(
                user_id, status="cancelled", finished_at=utc_now_iso()
            )
            return True
        return False

    async def _scan_topic_metadata(
        self,
        client: TelegramClient,
        source_entity: Any,
        source_chat_id: int,
        source_title: str,
        topic: types.ForumTopic,
        forbidden_set: set[str],
        already_forwarded: set[int],
        dest_norm_titles: set[str],
        min_large_bytes: int,
        min_large_count: int,
        size_filter_enabled: bool,
    ) -> TopicScanSummary:
        """Low-RAM metadata scan of one topic (zero media downloads)."""
        display = clean_display_title(topic.title)
        norm = normalize_topic_title(display)
        k_exact, k_stripped = forbidden_match_keys(display)

        summary = TopicScanSummary(
            source_chat_id=source_chat_id,
            source_title=source_title,
            topic=topic,
            norm_title=norm,
            display_title=display,
            item_entries=[],
            media_count=0,
            large_media_count=0,
            pending_count=0,
            exists_in_dest=(norm in dest_norm_titles),
        )

        if k_exact in forbidden_set or k_stripped in forbidden_set:
            summary.forbidden_reason = "Taqiqlangan mavzu ro'yxatida"
            return summary

        if topic.id == 1:
            top_msg = int(getattr(topic, "top_message", 0) or 0)
            if top_msg <= 1:
                return summary
            # General topic messages don't always carry forum_topic reply headers
            iterator = client.iter_messages(
                source_entity, reverse=True, max_id=top_msg + 1
            )
        else:
            iterator = client.iter_messages(
                source_entity, reply_to=int(topic.id), reverse=True
            )

        async for msg in iterator:
            if not msg or isinstance(msg, types.MessageService) or msg.action is not None:
                continue
            if topic.id == 1 and extract_msg_topic_id(msg) != 1:
                continue

            has_media = is_forwardable_media(msg)
            has_text = bool(clean_caption(getattr(msg, "message", "") or ""))
            if not has_media and not has_text:
                continue

            gid = int(getattr(msg, "grouped_id", 0) or 0)
            summary.item_entries.append((int(msg.id), gid))
            if has_media:
                summary.media_count += 1
                size_b = get_message_media_size_bytes(msg)
                if size_b >= min_large_bytes:
                    summary.large_media_count += 1
            if int(msg.id) not in already_forwarded:
                summary.pending_count += 1

        if size_filter_enabled and summary.large_media_count < min_large_count:
            summary.size_filter_failed = True
        return summary

    def _build_forbidden_set(self, rows: list[dict[str, Any]]) -> set[str]:
        keys: set[str] = set()
        for r in rows:
            k1, k2 = forbidden_match_keys(r["raw_name"])
            if k1:
                keys.add(k1)
            if k2:
                keys.add(k2)
        return keys

    async def run_test_mode(self, user_id: int) -> dict[str, Any]:
        """Dry-run inspection across all sources without sending anything."""
        settings = await self.db.get_settings(user_id)
        sources = await self.db.list_sources(user_id)
        if not sources:
            raise ValueError("Sinov rejimi uchun kamida bitta manba qo'shing.")
        sess = await self.db.get_tg_session(user_id)
        if not sess:
            raise ValueError("Telegram akkaunt ulanmagan.")
        tg_account_id = int(sess["tg_account_id"])
        if self.sessions.get_account_lock(tg_account_id).locked():
            raise RuntimeError(
                "Akkaunt hozir faol forwarder jarayoni bilan band. Pauza qiling yoki tugashini kuting."
            )

        client = await self.sessions.get_client(user_id)
        forbidden_rows = await self.db.list_forbidden_topics(user_id)
        forbidden_set = self._build_forbidden_set(forbidden_rows)

        dest_chat_id = settings.get("dest_chat_id")
        dest_norm_titles: set[str] = set()
        expected_errors: list[str] = []

        if dest_chat_id:
            try:
                dest_topics = await self.sessions.sync_destination_topics(
                    user_id, client, int(dest_chat_id)
                )
                dest_norm_titles = {
                    normalize_topic_title(t.title)
                    for t in dest_topics
                    if not getattr(t, "hidden", False)
                }
                perms = await self.sessions.check_destination_permissions(
                    user_id, self.bot, int(dest_chat_id)
                )
                if not perms["user_can_send"]:
                    expected_errors.append("Manzil guruhda akkaunt xabar yuborish huquqiga ega emas.")
                if not perms["user_can_manage_topics"]:
                    expected_errors.append("Manzil guruhda akkauntda 'Mavzularni boshqarish' huquqi yo'q.")
            except Exception as exc:
                expected_errors.append(f"Manzil guruhni tekshirishda xato: {exc}")
        else:
            expected_errors.append("Manzil forum superguruhi hali tanlanmagan.")

        min_bytes = int(settings["min_large_size_mb"]) * 1024 * 1024
        min_cnt = int(settings["min_large_count"])
        size_filter_on = bool(settings["size_filter_enabled"])

        passed_topics: list[dict[str, Any]] = []
        rejected_topics: list[dict[str, Any]] = []
        existing_in_dest_list: list[str] = []
        total_found = 0
        total_media_to_copy = 0

        async with self.sessions.acquire_account(int(sess["tg_account_id"]), user_id):
            for src in sources:
                try:
                    src_entity = await client.get_entity(int(src["chat_id"]))
                    topics = await self.sessions.fetch_all_forum_topics(client, src_entity)
                except Exception as exc:
                    expected_errors.append(f"Manba '{src['title']}' o'qilmadi: {exc}")
                    continue

                already_fwd = (
                    await self.db.get_forwarded_msg_ids(
                        user_id, int(src["chat_id"]), int(dest_chat_id)
                    )
                    if dest_chat_id
                    else set()
                )

                for topic in topics:
                    if getattr(topic, "hidden", False):
                        continue
                    total_found += 1
                    summary = await self._scan_topic_metadata(
                        client=client,
                        source_entity=src_entity,
                        source_chat_id=int(src["chat_id"]),
                        source_title=src["title"],
                        topic=topic,
                        forbidden_set=forbidden_set,
                        already_forwarded=already_fwd,
                        dest_norm_titles=dest_norm_titles,
                        min_large_bytes=min_bytes,
                        min_large_count=min_cnt,
                        size_filter_enabled=size_filter_on,
                    )

                    if summary.forbidden_reason:
                        rejected_topics.append(
                            {
                                "source": src["title"],
                                "title": summary.display_title,
                                "reason": summary.forbidden_reason,
                            }
                        )
                        if dest_chat_id:
                            await self.db.upsert_source_topic_link(
                                user_id,
                                int(src["chat_id"]),
                                int(topic.id),
                                summary.display_title,
                                summary.norm_title,
                                int(dest_chat_id),
                                status="filtered_out",
                                filter_reason=summary.forbidden_reason,
                                total_items=len(summary.item_entries),
                                large_media_count=summary.large_media_count,
                            )
                    elif summary.size_filter_failed:
                        reason = f"{settings['min_large_size_mb']} MB+ media kam ({summary.large_media_count}/{min_cnt})"
                        rejected_topics.append(
                            {
                                "source": src["title"],
                                "title": summary.display_title,
                                "reason": reason,
                            }
                        )
                        if dest_chat_id:
                            await self.db.upsert_source_topic_link(
                                user_id,
                                int(src["chat_id"]),
                                int(topic.id),
                                summary.display_title,
                                summary.norm_title,
                                int(dest_chat_id),
                                status="filtered_out",
                                filter_reason=reason,
                                total_items=len(summary.item_entries),
                                large_media_count=summary.large_media_count,
                            )
                    else:
                        passed_topics.append(
                            {
                                "source": src["title"],
                                "title": summary.display_title,
                                "media_count": summary.media_count,
                                "large_count": summary.large_media_count,
                                "pending": summary.pending_count,
                                "exists_in_dest": summary.exists_in_dest,
                            }
                        )
                        total_media_to_copy += summary.pending_count
                        if summary.exists_in_dest:
                            existing_in_dest_list.append(summary.display_title)

        report = {
            "total_found": total_found,
            "passed_count": len(passed_topics),
            "rejected_count": len(rejected_topics),
            "existing_dest_count": len(set(existing_in_dest_list)),
            "total_media_to_copy": total_media_to_copy,
            "passed_topics": passed_topics[:40],
            "rejected_topics": rejected_topics[:40],
            "existing_topics": sorted(set(existing_in_dest_list))[:30],
            "expected_errors": expected_errors,
        }
        await self.db.save_test_report(user_id, report)
        return report

    async def _run_job_wrapper(
        self, user_id: int, mode: str, resume: bool, ctrl: JobControl
    ) -> None:
        started_mono = time.monotonic()
        prior_elapsed = 0.0
        if resume:
            job = await self.db.get_job(user_id)
            prior_elapsed = float(job.get("elapsed_seconds", 0.0) or 0.0)

        try:
            sess = await self.db.get_tg_session(user_id)
            if not sess:
                raise RuntimeError("Telegram akkaunt ulanmagan.")
            tg_account_id = int(sess["tg_account_id"])
            busy_owner = self.sessions.is_account_busy_for_other(tg_account_id, user_id)
            if busy_owner is not None:
                await self.db.update_job(
                    user_id,
                    status="waiting_session",
                    last_error="Session boshqa vazifa bilan band — navbat kutilmoqda...",
                )

            async with self.sessions.acquire_account(tg_account_id, user_id):
                await self.db.update_job(user_id, status="running", last_error="")
                await self._execute_forward_loop(
                    user_id, mode, ctrl, started_mono, prior_elapsed
                )
        except JobCancelledError:
            elapsed = prior_elapsed + (time.monotonic() - started_mono)
            await self.db.update_job(
                user_id,
                status="cancelled",
                elapsed_seconds=elapsed,
                finished_at=utc_now_iso(),
            )
            await self._notify_user(user_id, "⏹ Forwarder jarayoni butunlay bekor qilindi.")
        except asyncio.CancelledError:
            elapsed = prior_elapsed + (time.monotonic() - started_mono)
            await self.db.update_job(user_id, status="paused", elapsed_seconds=elapsed)
        except Exception as exc:
            elapsed = prior_elapsed + (time.monotonic() - started_mono)
            self.logger.exception("User %s forwarder xatoligi", user_id)
            await self.db.add_error_log(user_id, "Forwarder", str(exc))
            await self.db.update_job(
                user_id,
                status="failed",
                elapsed_seconds=elapsed,
                finished_at=utc_now_iso(),
                last_error=str(exc)[:300],
            )
            await self._notify_user(
                user_id, f"❌ Forwarder xatolik bilan to'xtadi:\n<code>{html.escape(str(exc)[:300])}</code>"
            )

    async def _execute_forward_loop(
        self,
        user_id: int,
        mode: str,
        ctrl: JobControl,
        started_mono: float,
        prior_elapsed: float,
    ) -> None:
        client = await self.sessions.get_client(user_id)
        failed_topic_keys: set[tuple[int, int]] = set()

        while True:
            await self._wait_if_paused_or_cancelled(user_id, ctrl)
            settings = await self.db.get_settings(user_id)
            dest_chat_id = settings.get("dest_chat_id")
            if not dest_chat_id:
                raise RuntimeError("Manzil kanal o'chirilgan yoki tanlanmagan.")
            dest_chat_id = int(dest_chat_id)
            dest_entity = await client.get_entity(dest_chat_id)

            # Pre-sync destination topics so existing topics are always merged
            dest_topics = await self.sessions.sync_destination_topics(
                user_id, client, dest_chat_id
            )
            dest_norm_titles = {
                normalize_topic_title(t.title)
                for t in dest_topics
                if not getattr(t, "hidden", False)
            }

            sources = await self.db.list_sources(user_id)
            if not sources:
                raise RuntimeError("Faol manba kanallar qolmadi.")

            forbidden_set = self._build_forbidden_set(
                await self.db.list_forbidden_topics(user_id)
            )
            min_bytes = int(settings["min_large_size_mb"]) * 1024 * 1024
            min_cnt = int(settings["min_large_count"])
            size_filter_on = bool(settings["size_filter_enabled"])

            # Scan current active sources dynamically (supports adding/replacing mid-run!)
            plans: list[tuple[dict[str, Any], Any, TopicScanSummary]] = []
            for src in sources:
                await self._wait_if_paused_or_cancelled(user_id, ctrl)
                try:
                    src_entity = await client.get_entity(int(src["chat_id"]))
                    topics = await self.sessions.fetch_all_forum_topics(client, src_entity)
                except Exception as exc:
                    await self.db.add_error_log(
                        user_id, f"Manba ({src['title']})", str(exc)
                    )
                    continue

                already_fwd = await self.db.get_forwarded_msg_ids(
                    user_id, int(src["chat_id"]), dest_chat_id
                )

                for topic in topics:
                    if getattr(topic, "hidden", False):
                        continue
                    await self._wait_if_paused_or_cancelled(user_id, ctrl)
                    summary = await self._scan_topic_metadata(
                        client=client,
                        source_entity=src_entity,
                        source_chat_id=int(src["chat_id"]),
                        source_title=src["title"],
                        topic=topic,
                        forbidden_set=forbidden_set,
                        already_forwarded=already_fwd,
                        dest_norm_titles=dest_norm_titles,
                        min_large_bytes=min_bytes,
                        min_large_count=min_cnt,
                        size_filter_enabled=size_filter_on,
                    )

                    if summary.forbidden_reason:
                        await self.db.upsert_source_topic_link(
                            user_id,
                            int(src["chat_id"]),
                            int(topic.id),
                            summary.display_title,
                            summary.norm_title,
                            dest_chat_id,
                            status="filtered_out",
                            filter_reason=summary.forbidden_reason,
                            total_items=len(summary.item_entries),
                            large_media_count=summary.large_media_count,
                        )
                        continue

                    if summary.size_filter_failed:
                        reason = f"{settings['min_large_size_mb']} MB+ media kam ({summary.large_media_count}/{min_cnt})"
                        await self.db.upsert_source_topic_link(
                            user_id,
                            int(src["chat_id"]),
                            int(topic.id),
                            summary.display_title,
                            summary.norm_title,
                            dest_chat_id,
                            status="filtered_out",
                            filter_reason=reason,
                            total_items=len(summary.item_entries),
                            large_media_count=summary.large_media_count,
                        )
                        continue

                    if summary.pending_count == 0 or (int(src["chat_id"]), int(topic.id)) in failed_topic_keys:
                        # Mark complete if already fully copied and never had errors
                        mapping = await self.db.get_topic_mapping(
                            user_id, dest_chat_id, summary.norm_title
                        )
                        dest_tid = int(mapping["dest_topic_id"]) if mapping else 0
                        link_row = await self.db.upsert_source_topic_link(
                            user_id,
                            int(src["chat_id"]),
                            int(topic.id),
                            summary.display_title,
                            summary.norm_title,
                            dest_chat_id,
                            dest_topic_id=dest_tid,
                            total_items=len(summary.item_entries),
                            large_media_count=summary.large_media_count,
                        )
                        if summary.pending_count == 0 and link_row["status"] != "completed" and link_row["errors_count"] == 0 and dest_tid:
                            await self.db.update_source_topic_progress(
                                user_id,
                                int(src["chat_id"]),
                                int(topic.id),
                                dest_chat_id,
                                status="completed",
                            )
                        continue

                    plans.append((src, src_entity, summary))

            if mode == "once" and not plans:
                elapsed = prior_elapsed + (time.monotonic() - started_mono)
                await self.db.update_job(
                    user_id,
                    status="completed",
                    elapsed_seconds=elapsed,
                    finished_at=utc_now_iso(),
                )
                stats = await self.db.get_statistics(user_id)
                await self._notify_user(
                    user_id,
                    f"✅ <b>Ko'chirish yakunlandi!</b>\n"
                    f"📁 Mavzular: <b>{stats['migrated_topics']}</b>\n"
                    f"🎬 Ko'chirilgan media: <b>{stats['copied_media']}</b>\n"
                    f"⚠️ Xatoliklar: <b>{stats['errors_count']}</b>\n"
                    f"⏱ Vaqt: <b>{format_duration(elapsed)}</b>",
                )
                return

            total_topics = len(plans)
            total_items = sum(p[2].pending_count for p in plans)
            await self.db.update_job(
                user_id,
                total_topics=total_topics,
                processed_topics=0,
                total_items=total_items,
                processed_items=0,
            )

            processed_topics = 0
            processed_items = 0

            # Track last occurrence index per normalized topic title so final message
            # is sent only after all sources with that topic finish merging.
            last_norm_idx: dict[str, int] = {}
            for idx, (_, _, p_sum) in enumerate(plans):
                last_norm_idx[p_sum.norm_title] = idx

            for plan_idx, (src, src_entity, summary) in enumerate(plans):
                await self._wait_if_paused_or_cancelled(user_id, ctrl)

                # Re-read settings each topic so live edits (delay, dest, final_msg, drop_author) apply dynamically
                live_settings = await self.db.get_settings(user_id)
                active_dest_id = int(live_settings.get("dest_chat_id") or dest_chat_id)
                if active_dest_id != dest_chat_id:
                    dest_chat_id = active_dest_id
                    dest_entity = await client.get_entity(dest_chat_id)
                    await self.sessions.sync_destination_topics(
                        user_id, client, dest_chat_id
                    )

                # Check if source was deleted/replaced mid-run
                still_exists = await self.db.get_source(user_id, int(src["id"]))
                if not still_exists:
                    processed_topics += 1
                    continue

                dest_topic_id, dest_topic_title = (
                    await self.sessions.get_or_create_destination_topic(
                        user_id=user_id,
                        client=client,
                        dest_entity=dest_entity,
                        dest_chat_id=dest_chat_id,
                        source_topic=summary.topic,
                    )
                )
                await self.db.upsert_source_topic_link(
                    user_id,
                    int(src["chat_id"]),
                    int(summary.topic.id),
                    summary.display_title,
                    summary.norm_title,
                    dest_chat_id,
                    dest_topic_id=dest_topic_id,
                    status="in_progress",
                    filter_reason="",
                    total_items=len(summary.item_entries),
                    large_media_count=summary.large_media_count,
                )
                await self.db.update_job(
                    user_id,
                    current_source_id=int(src["chat_id"]),
                    current_source_title=src["title"],
                    current_topic_id=int(summary.topic.id),
                    current_topic_title=summary.display_title,
                )

                already_fwd = await self.db.get_forwarded_msg_ids(
                    user_id, int(src["chat_id"]), dest_chat_id
                )
                pending_entries = [
                    (mid, gid)
                    for mid, gid in summary.item_entries
                    if mid not in already_fwd
                ]

                # Group consecutive messages sharing the same grouped_id into albums
                units = self._group_message_units(pending_entries)
                topic_had_error = False

                for unit_msg_ids in units:
                    await self._wait_if_paused_or_cancelled(user_id, ctrl)
                    live_settings = await self.db.get_settings(user_id)
                    delay_sec = float(live_settings.get("delay_seconds", 3.0))
                    drop_author = bool(live_settings.get("drop_author", 1))

                    # Fetch only this unit's Message objects (RAM optimal!)
                    fetched = await client.get_messages(src_entity, ids=unit_msg_ids)
                    msgs = [m for m in fetched if m is not None] if isinstance(fetched, list) else ([fetched] if fetched else [])
                    if not msgs:
                        await self.db.record_forwarded_messages(
                            user_id=user_id,
                            source_chat_id=int(src["chat_id"]),
                            source_topic_id=int(summary.topic.id),
                            dest_chat_id=dest_chat_id,
                            dest_topic_id=dest_topic_id,
                            items=[(int(mid), 0, 0) for mid in unit_msg_ids],
                        )
                        processed_items += len(unit_msg_ids)
                        continue
                    msgs.sort(key=lambda m: m.id)

                    await self.db.update_job(
                        user_id, current_msg_id=int(msgs[-1].id)
                    )

                    try:
                        sent_pairs, copied_n, skipped_n, dest_topic_id = (
                            await self._send_unit_with_recovery(
                                user_id=user_id,
                                client=client,
                                src_entity=src_entity,
                                dest_entity=dest_entity,
                                dest_chat_id=dest_chat_id,
                                dest_topic_id=dest_topic_id,
                                source_topic=summary.topic,
                                msgs=msgs,
                                drop_author=drop_author,
                                ctrl=ctrl,
                            )
                        )
                        if sent_pairs:
                            await self.db.record_forwarded_messages(
                                user_id=user_id,
                                source_chat_id=int(src["chat_id"]),
                                source_topic_id=int(summary.topic.id),
                                dest_chat_id=dest_chat_id,
                                dest_topic_id=dest_topic_id,
                                items=sent_pairs,
                            )
                        await self.db.update_source_topic_progress(
                            user_id,
                            int(src["chat_id"]),
                            int(summary.topic.id),
                            dest_chat_id,
                            last_forwarded_msg_id=int(msgs[-1].id),
                            copied_delta=copied_n,
                            skipped_delta=skipped_n,
                        )
                        processed_items += len(msgs)
                        job_now = await self.db.get_job(user_id)
                        await self.db.update_job(
                            user_id,
                            processed_items=processed_items,
                            copied_media=int(job_now["copied_media"]) + copied_n,
                            skipped_media=int(job_now["skipped_media"]) + skipped_n,
                            elapsed_seconds=prior_elapsed
                            + (time.monotonic() - started_mono),
                        )
                    except JobCancelledError:
                        raise
                    except Exception as exc:
                        topic_had_error = True
                        err_text = f"[{summary.display_title} #{msgs[0].id}] {exc}"
                        self.logger.warning("User %s media xato: %s", user_id, err_text)
                        await self.db.add_error_log(user_id, "Media yuborish", err_text)
                        await self.db.update_source_topic_progress(
                            user_id,
                            int(src["chat_id"]),
                            int(summary.topic.id),
                            dest_chat_id,
                            error_delta=1,
                        )
                        job_now = await self.db.get_job(user_id)
                        await self.db.update_job(
                            user_id,
                            errors_count=int(job_now["errors_count"]) + 1,
                            last_error=err_text[:250],
                        )
                        processed_items += len(msgs)

                    # Delay between media sends
                    if delay_sec > 0:
                        await self._wait_if_paused_or_cancelled(user_id, ctrl, delay_sec)

                # Topic completion & final message (Section 10)
                if topic_had_error:
                    failed_topic_keys.add((int(src["chat_id"]), int(summary.topic.id)))
                    await self.db.update_source_topic_progress(
                        user_id,
                        int(src["chat_id"]),
                        int(summary.topic.id),
                        dest_chat_id,
                        status="failed",
                    )
                else:
                    await self.db.update_source_topic_progress(
                        user_id,
                        int(src["chat_id"]),
                        int(summary.topic.id),
                        dest_chat_id,
                        status="completed",
                    )
                    if plan_idx == last_norm_idx.get(summary.norm_title):
                        await self._maybe_send_final_message(
                            user_id=user_id,
                            client=client,
                            dest_entity=dest_entity,
                            dest_chat_id=dest_chat_id,
                            dest_topic_id=dest_topic_id,
                            norm_title=summary.norm_title,
                            ctrl=ctrl,
                        )

                processed_topics += 1
                await self.db.update_job(
                    user_id,
                    processed_topics=processed_topics,
                    elapsed_seconds=prior_elapsed + (time.monotonic() - started_mono),
                )

            if mode == "once":
                # Re-check once more in case a new source was added or replaced mid-run
                continue

            # Auto-sync mode: wait interval and scan again for newly added topics/messages
            sync_interval = int(settings.get("sync_interval_sec", 30) or 30)
            await self.db.update_job(
                user_id,
                current_topic_title="Avto-sinxronlash: yangi xabarlar kutilmoqda...",
                elapsed_seconds=prior_elapsed + (time.monotonic() - started_mono),
            )
            await self._wait_if_paused_or_cancelled(user_id, ctrl, sync_interval)

    @staticmethod
    def _group_message_units(entries: list[tuple[int, int]]) -> list[list[int]]:
        """Group consecutive messages with matching non-zero grouped_id into albums (max 10)."""
        units: list[list[int]] = []
        idx = 0
        n = len(entries)
        while idx < n:
            mid, gid = entries[idx]
            if not gid:
                units.append([mid])
                idx += 1
                continue
            group = [mid]
            j = idx + 1
            while j < n and entries[j][1] == gid and len(group) < 10:
                group.append(entries[j][0])
                j += 1
            units.append(group)
            idx = j
        return units

    async def _maybe_send_final_message(
        self,
        user_id: int,
        client: TelegramClient,
        dest_entity: Any,
        dest_chat_id: int,
        dest_topic_id: int,
        norm_title: str,
        ctrl: JobControl,
    ) -> None:
        settings = await self.db.get_settings(user_id)
        if not settings.get("final_message_enabled", 1):
            return
        text = (settings.get("final_message") or "").strip()
        if not text:
            return
        mapping = await self.db.get_topic_mapping(user_id, dest_chat_id, norm_title)
        if mapping and int(mapping.get("final_message_sent", 0)) == 1:
            return

        sent = await self._call_with_floodwait(
            user_id,
            ctrl,
            lambda: client.send_message(
                dest_entity,
                text,
                reply_to=None if dest_topic_id == 1 else dest_topic_id,
                parse_mode=None,
            ),
        )
        sent_id = int(getattr(sent, "id", 0) or 0)
        await self.db.mark_dest_final_message_sent(
            user_id, dest_chat_id, norm_title, sent_id
        )

    async def _call_with_floodwait(
        self, user_id: int, ctrl: JobControl, fn: Any
    ) -> Any:
        while True:
            await self._wait_if_paused_or_cancelled(user_id, ctrl)
            try:
                return await fn()
            except tg_errors.FloodWaitError as fw:
                wait_sec = int(fw.seconds) + 1
                self.logger.warning(
                    "User %s FloodWait: %s soniya kutilmoqda", user_id, wait_sec
                )
                await self.db.update_job(
                    user_id,
                    last_error=f"Telegram FloodWait: {wait_sec} soniya kutilmoqda...",
                )
                await self._wait_if_paused_or_cancelled(user_id, ctrl, wait_sec)

    async def _send_unit_with_recovery(
        self,
        user_id: int,
        client: TelegramClient,
        src_entity: Any,
        dest_entity: Any,
        dest_chat_id: int,
        dest_topic_id: int,
        source_topic: types.ForumTopic,
        msgs: list[types.Message],
        drop_author: bool,
        ctrl: JobControl,
    ) -> tuple[list[tuple[int, int, int]], int, int, int]:
        """Send a single message or album, handling file_reference refresh and deleted topic recovery."""
        for attempt in range(2):
            try:
                pairs, copied_n, skipped_n = await self._send_unit_once(
                    user_id=user_id,
                    client=client,
                    src_entity=src_entity,
                    dest_entity=dest_entity,
                    dest_topic_id=dest_topic_id,
                    msgs=msgs,
                    drop_author=drop_author,
                    ctrl=ctrl,
                )
                return pairs, copied_n, skipped_n, dest_topic_id
            except tg_errors.FileReferenceExpiredError:
                if attempt == 1:
                    raise
                refreshed = await client.get_messages(
                    src_entity, ids=[int(m.id) for m in msgs]
                )
                msgs = [m for m in (refreshed if isinstance(refreshed, list) else [refreshed]) if m]
                msgs.sort(key=lambda m: m.id)
            except tg_errors.RPCError as rpc_err:
                err_name = type(rpc_err).__name__
                if attempt == 0 and any(
                    k in err_name.upper()
                    for k in ("TOPIC", "REPLY_TO", "MESSAGE_ID_INVALID")
                ):
                    norm = normalize_topic_title(source_topic.title)
                    # Clear stale mapping and recreate destination topic
                    async with self.db._write_lock:
                        await self.db.conn.execute(
                            "DELETE FROM topic_mappings WHERE user_id = ? AND dest_chat_id = ? AND normalized_title = ?",
                            (user_id, dest_chat_id, norm),
                        )
                        await self.db.conn.commit()
                    dest_topic_id, _ = (
                        await self.sessions.get_or_create_destination_topic(
                            user_id, client, dest_entity, dest_chat_id, source_topic
                        )
                    )
                    continue
                raise

        return [], 0, len(msgs), dest_topic_id

    async def _send_unit_once(
        self,
        user_id: int,
        client: TelegramClient,
        src_entity: Any,
        dest_entity: Any,
        dest_topic_id: int,
        msgs: list[types.Message],
        drop_author: bool,
        ctrl: JobControl,
    ) -> tuple[list[tuple[int, int, int]], int, int]:
        reply_obj = (
            None
            if dest_topic_id == 1
            else types.InputReplyToMessage(
                reply_to_msg_id=dest_topic_id, top_msg_id=dest_topic_id
            )
        )
        peer = await client.get_input_entity(dest_entity)

        # Forward-with-header mode if user explicitly disabled drop_author
        if not drop_author:
            sent_list = await self._call_with_floodwait(
                user_id,
                ctrl,
                lambda: client.forward_messages(
                    dest_entity,
                    [int(m.id) for m in msgs],
                    from_peer=src_entity,
                    top_msg_id=None if dest_topic_id == 1 else dest_topic_id,
                    reply_to=reply_obj,
                    drop_author=False,
                ),
            )
            if not isinstance(sent_list, list):
                sent_list = [sent_list]
            pairs = [
                (int(src_m.id), int(getattr(dst_m, "id", 0) or 0), int(src_m.grouped_id or 0))
                for src_m, dst_m in zip(msgs, sent_list)
            ]
            media_cnt = sum(1 for m in msgs if is_forwardable_media(m))
            return pairs, media_cnt, len(msgs) - media_cnt

        # Album (multiple messages with grouped_id)
        if len(msgs) > 1:
            album_items: list[types.InputSingleMedia] = []
            album_msgs: list[types.Message] = []
            overflow_texts: list[str] = []

            for m in msgs:
                if not isinstance(
                    m.media, (types.MessageMediaPhoto, types.MessageMediaDocument)
                ):
                    continue
                input_media = utils.get_input_media(m.media)
                cap = clean_caption(getattr(m, "message", "") or "")
                head, tail = split_caption_overflow(cap, 1024)
                if tail:
                    overflow_texts.append(tail)
                album_items.append(types.InputSingleMedia(media=input_media, message=head))
                album_msgs.append(m)

            if not album_items:
                return (
                    [(int(m.id), 0, int(m.grouped_id or 0)) for m in msgs],
                    0,
                    len(msgs),
                )

            req = functions.messages.SendMultiMediaRequest(
                peer=peer, multi_media=album_items, reply_to=reply_obj
            )
            res = await self._call_with_floodwait(user_id, ctrl, lambda: client(req))
            sent_msgs = client._get_response_message(
                [x.random_id for x in album_items], res, peer
            )
            if not isinstance(sent_msgs, list):
                sent_msgs = [sent_msgs]

            if overflow_texts:
                full_overflow = "\n\n".join(overflow_texts)
                await self._call_with_floodwait(
                    user_id,
                    ctrl,
                    lambda: client.send_message(
                        dest_entity,
                        full_overflow[:4096],
                        reply_to=None if dest_topic_id == 1 else dest_topic_id,
                        parse_mode=None,
                    ),
                )

            pairs = [
                (
                    int(src_m.id),
                    int(getattr(dst_m, "id", 0) or 0),
                    int(src_m.grouped_id or 0),
                )
                for src_m, dst_m in zip(album_msgs, sent_msgs)
            ]
            sent_ids_set = {p[0] for p in pairs}
            for skipped_m in msgs:
                if int(skipped_m.id) not in sent_ids_set:
                    pairs.append((int(skipped_m.id), 0, int(skipped_m.grouped_id or 0)))
            skipped = len(msgs) - len(album_msgs)
            return pairs, len(album_msgs), skipped

        # Single message
        msg = msgs[0]
        cleaned_text = clean_caption(getattr(msg, "message", "") or "")

        if is_forwardable_media(msg):
            if is_sticker_message(msg):
                cleaned_text = ""
            try:
                input_media = utils.get_input_media(msg.media)
            except TypeError:
                # e.g., unanswered quiz poll cannot be rebuilt as InputMediaPoll
                return [(int(msg.id), 0, 0)], 0, 1

            if isinstance(input_media, types.InputMediaEmpty):
                return [(int(msg.id), 0, 0)], 0, 1

            head, tail = split_caption_overflow(cleaned_text, 1024)
            req = functions.messages.SendMediaRequest(
                peer=peer, media=input_media, message=head, reply_to=reply_obj
            )
            res = await self._call_with_floodwait(user_id, ctrl, lambda: client(req))
            sent_msg = client._get_response_message(req, res, peer)
            sent_id = int(getattr(sent_msg, "id", 0) or 0)

            if tail:
                await self._call_with_floodwait(
                    user_id,
                    ctrl,
                    lambda: client.send_message(
                        dest_entity,
                        tail[:4096],
                        reply_to=None if dest_topic_id == 1 else dest_topic_id,
                        parse_mode=None,
                    ),
                )
            return [(int(msg.id), sent_id, 0)], 1, 0

        # Plain text / webpage preview message
        if not cleaned_text:
            return [(int(msg.id), 0, 0)], 0, 1

        has_preview = isinstance(msg.media, types.MessageMediaWebPage)
        sent_msg = await self._call_with_floodwait(
            user_id,
            ctrl,
            lambda: client.send_message(
                dest_entity,
                cleaned_text[:4096],
                reply_to=None if dest_topic_id == 1 else dest_topic_id,
                link_preview=has_preview,
                parse_mode=None,
            ),
        )
        sent_id = int(getattr(sent_msg, "id", 0) or 0)
        return [(int(msg.id), sent_id, 0)], 0, 0

    async def _notify_user(self, user_id: int, text: str) -> None:
        try:
            await self.bot.send_message(user_id, text)
        except Exception:
            pass


# ==============================================================================
# 8. AIOGRAM BOT UI, KEYBOARDS, FSM STATES & HANDLERS
# ==============================================================================

class BotFSM(StatesGroup):
    claim_owner_api_id = State()
    login_phone = State()
    login_code = State()
    login_2fa = State()
    add_source = State()
    replace_source_input = State()
    set_dest = State()
    set_delay = State()
    set_sync_interval = State()
    set_final_msg_text = State()
    add_forbidden_topic = State()
    add_allowed_user = State()
    restore_backup = State()


def main_menu_kb() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="📡 Manba kanallar", callback_data="menu:sources"),
                InlineKeyboardButton(text="🎯 Manzil kanal", callback_data="menu:dest"),
            ],
            [
                InlineKeyboardButton(text="▶️ Forwarder", callback_data="menu:forwarder"),
                InlineKeyboardButton(text="🔄 Sinxronlash", callback_data="menu:sync"),
            ],
            [
                InlineKeyboardButton(text="⚡ Tezlik sozlamalari", callback_data="menu:speed"),
                InlineKeyboardButton(text="💬 Yakuniy xabar", callback_data="menu:final_msg"),
            ],
            [
                InlineKeyboardButton(text="🧹 Filtr sozlamalari", callback_data="menu:filters"),
                InlineKeyboardButton(text="🧪 Sinov rejimi", callback_data="menu:test"),
            ],
            [
                InlineKeyboardButton(text="📊 Statistika", callback_data="menu:stats"),
                InlineKeyboardButton(text="📋 Xatoliklar jurnali", callback_data="menu:logs"),
            ],
            [
                InlineKeyboardButton(text="👤 Telegram akkaunt", callback_data="menu:account"),
                InlineKeyboardButton(text="🔐 Ruxsatlar", callback_data="menu:access"),
            ],
            [
                InlineKeyboardButton(text="💾 Zaxira / Tiklash", callback_data="menu:backup"),
            ],
        ]
    )


def back_to_menu_kb(extra_rows: list[list[InlineKeyboardButton]] | None = None) -> InlineKeyboardMarkup:
    rows = list(extra_rows or [])
    rows.append([InlineKeyboardButton(text="🔙 Bosh menyu", callback_data="menu:home")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def safe_edit_or_send(
    target: Message | CallbackQuery,
    text: str,
    reply_markup: InlineKeyboardMarkup | None = None,
) -> None:
    """Edit callback message safely, ignoring 'message is not modified'."""
    if isinstance(target, CallbackQuery) and target.message:
        try:
            await target.message.edit_text(text, reply_markup=reply_markup)
        except TelegramBadRequest as exc:
            if "message is not modified" not in str(exc).lower():
                await target.message.answer(text, reply_markup=reply_markup)
        await target.answer()
    elif isinstance(target, Message):
        await target.answer(text, reply_markup=reply_markup)


async def try_delete_message(message: Message) -> None:
    """Delete sensitive user input messages (verification code, 2FA password)."""
    try:
        await message.delete()
    except Exception:
        pass


class BotApp:
    """Encapsulates Aiogram router, authorization gate, and all bot menus."""

    def __init__(
        self,
        config: Config,
        db: Database,
        sessions: SessionCoordinator,
        forwarder: ForwarderManager,
        bot: Bot,
        logger: logging.Logger,
    ) -> None:
        self.config = config
        self.db = db
        self.sessions = sessions
        self.forwarder = forwarder
        self.bot = bot
        self.logger = logger
        self.router = Router()
        self._register_handlers()

    async def _check_access(
        self, event: Message | CallbackQuery, state: FSMContext
    ) -> int | None:
        user = event.from_user
        if not user:
            return None
        if isinstance(event, Message) and event.chat.type != "private":
            return None
        if isinstance(event, CallbackQuery) and event.message and event.message.chat.type != "private":
            return None

        allowed = await self.db.authorize_and_touch(
            user.id, user.username, user.first_name
        )
        if allowed:
            return user.id

        # If no allowed users exist in DB yet, allow first user to verify via API_ID
        if not await self.db.has_any_allowed_users():
            cur_state = await state.get_state()
            if cur_state != BotFSM.claim_owner_api_id.state:
                await state.set_state(BotFSM.claim_owner_api_id)
            msg_text = (
                "🔐 <b>Dastlabki sozlash (Birinchi foydalanuvchi)</b>\n\n"
                "Botda hali ruxsatli foydalanuvchilar ro'yxati bo'sh.\n"
                "Xavfsizlik uchun <code>.env</code> / Render'dagi <b>API_ID</b> raqamini kiriting:"
            )
            if isinstance(event, CallbackQuery):
                await event.answer("Avval API_ID tasdiqlang.", show_alert=True)
                if event.message:
                    await event.message.answer(msg_text)
            else:
                await event.answer(msg_text)
            return None

        deny_text = (
            "⛔ <b>Sizda ushbu botdan foydalanish uchun ruxsat yo'q.</b>\n"
            f"Sizning Telegram ID: <code>{user.id}</code>\n"
            "Ruxsat olish uchun ruxsatli foydalanuvchiga ID yoki @username ingizni yuboring."
        )
        if isinstance(event, CallbackQuery):
            await event.answer("Ruxsat yo'q!", show_alert=True)
        else:
            await event.answer(deny_text)
        return None

    async def _render_home(self, user_id: int) -> tuple[str, InlineKeyboardMarkup]:
        settings = await self.db.get_settings(user_id)
        sess = await self.db.get_tg_session(user_id)
        sources = await self.db.list_sources(user_id)
        job = await self.db.get_job(user_id)

        acc_txt = (
            f"✅ {html.escape(sess['masked_phone'])} ({html.escape(sess['tg_name'] or 'Akkaunt')})"
            if sess
            else "❌ Ulanmagan"
        )
        dest_txt = (
            f"🎯 {html.escape(settings['dest_title'])} (<code>{settings['dest_chat_id']}</code>)"
            if settings.get("dest_chat_id")
            else "❌ Tanlanmagan"
        )
        status_map = {
            "idle": "⚪ Kutish",
            "running": "🟢 Ishlamoqda",
            "paused": "⏸ Pauzada",
            "cancelled": "⏹ Bekor qilingan",
            "completed": "✅ Yakunlangan",
            "failed": "❌ Xatolik",
            "waiting_session": "⏳ Session navbatida",
        }
        st = status_map.get(job["status"], job["status"])
        total_i = max(0, int(job["total_items"]))
        pct = (int(job["processed_items"]) / total_i * 100.0) if total_i else 0.0
        mode_txt = "Avto sinxron" if settings["mode"] == "sync" else "Bir martalik"

        text = (
            "🤖 <b>Telegram Topic Auto Forwarder</b>\n\n"
            f"👤 <b>Akkaunt:</b> {acc_txt}\n"
            f"📡 <b>Manbalar:</b> <b>{len(sources)}</b> ta\n"
            f"🎯 <b>Manzil:</b> {dest_txt}\n"
            f"⚡ <b>Tezlik:</b> {settings['delay_seconds']} soniya | <b>Rejim:</b> {mode_txt}\n"
            f"▶️ <b>Forwarder:</b> {st}"
            + (f" ({pct:.1f}%)" if total_i else "")
        )
        return text, main_menu_kb()

    async def _render_onboarding_step(self, user_id: int) -> tuple[str, InlineKeyboardMarkup]:
        sess = await self.db.get_tg_session(user_id)
        settings = await self.db.get_settings(user_id)
        sources = await self.db.list_sources(user_id)

        step1 = "✅" if sess else "1️⃣"
        step2 = "✅" if settings.get("dest_chat_id") else "2️⃣"
        step3 = "✅" if sources else "3️⃣"

        text = (
            "🚀 <b>Bosqichma-bosqich dastlabki sozlash</b>\n\n"
            f"{step1} <b>1-qadam:</b> Telegram akkaunt ulash\n"
            f"{step2} <b>2-qadam:</b> Manzil forum superguruhini ulash\n"
            f"{step3} <b>3-qadam:</b> Manba forum superguruh(lar)ini qo'shish\n"
            f"4️⃣ <b>4-qadam:</b> Tezlik va yakuniy xabarni tekshirish\n\n"
            "Quyidagi tugma orqali keyingi kerakli qadamni bajaring:"
        )
        buttons: list[list[InlineKeyboardButton]] = []
        if not sess:
            buttons.append([InlineKeyboardButton(text="1️⃣ Akkaunt ulash", callback_data="acc:login")])
        elif not settings.get("dest_chat_id"):
            buttons.append([InlineKeyboardButton(text="2️⃣ Manzil kanalni ulash", callback_data="dest:set")])
        elif not sources:
            buttons.append([InlineKeyboardButton(text="3️⃣ Manba kanal qo'shish", callback_data="src:add")])
        else:
            buttons.append([InlineKeyboardButton(text="✅ Sozlashni yakunlash", callback_data="onboard:finish")])
        buttons.append([InlineKeyboardButton(text="📋 Bosh menyuga o'tish", callback_data="onboard:skip")])
        return text, InlineKeyboardMarkup(inline_keyboard=buttons)

    def _register_handlers(self) -> None:
        r = self.router

        @r.message(BotFSM.claim_owner_api_id)
        async def handle_claim_owner(message: Message, state: FSMContext) -> None:
            if not message.from_user or message.chat.type != "private":
                return
            if await self.db.has_any_allowed_users():
                await state.clear()
                return
            val = (message.text or "").strip()
            await try_delete_message(message)
            if not val.isdigit() or int(val) != self.config.api_id:
                await message.answer("❌ API_ID noto'g'ri. Qayta urinib ko'ring:")
                return
            await self.db.add_allowed_user(
                user_id=message.from_user.id,
                added_by=message.from_user.id,
                username=message.from_user.username or "",
                first_name=message.from_user.first_name or "",
            )
            await state.clear()
            text, kb = await self._render_onboarding_step(message.from_user.id)
            await message.answer(
                "✅ Tasdiqlandi! Siz botdan foydalanish huquqini oldingiz.\n\n" + text,
                reply_markup=kb,
            )

        @r.message(CommandStart())
        @r.message(Command("menu"))
        async def cmd_start(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            await state.clear()
            settings = await self.db.get_settings(uid)
            sess = await self.db.get_tg_session(uid)
            sources = await self.db.list_sources(uid)
            if not settings["onboarding_done"] and (
                not sess or not settings.get("dest_chat_id") or not sources
            ):
                text, kb = await self._render_onboarding_step(uid)
                await message.answer(text, reply_markup=kb)
                return
            text, kb = await self._render_home(uid)
            await message.answer(text, reply_markup=kb)

        @r.message(Command("cancel"))
        async def cmd_cancel_fsm(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            await state.clear()
            await self.sessions.cancel_pending_auth(uid)
            text, kb = await self._render_home(uid)
            await message.answer("❎ Amaliyot bekor qilindi.\n\n" + text, reply_markup=kb)

        @r.callback_query(F.data == "menu:home")
        async def cb_home(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            text, kb = await self._render_home(uid)
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data.in_({"onboard:skip", "onboard:finish"}))
        async def cb_onboard_done(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            await self.db.update_settings(uid, onboarding_done=1)
            text, kb = await self._render_home(uid)
            await safe_edit_or_send(call, text, kb)

        # ---------------- ACCOUNT ----------------
        @r.callback_query(F.data == "menu:account")
        async def cb_account(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            info = await self.sessions.get_account_status(uid)
            if info:
                status_str = "🟢 Onlayn" if info["online"] else "🟡 Qayta ulanmoqda / Tekshiring"
                uname = f"@{info['tg_username']}" if info.get("tg_username") else "yo'q"
                text = (
                    "👤 <b>Ulangan Telegram Akkaunt</b>\n\n"
                    f"📱 Telefon: <code>{html.escape(info['masked_phone'])}</code>\n"
                    f"🪪 Ism: <b>{html.escape(info['tg_name'] or 'Nomsiz')}</b>\n"
                    f"🔗 Username: {html.escape(uname)}\n"
                    f"🆔 Telegram ID: <code>{info['tg_account_id']}</code>\n"
                    f"📡 Holat: {status_str}"
                )
                kb = back_to_menu_kb(
                    [
                        [
                            InlineKeyboardButton(
                                text="🔄 Boshqa akkauntga almashtirish",
                                callback_data="acc:login",
                            )
                        ],
                        [
                            InlineKeyboardButton(
                                text="🚪 Akkauntdan chiqish",
                                callback_data="acc:logout_confirm",
                            )
                        ],
                    ]
                )
            else:
                text = (
                    "👤 <b>Telegram Akkaunt Ulanmagan</b>\n\n"
                    "Media va mavzularni ko'chirish uchun shaxsiy Telegram akkauntingizga kiring.\n"
                    "Telefon raqami, tasdiqlash kodi va 2FA parol shifrlangan holda maxfiy saqlanadi."
                )
                kb = back_to_menu_kb(
                    [[InlineKeyboardButton(text="➕ Akkaunt ulash", callback_data="acc:login")]]
                )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "acc:login")
        async def cb_acc_login(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.set_state(BotFSM.login_phone)
            await safe_edit_or_send(
                call,
                "📱 <b>1/3. Telefon raqamini kiriting</b>\n\n"
                "Xalqaro formatda yuboring (masalan: <code>+998901234567</code>).\n"
                "Bekor qilish uchun /cancel bosing.",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.login_phone)
        async def fsm_login_phone(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            phone = (message.text or "").strip()
            await try_delete_message(message)
            try:
                masked = await self.sessions.start_login(uid, phone)
            except tg_errors.FloodWaitError as fw:
                await message.answer(f"⏳ Telegram limiti: {fw.seconds} soniya kuting.")
                return
            except Exception as exc:
                await message.answer(f"❌ Xatolik: {html.escape(str(exc))}\nQayta kiriting:")
                return

            await state.set_state(BotFSM.login_code)
            await message.answer(
                f"📩 <b>2/3. Tasdiqlash kodini kiriting</b> ({html.escape(masked)})\n\n"
                "Telegramdan kelgan kodni probel bilan yozing (masalan: <code>1 2 3 4 5</code>),\n"
                "shunda Telegram kodni bloklamaydi. Xabaringiz darhol o'chiriladi.",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [InlineKeyboardButton(text="🔁 Kodni qayta yuborish", callback_data="acc:resend")],
                        [InlineKeyboardButton(text="❌ Bekor qilish", callback_data="menu:account")],
                    ]
                ),
            )

        @r.callback_query(F.data == "acc:resend")
        async def cb_acc_resend(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            try:
                masked = await self.sessions.resend_code(uid)
                await call.answer(f"Kod qayta yuborildi ({masked})", show_alert=True)
            except Exception as exc:
                await call.answer(f"Xato: {exc}", show_alert=True)

        @r.message(BotFSM.login_code)
        async def fsm_login_code(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            raw_code = message.text or ""
            await try_delete_message(message)
            try:
                res = await self.sessions.submit_code(uid, raw_code)
            except tg_errors.PhoneCodeInvalidError:
                await message.answer("❌ Kod noto'g'ri. Qayta kiriting:")
                return
            except tg_errors.PhoneCodeExpiredError:
                await message.answer("⌛ Kod eskirgan. 'Kodni qayta yuborish' ni bosing yoki /cancel qiling.")
                return
            except Exception as exc:
                await message.answer(f"❌ Kirish xatosi: {html.escape(str(exc))}")
                return

            if res == "2fa_required":
                await state.set_state(BotFSM.login_2fa)
                await message.answer(
                    "🔑 <b>3/3. Ikki bosqichli parol (2FA)</b>\n\n"
                    "Akkauntingizda 2FA parol yoqilgan. Parolni kiriting (xabar darhol o'chiriladi):",
                    reply_markup=back_to_menu_kb(),
                )
                return

            await state.clear()
            settings = await self.db.get_settings(uid)
            if not settings["onboarding_done"]:
                text, kb = await self._render_onboarding_step(uid)
                await message.answer("✅ Telegram akkaunt ulandi!\n\n" + text, reply_markup=kb)
            else:
                text, kb = await self._render_home(uid)
                await message.answer("✅ Telegram akkaunt muvaffaqiyatli ulandi!\n\n" + text, reply_markup=kb)

        @r.message(BotFSM.login_2fa)
        async def fsm_login_2fa(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            password = message.text or ""
            await try_delete_message(message)
            try:
                await self.sessions.submit_2fa_password(uid, password)
            except tg_errors.PasswordHashInvalidError:
                await message.answer("❌ 2FA parol noto'g'ri. Qayta urinib ko'ring:")
                return
            except Exception as exc:
                await message.answer(f"❌ Xatolik: {html.escape(str(exc))}")
                return

            await state.clear()
            settings = await self.db.get_settings(uid)
            if not settings["onboarding_done"]:
                text, kb = await self._render_onboarding_step(uid)
                await message.answer("✅ Telegram akkaunt (2FA bilan) ulandi!\n\n" + text, reply_markup=kb)
            else:
                text, kb = await self._render_home(uid)
                await message.answer("✅ Telegram akkaunt ulandi!\n\n" + text, reply_markup=kb)

        @r.callback_query(F.data == "acc:logout_confirm")
        async def cb_acc_logout_confirm(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await safe_edit_or_send(
                call,
                "⚠️ <b>Akkauntdan chiqishni tasdiqlaysizmi?</b>\n"
                "Session o'chiriladi va faol forwarder to'xtatiladi.",
                InlineKeyboardMarkup(
                    inline_keyboard=[
                        [InlineKeyboardButton(text="✅ Ha, chiqish", callback_data="acc:logout_do")],
                        [InlineKeyboardButton(text="🔙 Yo'q, qaytish", callback_data="menu:account")],
                    ]
                ),
            )

        @r.callback_query(F.data == "acc:logout_do")
        async def cb_acc_logout_do(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await self.forwarder.cancel_job(uid)
            await self.sessions.logout(uid)
            await safe_edit_or_send(
                call,
                "🚪 Telegram akkauntdan chiqildi va session xavfsiz o'chirildi.",
                back_to_menu_kb([[InlineKeyboardButton(text="➕ Yangi akkaunt ulash", callback_data="acc:login")]]),
            )

        # ---------------- SOURCES ----------------
        @r.callback_query(F.data == "menu:sources")
        async def cb_sources(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            sources = await self.db.list_sources(uid)
            lines = ["📡 <b>Manba Forum Superguruhlar</b>\n"]
            if not sources:
                lines.append("Hozircha manba qo'shilmagan.")
            else:
                for i, s in enumerate(sources, 1):
                    lines.append(
                        f"{i}. <b>{html.escape(s['title'])}</b> — <code>{s['chat_id']}</code>"
                    )
            kb = back_to_menu_kb(
                [
                    [
                        InlineKeyboardButton(text="🆔 ID orqali qo'shish", callback_data="src:add"),
                        InlineKeyboardButton(text="🔗 Link orqali qo'shish", callback_data="src:add"),
                    ],
                    [
                        InlineKeyboardButton(text="🔁 Manbani almashtirish", callback_data="src:replace_list"),
                        InlineKeyboardButton(text="🗑 Manbani o'chirish", callback_data="src:delete_list"),
                    ],
                    [
                        InlineKeyboardButton(text="📄 Barcha manbalarni ko'rish", callback_data="src:view_all:0"),
                        InlineKeyboardButton(text="🔍 Manbani tekshirish", callback_data="src:check_list"),
                    ],
                ]
            )
            await safe_edit_or_send(call, "\n".join(lines), kb)

        @r.callback_query(F.data == "src:add")
        async def cb_src_add(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            if not await self.db.get_tg_session(uid):
                await call.answer("Avval Telegram akkauntga kiring!", show_alert=True)
                return
            await state.set_state(BotFSM.add_source)
            await safe_edit_or_send(
                call,
                "📡 <b>Yangi manba forum superguruhini yuboring</b>\n\n"
                "• ID: <code>-1001234567890</code>\n"
                "• Link: <code>https://t.me/guruh_nomi</code> yoki <code>https://t.me/+...</code>\n"
                "• Username: <code>@guruh_nomi</code>\n\n"
                "⚠️ Faqat Topics yoqilgan forum superguruhlar qabul qilinadi.",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.add_source)
        async def fsm_add_source(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            raw_ref = (message.text or "").strip()
            status_msg = await message.answer("⏳ Manba tekshirilmoqda...")
            try:
                client = await self.sessions.get_client(uid)
                chat_id, title, entity = await self.sessions.resolve_and_validate_forum(
                    client, raw_ref
                )
                topics = await self.sessions.fetch_all_forum_topics(client, entity)
                await self.db.add_source(uid, chat_id, title, raw_ref)
            except Exception as exc:
                await status_msg.edit_text(
                    f"❌ Qo'shib bo'lmadi: <b>{html.escape(str(exc))}</b>\n\nBoshqa ID yoki link yuboring:"
                )
                return

            await state.clear()
            settings = await self.db.get_settings(uid)
            if not settings["onboarding_done"]:
                text, kb = await self._render_onboarding_step(uid)
                await status_msg.edit_text(
                    f"✅ Manba qo'shildi: <b>{html.escape(title)}</b> (Mavzular: {len(topics)})\n\n" + text,
                    reply_markup=kb,
                )
            else:
                await status_msg.edit_text(
                    f"✅ Manba qo'shildi!\n"
                    f"📌 Nomi: <b>{html.escape(title)}</b>\n"
                    f"🆔 ID: <code>{chat_id}</code>\n"
                    f"📂 Topilgan mavzular: <b>{len(topics)}</b>",
                    reply_markup=back_to_menu_kb(
                        [[InlineKeyboardButton(text="📡 Manbalarga qaytish", callback_data="menu:sources")]]
                    ),
                )

        @r.callback_query(F.data.startswith("src:view_all:"))
        async def cb_src_view_all(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            page = int(call.data.split(":")[2])
            sources = await self.db.list_sources(uid)
            if not sources:
                await call.answer("Manbalar ro'yxati bo'sh.", show_alert=True)
                return
            start = page * SOURCE_LIST_PAGE_SIZE
            chunk = sources[start : start + SOURCE_LIST_PAGE_SIZE]
            lines = [f"📄 <b>Barcha manbalar ({len(sources)} ta):</b>\n"]
            for idx, s in enumerate(chunk, start + 1):
                lines.append(
                    f"{idx}. <b>{html.escape(s['title'])}</b>\n"
                    f"   ID: <code>{s['chat_id']}</code> | Kiritilgan: <code>{html.escape(s['input_ref'])}</code>"
                )
            nav: list[InlineKeyboardButton] = []
            if page > 0:
                nav.append(InlineKeyboardButton(text="⬅️ Oldingi", callback_data=f"src:view_all:{page - 1}"))
            if start + SOURCE_LIST_PAGE_SIZE < len(sources):
                nav.append(InlineKeyboardButton(text="Keyingi ➡️", callback_data=f"src:view_all:{page + 1}"))
            rows = [nav] if nav else []
            rows.append([InlineKeyboardButton(text="🔙 Manbalar", callback_data="menu:sources")])
            await safe_edit_or_send(call, "\n".join(lines), back_to_menu_kb(rows))

        @r.callback_query(F.data == "src:delete_list")
        async def cb_src_delete_list(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            sources = await self.db.list_sources(uid)
            if not sources:
                await call.answer("O'chirish uchun manba yo'q.", show_alert=True)
                return
            rows = [
                [
                    InlineKeyboardButton(
                        text=f"🗑 {s['title'][:32]}",
                        callback_data=f"src:del:{s['id']}",
                    )
                ]
                for s in sources[:20]
            ]
            rows.append([InlineKeyboardButton(text="🔙 Manbalar", callback_data="menu:sources")])
            await safe_edit_or_send(
                call, "🗑 O'chirmoqchi bo'lgan manbangizni tanlang:", back_to_menu_kb(rows)
            )

        @r.callback_query(F.data.startswith("src:del:"))
        async def cb_src_del(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            sid = int(call.data.split(":")[2])
            await self.db.delete_source(uid, sid)
            await call.answer("Manba o'chirildi!", show_alert=False)
            await cb_sources(call, state)

        @r.callback_query(F.data == "src:replace_list")
        async def cb_src_replace_list(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            sources = await self.db.list_sources(uid)
            if not sources:
                await call.answer("Almashtirish uchun manba yo'q.", show_alert=True)
                return
            rows = [
                [
                    InlineKeyboardButton(
                        text=f"🔁 {s['title'][:32]}",
                        callback_data=f"src:rep:{s['id']}",
                    )
                ]
                for s in sources[:20]
            ]
            rows.append([InlineKeyboardButton(text="🔙 Manbalar", callback_data="menu:sources")])
            await safe_edit_or_send(
                call, "🔁 Qaysi manbani almashtirasiz?", back_to_menu_kb(rows)
            )

        @r.callback_query(F.data.startswith("src:rep:"))
        async def cb_src_rep_pick(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            sid = int(call.data.split(":")[2])
            await state.set_state(BotFSM.replace_source_input)
            await state.update_data(replace_source_id=sid)
            await safe_edit_or_send(
                call,
                "🔁 Yangi manba forum superguruhining ID yoki havolasini yuboring:",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.replace_source_input)
        async def fsm_replace_source(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            data = await state.get_data()
            old_sid = int(data.get("replace_source_id", 0))
            raw_ref = (message.text or "").strip()
            status_msg = await message.answer("⏳ Yangi manba tekshirilmoqda...")
            try:
                client = await self.sessions.get_client(uid)
                chat_id, title, _ = await self.sessions.resolve_and_validate_forum(
                    client, raw_ref
                )
                await self.db.replace_source(uid, old_sid, chat_id, title, raw_ref)
            except Exception as exc:
                await status_msg.edit_text(
                    f"❌ Xatolik: {html.escape(str(exc))}\nQayta yuboring:"
                )
                return
            await state.clear()
            await status_msg.edit_text(
                f"✅ Manba almashtirildi: <b>{html.escape(title)}</b> (<code>{chat_id}</code>)",
                reply_markup=back_to_menu_kb(
                    [[InlineKeyboardButton(text="📡 Manbalar", callback_data="menu:sources")]]
                ),
            )

        @r.callback_query(F.data == "src:check_list")
        async def cb_src_check_list(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            sources = await self.db.list_sources(uid)
            if not sources:
                await call.answer("Tekshirish uchun manba yo'q.", show_alert=True)
                return
            if not await self.db.get_tg_session(uid):
                await call.answer("Avval Telegram akkaunt ulanishi kerak.", show_alert=True)
                return
            await call.answer("Manbalar tekshirilmoqda...")
            lines = ["🔍 <b>Manba kanallar tekshiruvi:</b>\n"]
            try:
                client = await self.sessions.get_client(uid)
                for s in sources:
                    try:
                        cid, title, entity = await self.sessions.resolve_and_validate_forum(
                            client, str(s["chat_id"])
                        )
                        topics = await self.sessions.fetch_all_forum_topics(client, entity)
                        lines.append(
                            f"✅ <b>{html.escape(title)}</b> (<code>{cid}</code>) — {len(topics)} ta mavzu"
                        )
                    except Exception as exc:
                        lines.append(
                            f"❌ <b>{html.escape(s['title'])}</b> — {html.escape(str(exc))}"
                        )
            except Exception as exc:
                lines.append(f"❌ Akkaunt ulanish xatosi: {html.escape(str(exc))}")
            await safe_edit_or_send(
                call,
                "\n".join(lines),
                back_to_menu_kb([[InlineKeyboardButton(text="🔙 Manbalar", callback_data="menu:sources")]]),
            )

        # ---------------- DESTINATION ----------------
        @r.callback_query(F.data == "menu:dest")
        async def cb_dest(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            s = await self.db.get_settings(uid)
            if s.get("dest_chat_id"):
                info = (
                    f"🎯 <b>Manzil Forum Superguruhi</b>\n\n"
                    f"📌 Nomi: <b>{html.escape(s['dest_title'])}</b>\n"
                    f"🆔 ID: <code>{s['dest_chat_id']}</code>"
                )
            else:
                info = "🎯 <b>Manzil kanal tanlanmagan</b>\n\nQuyidan ID yoki link orqali sozlang."

            kb = back_to_menu_kb(
                [
                    [
                        InlineKeyboardButton(text="🆔 ID orqali sozlash", callback_data="dest:set"),
                        InlineKeyboardButton(text="🔗 Link orqali sozlash", callback_data="dest:set"),
                    ],
                    [
                        InlineKeyboardButton(text="🔁 Manzilni almashtirish", callback_data="dest:set"),
                    ],
                    [
                        InlineKeyboardButton(text="📑 Mavjud mavzularni tekshirish", callback_data="dest:topics"),
                        InlineKeyboardButton(text="🛡 Ruxsatlarni tekshirish", callback_data="dest:perms"),
                    ],
                ]
            )
            await safe_edit_or_send(call, info, kb)

        @r.callback_query(F.data == "dest:set")
        async def cb_dest_set(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            if not await self.db.get_tg_session(uid):
                await call.answer("Avval Telegram akkauntga kiring!", show_alert=True)
                return
            await state.set_state(BotFSM.set_dest)
            await safe_edit_or_send(
                call,
                "🎯 <b>Manzil forum superguruhining ID yoki havolasini yuboring</b>\n\n"
                "• ID: <code>-1001234567890</code>\n"
                "• Link: <code>https://t.me/manzil_guruh</code>\n\n"
                "⚠️ Faqat Topics yoqilgan forum superguruh bo'lishi shart.",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.set_dest)
        async def fsm_set_dest(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            raw_ref = (message.text or "").strip()
            status_msg = await message.answer("⏳ Manzil guruh tekshirilmoqda...")
            try:
                client = await self.sessions.get_client(uid)
                chat_id, title, _ = await self.sessions.resolve_and_validate_forum(
                    client, raw_ref
                )
                topics = await self.sessions.sync_destination_topics(uid, client, chat_id)
                await self.db.update_settings(
                    uid, dest_chat_id=chat_id, dest_title=title, dest_input=raw_ref
                )
            except Exception as exc:
                await status_msg.edit_text(
                    f"❌ Manzil sozlanmadi: <b>{html.escape(str(exc))}</b>\nQayta yuboring:"
                )
                return

            await state.clear()
            settings = await self.db.get_settings(uid)
            if not settings["onboarding_done"]:
                text, kb = await self._render_onboarding_step(uid)
                await status_msg.edit_text(
                    f"✅ Manzil saqlandi: <b>{html.escape(title)}</b> (Mavjud mavzular: {len(topics)})\n\n" + text,
                    reply_markup=kb,
                )
            else:
                await status_msg.edit_text(
                    f"✅ Manzil forum superguruhi saqlandi!\n"
                    f"📌 Nomi: <b>{html.escape(title)}</b>\n"
                    f"🆔 ID: <code>{chat_id}</code>\n"
                    f"📑 Mavjud mavzular sinxronlandi: <b>{len(topics)}</b> ta",
                    reply_markup=back_to_menu_kb(
                        [[InlineKeyboardButton(text="🎯 Manzil menyusi", callback_data="menu:dest")]]
                    ),
                )

        @r.callback_query(F.data == "dest:topics")
        async def cb_dest_topics(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            if not s.get("dest_chat_id"):
                await call.answer("Manzil kanal tanlanmagan!", show_alert=True)
                return
            await call.answer("Mavzular yuklanmoqda...")
            try:
                client = await self.sessions.get_client(uid)
                topics = await self.sessions.sync_destination_topics(
                    uid, client, int(s["dest_chat_id"])
                )
                visible = [t for t in topics if not getattr(t, "hidden", False)]
                lines = [
                    f"📑 <b>Manzildagi mavjud mavzular ({len(visible)} ta):</b>\n"
                ]
                for t in visible[:35]:
                    lines.append(f"• {html.escape(clean_display_title(t.title))} (<code>#{t.id}</code>)")
                if len(visible) > 35:
                    lines.append(f"\n... va yana {len(visible) - 35} ta mavzu.")
                await safe_edit_or_send(
                    call,
                    "\n".join(lines),
                    back_to_menu_kb([[InlineKeyboardButton(text="🔙 Manzil", callback_data="menu:dest")]]),
                )
            except Exception as exc:
                await safe_edit_or_send(
                    call, f"❌ Xatolik: {html.escape(str(exc))}", back_to_menu_kb()
                )

        @r.callback_query(F.data == "dest:perms")
        async def cb_dest_perms(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            if not s.get("dest_chat_id"):
                await call.answer("Manzil kanal tanlanmagan!", show_alert=True)
                return
            await call.answer("Ruxsatlar tekshirilmoqda...")
            try:
                res = await self.sessions.check_destination_permissions(
                    uid, self.bot, int(s["dest_chat_id"])
                )
                text = (
                    "🛡 <b>Manzil Guruh Ruxsatlari</b>\n\n"
                    f"👤 Akkaunt xabar/media yuborishi: {'✅ Ha' if res['user_can_send'] else '❌ Yoq'}\n"
                    f"👑 Akkaunt adminligi: {'✅ Ha' if res['user_is_admin'] else '⚠️ Yoq'}\n"
                    f"🗂 Akkaunt mavzu yaratishi: {'✅ Ha' if res['user_can_manage_topics'] else '❌ Yoq (Manage Topics kerak)'}\n"
                    f"🤖 Bot guruhdagi holati: {'✅ ' + res['bot_status'] if res['bot_ok'] else '⚠️ ' + res['bot_status']}"
                )
            except Exception as exc:
                text = f"❌ Ruxsatlarni tekshirishda xato: {html.escape(str(exc))}"
            await safe_edit_or_send(
                call,
                text,
                back_to_menu_kb([[InlineKeyboardButton(text="🔙 Manzil", callback_data="menu:dest")]]),
            )

        # ---------------- FORWARDER & SYNC ----------------
        @r.callback_query(F.data == "menu:forwarder")
        async def cb_forwarder(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            text, kb = await self._render_forwarder_view(uid)
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "menu:sync")
        async def cb_sync_menu(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            mode_label = (
                "2️⃣ Avtomatik sinxronlash (yangi medialarni kuzatib boradi)"
                if s["mode"] == "sync"
                else "1️⃣ Bir martalik ko'chirish (mavjud medialarni ko'chirib tugatadi)"
            )
            text = (
                "🔄 <b>Ish Rejimi va Sinxronlash</b>\n\n"
                f"📌 Joriy rejim: <b>{mode_label}</b>\n"
                f"⏱ Avto-sinxronlash oralig'i: <b>{s['sync_interval_sec']} soniya</b>\n\n"
                "Ikkala rejimda ham dublikat xabarlar yuborilmaydi."
            )
            kb = back_to_menu_kb(
                [
                    [InlineKeyboardButton(text="1️⃣ Bir martalik ko'chirish", callback_data="sync:mode:once")],
                    [InlineKeyboardButton(text="2️⃣ Avtomatik sinxronlash", callback_data="sync:mode:sync")],
                    [InlineKeyboardButton(text="⏱ Oraliqni o'zgartirish", callback_data="sync:interval")],
                    [InlineKeyboardButton(text="▶️ Sinxronlashni boshlash", callback_data="fwd:start:sync")],
                ]
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data.startswith("sync:mode:"))
        async def cb_sync_mode_set(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            mode = call.data.split(":")[2]
            await self.db.update_settings(uid, mode=mode)
            await call.answer("Rejim saqlandi!")
            await cb_sync_menu(call, state)

        @r.callback_query(F.data == "sync:interval")
        async def cb_sync_interval(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.set_state(BotFSM.set_sync_interval)
            await safe_edit_or_send(
                call,
                "⏱ Avto-sinxronlash tekshirish oralig'ini soniyalarda kiriting (masalan: <code>30</code>, min 10):",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.set_sync_interval)
        async def fsm_sync_interval(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            raw = (message.text or "").strip()
            if not raw.isdigit() or int(raw) < 10:
                await message.answer("❌ Kamida 10 soniya butun son kiriting:")
                return
            await self.db.update_settings(uid, sync_interval_sec=int(raw))
            await state.clear()
            await message.answer(
                f"✅ Sinxronlash oralig'i <b>{raw} soniya</b> qilib saqlandi.",
                reply_markup=back_to_menu_kb(
                    [[InlineKeyboardButton(text="🔄 Sinxronlash", callback_data="menu:sync")]]
                ),
            )

        @r.callback_query(F.data.startswith("fwd:start:"))
        async def cb_fwd_start(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            mode = call.data.split(":")[2]
            await self.db.update_settings(uid, mode=mode)
            try:
                res = await self.forwarder.start_job(uid, mode=mode, resume=False)
                await call.answer("Ishga tushirildi!" if res == "started" else "Davom ettirildi!")
            except Exception as exc:
                await call.answer(str(exc)[:180], show_alert=True)
                return
            text, kb = await self._render_forwarder_view(uid)
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "fwd:pause")
        async def cb_fwd_pause(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await self.forwarder.pause_job(uid)
            await call.answer("Vaqtincha to'xtatildi (Pauza).")
            text, kb = await self._render_forwarder_view(uid)
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "fwd:resume")
        async def cb_fwd_resume(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            try:
                await self.forwarder.resume_job(uid)
                await call.answer("Oxirgi joyidan davom ettirildi!")
            except Exception as exc:
                await call.answer(str(exc)[:180], show_alert=True)
                return
            text, kb = await self._render_forwarder_view(uid)
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "fwd:cancel")
        async def cb_fwd_cancel(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await self.forwarder.cancel_job(uid)
            await call.answer("Bekor qilindi!")
            text, kb = await self._render_forwarder_view(uid)
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "fwd:toggle_drop_author")
        async def cb_fwd_drop_author(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            new_val = 0 if s["drop_author"] else 1
            await self.db.update_settings(uid, drop_author=new_val)
            await call.answer(
                "Forward belgisiz ko'chirish yoqildi" if new_val else "Forward belgisi bilan yuborish yoqildi"
            )
            text, kb = await self._render_forwarder_view(uid)
            await safe_edit_or_send(call, text, kb)

        # ---------------- SPEED ----------------
        @r.callback_query(F.data == "menu:speed")
        async def cb_speed(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            s = await self.db.get_settings(uid)
            text = (
                "⚡ <b>Tezlik Sozlamalari (Media orasidagi kutish)</b>\n\n"
                f"⏱ Joriy kutish vaqti: <b>{s['delay_seconds']} soniya</b>\n\n"
                "Telegram FloodWait cheklovlaridan himoyalanish uchun kerakli oraliqni tanlang:"
            )
            kb = back_to_menu_kb(
                [
                    [
                        InlineKeyboardButton(text="1s", callback_data="spd:1"),
                        InlineKeyboardButton(text="3s", callback_data="spd:3"),
                        InlineKeyboardButton(text="5s", callback_data="spd:5"),
                        InlineKeyboardButton(text="10s", callback_data="spd:10"),
                        InlineKeyboardButton(text="30s", callback_data="spd:30"),
                    ],
                    [InlineKeyboardButton(text="✏️ Qo'lda kiritish", callback_data="spd:custom")],
                ]
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data.startswith("spd:"))
        async def cb_speed_set(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            arg = call.data.split(":")[1]
            if arg == "custom":
                await state.set_state(BotFSM.set_delay)
                await safe_edit_or_send(
                    call,
                    "⏱ Kutish vaqtini soniyalarda kiriting (masalan: <code>2</code> yoki <code>1.5</code>):",
                    back_to_menu_kb(),
                )
                return
            await self.db.update_settings(uid, delay_seconds=float(arg))
            await call.answer(f"Tezlik {arg} soniyaga sozlandi!")
            await cb_speed(call, state)

        @r.message(BotFSM.set_delay)
        async def fsm_set_delay(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            raw = (message.text or "").strip().replace(",", ".")
            try:
                val = float(raw)
                if val < 0 or val > 3600:
                    raise ValueError
            except ValueError:
                await message.answer("❌ 0 dan 3600 gacha bo'lgan son kiriting:")
                return
            await self.db.update_settings(uid, delay_seconds=val)
            await state.clear()
            await message.answer(
                f"✅ Kutish vaqti <b>{val} soniya</b> qilib saqlandi.",
                reply_markup=back_to_menu_kb(
                    [[InlineKeyboardButton(text="⚡ Tezlik menyusi", callback_data="menu:speed")]]
                ),
            )

        # ---------------- FINAL MESSAGE ----------------
        @r.callback_query(F.data == "menu:final_msg")
        async def cb_final_msg(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            s = await self.db.get_settings(uid)
            enabled = bool(s["final_message_enabled"])
            saved = s["final_message"] or ""
            draft = s["final_message_draft"] or saved
            unsaved = " <i>(saqlanmagan o'zgarish bor)</i>" if draft != saved else ""
            text = (
                "💬 <b>Yakuniy Xabar Sozlamalari</b>\n\n"
                f"🔘 Holat: {'🟢 Yoqilgan' if enabled else '🔴 Ochirilgan'}\n"
                f"💾 Saqlangan matn: <code>{html.escape(saved)}</code>\n"
                f"📝 Joriy qoralama{unsaved}:\n<blockquote>{html.escape(draft)}</blockquote>"
            )
            kb = back_to_menu_kb(
                [
                    [
                        InlineKeyboardButton(text="✏️ Xabarni o'zgartirish", callback_data="fmsg:edit"),
                        InlineKeyboardButton(text="😀 Emoji qo'shish", callback_data="fmsg:emojis"),
                    ],
                    [
                        InlineKeyboardButton(text="👁 Oldindan ko'rish", callback_data="fmsg:preview"),
                        InlineKeyboardButton(text="💾 Saqlash", callback_data="fmsg:save"),
                    ],
                    [
                        InlineKeyboardButton(
                            text="🔴 O'chirib qo'yish" if enabled else "🟢 Yoqish",
                            callback_data="fmsg:toggle",
                        ),
                        InlineKeyboardButton(
                            text="♻️ Standartga qaytarish",
                            callback_data="fmsg:reset",
                        ),
                    ],
                ]
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "fmsg:edit")
        async def cb_fmsg_edit(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.set_state(BotFSM.set_final_msg_text)
            await safe_edit_or_send(
                call,
                "✏️ Mavzu tugaganda yuboriladigan yangi matnni (emojilar bilan) kiriting:",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.set_final_msg_text)
        async def fsm_fmsg_edit(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            text = (message.text or "").strip()
            if not text:
                await message.answer("❌ Bo'sh matn kiritib bo'lmaydi. Qayta yuboring:")
                return
            await self.db.update_settings(uid, final_message_draft=text[:1000])
            await state.clear()
            await message.answer(
                f"📝 Qoralama yangilandi! Endi 👁 <b>Oldindan ko'rish</b> yoki 💾 <b>Saqlash</b> bosing.",
                reply_markup=back_to_menu_kb(
                    [[InlineKeyboardButton(text="💬 Yakuniy xabar menyusi", callback_data="menu:final_msg")]]
                ),
            )

        @r.callback_query(F.data == "fmsg:emojis")
        async def cb_fmsg_emojis(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            emojis = ["☑️", "✅", "🎬", "🔥", "✨", "📌", "💯", "🍿"]
            row1 = [
                InlineKeyboardButton(text=em, callback_data=f"fmsg:addem:{i}")
                for i, em in enumerate(emojis[:4])
            ]
            row2 = [
                InlineKeyboardButton(text=em, callback_data=f"fmsg:addem:{i + 4}")
                for i, em in enumerate(emojis[4:])
            ]
            await safe_edit_or_send(
                call,
                "😀 Qoralama oxiriga qo'shmoqchi bo'lgan emojini tanlang:",
                back_to_menu_kb(
                    [row1, row2, [InlineKeyboardButton(text="🔙 Orqaga", callback_data="menu:final_msg")]]
                ),
            )

        @r.callback_query(F.data.startswith("fmsg:addem:"))
        async def cb_fmsg_add_emoji(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            emojis = ["☑️", "✅", "🎬", "🔥", "✨", "📌", "💯", "🍿"]
            idx = int(call.data.split(":")[2])
            s = await self.db.get_settings(uid)
            draft = (s["final_message_draft"] or s["final_message"] or "").strip()
            new_draft = f"{draft} {emojis[idx]}".strip()
            await self.db.update_settings(uid, final_message_draft=new_draft)
            await call.answer(f"Emoji qo'shildi: {emojis[idx]}")
            await cb_final_msg(call, state)

        @r.callback_query(F.data == "fmsg:preview")
        async def cb_fmsg_preview(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            draft = s["final_message_draft"] or s["final_message"] or DEFAULT_FINAL_MESSAGE
            await call.answer()
            if call.message:
                await call.message.answer(
                    f"👁 <b>Oldindan ko'rish (manzil mavzusiga shunday tushadi):</b>\n\n{html.escape(draft)}"
                )

        @r.callback_query(F.data == "fmsg:save")
        async def cb_fmsg_save(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            draft = s["final_message_draft"] or DEFAULT_FINAL_MESSAGE
            await self.db.update_settings(uid, final_message=draft)
            await call.answer("💾 Yakuniy xabar saqlandi!", show_alert=True)
            await cb_final_msg(call, state)

        @r.callback_query(F.data == "fmsg:toggle")
        async def cb_fmsg_toggle(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            new_val = 0 if s["final_message_enabled"] else 1
            await self.db.update_settings(uid, final_message_enabled=new_val)
            await call.answer("Yoqildi" if new_val else "O'chirib qo'yildi")
            await cb_final_msg(call, state)

        @r.callback_query(F.data == "fmsg:reset")
        async def cb_fmsg_reset(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await self.db.update_settings(
                uid,
                final_message=DEFAULT_FINAL_MESSAGE,
                final_message_draft=DEFAULT_FINAL_MESSAGE,
                final_message_enabled=1,
            )
            await call.answer("♻️ Standart xabarga qaytarildi!")
            await cb_final_msg(call, state)

        # ---------------- FILTERS ----------------
        @r.callback_query(F.data == "menu:filters")
        async def cb_filters(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            s = await self.db.get_settings(uid)
            forbidden = await self.db.list_forbidden_topics(uid)
            f_names = ", ".join(html.escape(x["raw_name"]) for x in forbidden) or "Yo'q"
            text = (
                "🧹 <b>Filtr Sozlamalari</b>\n\n"
                f"🚫 <b>Taqiqlangan mavzular ({len(forbidden)} ta):</b>\n{f_names}\n\n"
                f"📦 <b>{s['min_large_size_mb']} MB+ media filtri:</b> "
                f"{'🟢 Yoqilgan (kamida ' + str(s['min_large_count']) + ' ta)' if s['size_filter_enabled'] else '🔴 Ochirilgan'}"
            )
            kb = back_to_menu_kb(
                [
                    [
                        InlineKeyboardButton(text="➕ Taqiqlangan mavzu qo'shish", callback_data="flt:add"),
                        InlineKeyboardButton(text="🗑 Taqiqlangan o'chirish", callback_data="flt:del_list"),
                    ],
                    [
                        InlineKeyboardButton(
                            text="📦 100 MB filtr: " + ("O'chirish" if s["size_filter_enabled"] else "Yoqish"),
                            callback_data="flt:toggle_size",
                        )
                    ],
                    [
                        InlineKeyboardButton(
                            text="🚫 Filtrdan o'tmagan mavzular",
                            callback_data="flt:rejected:0",
                        )
                    ],
                ]
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "flt:add")
        async def cb_flt_add(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.set_state(BotFSM.add_forbidden_topic)
            await safe_edit_or_send(
                call,
                "🚫 Ko'chirilmasligi kerak bo'lgan mavzu nomini kiriting (katta-kichik harf farq qilmaydi):",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.add_forbidden_topic)
        async def fsm_flt_add(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            raw = (message.text or "").strip()
            if not raw:
                await message.answer("❌ Bo'sh nom kiritmang.")
                return
            added = await self.db.add_forbidden_topic(uid, raw)
            await state.clear()
            await message.answer(
                "✅ Taqiqlangan ro'yxatga qo'shildi." if added else "ℹ️ Bu nom allaqachon ro'yxatda bor.",
                reply_markup=back_to_menu_kb(
                    [[InlineKeyboardButton(text="🧹 Filtrlar", callback_data="menu:filters")]]
                ),
            )

        @r.callback_query(F.data == "flt:del_list")
        async def cb_flt_del_list(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            forbidden = await self.db.list_forbidden_topics(uid)
            if not forbidden:
                await call.answer("Ro'yxat bo'sh.", show_alert=True)
                return
            rows = [
                [
                    InlineKeyboardButton(
                        text=f"🗑 {x['raw_name'][:32]}",
                        callback_data=f"flt:del:{x['id']}",
                    )
                ]
                for x in forbidden[:25]
            ]
            rows.append([InlineKeyboardButton(text="🔙 Filtrlar", callback_data="menu:filters")])
            await safe_edit_or_send(
                call, "🗑 Qaysi taqiqlangan mavzu nomini o'chirasiz?", back_to_menu_kb(rows)
            )

        @r.callback_query(F.data.startswith("flt:del:"))
        async def cb_flt_del(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            fid = int(call.data.split(":")[2])
            await self.db.delete_forbidden_topic(uid, fid)
            await call.answer("O'chirildi!")
            await cb_filters(call, state)

        @r.callback_query(F.data == "flt:toggle_size")
        async def cb_flt_toggle_size(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            s = await self.db.get_settings(uid)
            new_val = 0 if s["size_filter_enabled"] else 1
            await self.db.update_settings(uid, size_filter_enabled=new_val)
            await call.answer("100 MB filtri o'zgartirildi")
            await cb_filters(call, state)

        @r.callback_query(F.data.startswith("flt:rejected:"))
        async def cb_flt_rejected(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            page = int(call.data.split(":")[2])
            items = await self.db.list_source_topic_links(uid, status="filtered_out")
            if not items:
                await safe_edit_or_send(
                    call,
                    "🚫 <b>Filtrdan o'tmagan mavzular hozircha yo'q.</b>\n\n"
                    "Sinov rejimi yoki forwarder ishlaganda filtrdan o'tmagan mavzular shu yerda ko'rsatiladi.",
                    back_to_menu_kb([[InlineKeyboardButton(text="🔙 Filtrlar", callback_data="menu:filters")]]),
                )
                return
            start = page * TOPIC_LIST_PAGE_SIZE
            chunk = items[start : start + TOPIC_LIST_PAGE_SIZE]
            lines = [f"🚫 <b>Filtrdan o'tmagan mavzular ({len(items)} ta):</b>\n"]
            for it in chunk:
                lines.append(
                    f"• <b>{html.escape(it['source_topic_title'])}</b> — {html.escape(it['filter_reason'])}"
                )
            nav: list[InlineKeyboardButton] = []
            if page > 0:
                nav.append(InlineKeyboardButton(text="⬅️ Oldingi", callback_data=f"flt:rejected:{page - 1}"))
            if start + TOPIC_LIST_PAGE_SIZE < len(items):
                nav.append(InlineKeyboardButton(text="Keyingi ➡️", callback_data=f"flt:rejected:{page + 1}"))
            rows = [nav] if nav else []
            rows.append([InlineKeyboardButton(text="🔙 Filtrlar", callback_data="menu:filters")])
            await safe_edit_or_send(call, "\n".join(lines), back_to_menu_kb(rows))

        # ---------------- TEST MODE ----------------
        @r.callback_query(F.data == "menu:test")
        async def cb_test_menu(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            report = await self.db.get_test_report(uid)
            text = "🧪 <b>Sinov Rejimi (Media yubormasdan tekshirish)</b>\n\n"
            if report:
                text += self._format_test_report(report)
            else:
                text += "Hozircha sinov hisoboti yo'q. Barcha manbalarni tekshirish uchun tugmani bosing."
            kb = back_to_menu_kb(
                [[InlineKeyboardButton(text="🚀 Sinovni boshlash", callback_data="test:run")]]
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "test:run")
        async def cb_test_run(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await call.answer("Sinov rejimi ishga tushdi...")
            if call.message:
                await call.message.edit_text(
                    "🧪 <b>Sinov rejimi ishlamoqda...</b>\nBarcha manba mavzulari tahlil qilinmoqda (media yuklanmaydi)."
                )
            try:
                report = await self.forwarder.run_test_mode(uid)
                text = "🧪 <b>Sinov Rejimi Hisoboti</b>\n\n" + self._format_test_report(report)
            except Exception as exc:
                text = f"❌ Sinov rejimida xato: {html.escape(str(exc))}"
            await safe_edit_or_send(
                call,
                text,
                back_to_menu_kb(
                    [[InlineKeyboardButton(text="🔁 Qayta tekshirish", callback_data="test:run")]]
                ),
            )

        # ---------------- STATS & LOGS ----------------
        @r.callback_query(F.data == "menu:stats")
        async def cb_stats(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            st = await self.db.get_statistics(uid)
            text = (
                "📊 <b>Statistika</b>\n\n"
                f"📡 Jami manbalar: <b>{st['total_sources']}</b>\n"
                f"🔎 Topilgan mavzular: <b>{st['found_topics']}</b>\n"
                f"📤 Ko'chirilgan mavzular: <b>{st['migrated_topics']}</b>\n"
                f"🎬 Ko'chirilgan media soni: <b>{st['copied_media']}</b>\n"
                f"⏭ O'tkazib yuborilgan media: <b>{st['skipped_media']}</b>\n"
                f"⚠️ Xatoliklar: <b>{st['errors_count']}</b>\n"
                f"📈 Hozirgi progress: <b>{build_progress_bar(st['progress_pct'])}</b>\n"
                f"⏱ Ishlash vaqti: <b>{format_duration(st['elapsed_seconds'])}</b>\n"
                f"✅ Tugallangan mavzular: <b>{st['completed_topics']}</b>\n"
                f"⏳ Tugallanmagan mavzular: <b>{st['unfinished_topics']}</b>\n"
                f"🚫 Filtrdan o'tmaganlar: <b>{st['filtered_topics']}</b>"
            )
            kb = back_to_menu_kb(
                [
                    [
                        InlineKeyboardButton(text="🔄 Yangilash", callback_data="menu:stats"),
                        InlineKeyboardButton(text="📋 Mavzular holati", callback_data="stats:topics:0"),
                    ]
                ]
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data.startswith("stats:topics:"))
        async def cb_stats_topics(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            page = int(call.data.split(":")[2])
            links = await self.db.list_source_topic_links(uid)
            if not links:
                await call.answer("Hali mavzular skaner qilinmagan.", show_alert=True)
                return
            start = page * TOPIC_LIST_PAGE_SIZE
            chunk = links[start : start + TOPIC_LIST_PAGE_SIZE]
            icons = {
                "completed": "✅",
                "in_progress": "🔄",
                "pending": "⏳",
                "filtered_out": "🚫",
                "failed": "❌",
            }
            lines = [f"📋 <b>Mavzular holati ({len(links)} ta):</b>\n"]
            for l in chunk:
                ico = icons.get(l["status"], "•")
                lines.append(
                    f"{ico} <b>{html.escape(l['source_topic_title'])}</b> — "
                    f"media: {l['copied_media']}, 100MB+: {l['large_media_count']}"
                )
            nav: list[InlineKeyboardButton] = []
            if page > 0:
                nav.append(InlineKeyboardButton(text="⬅️ Oldingi", callback_data=f"stats:topics:{page - 1}"))
            if start + TOPIC_LIST_PAGE_SIZE < len(links):
                nav.append(InlineKeyboardButton(text="Keyingi ➡️", callback_data=f"stats:topics:{page + 1}"))
            rows = [nav] if nav else []
            rows.append([InlineKeyboardButton(text="🔙 Statistika", callback_data="menu:stats")])
            await safe_edit_or_send(call, "\n".join(lines), back_to_menu_kb(rows))

        @r.callback_query(F.data == "menu:logs")
        async def cb_logs(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            logs = await self.db.list_error_logs(uid, LOG_LIST_PAGE_SIZE)
            if not logs:
                text = "📋 <b>Xatoliklar jurnali bo'sh.</b> Hammasi tartibda!"
            else:
                lines = [f"📋 <b>Oxirgi {len(logs)} ta xatolik:</b>\n"]
                for row in logs:
                    lines.append(
                        f"• <code>{row['created_at']}</code> [<b>{html.escape(row['context'])}</b>]\n"
                        f"  {html.escape(row['message'][:200])}"
                    )
                text = "\n".join(lines)
            kb = back_to_menu_kb(
                [[InlineKeyboardButton(text="🗑 Jurnalni tozalash", callback_data="logs:clear")]]
                if logs
                else []
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "logs:clear")
        async def cb_logs_clear(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await self.db.clear_error_logs(uid)
            await call.answer("Jurnal tozalandi!")
            await cb_logs(call, state)

        # ---------------- ACCESS MANAGEMENT ----------------
        @r.callback_query(F.data == "menu:access")
        async def cb_access(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            users, pending = await self.db.list_allowed_users()
            lines = [
                "🔐 <b>Ruxsatlar va Foydalanuvchilar</b>\n"
                "Barcha ruxsat berilgan foydalanuvchilar teng huquqlarga ega va o'z sozlamalari alohida saqlanadi.\n",
                f"👥 <b>Ruxsatli foydalanuvchilar ({len(users)}):</b>",
            ]
            for u in users:
                uname = f"@{u['username']}" if u.get("username") else "—"
                active = u.get("last_active_at") or "Hali kirmagan"
                lines.append(
                    f"• <code>{u['user_id']}</code> | {html.escape(uname)} | "
                    f"Amallar: <b>{u['actions_count']}</b> | Oxirgi: <code>{active}</code>"
                )
            if pending:
                lines.append(f"\n⏳ <b>Kutilayotgan @username lar ({len(pending)}):</b>")
                for p in pending:
                    lines.append(f"• @{html.escape(p['username'])}")

            kb = back_to_menu_kb(
                [
                    [
                        InlineKeyboardButton(text="➕ ID / @username qo'shish", callback_data="acc_acl:add"),
                        InlineKeyboardButton(text="🚫 Ruxsatni bekor qilish", callback_data="acc_acl:del_list"),
                    ],
                    [InlineKeyboardButton(text="🔄 Yangilash", callback_data="menu:access")],
                ]
            )
            await safe_edit_or_send(call, "\n".join(lines), kb)

        @r.callback_query(F.data == "acc_acl:add")
        async def cb_acl_add(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.set_state(BotFSM.add_allowed_user)
            await safe_edit_or_send(
                call,
                "➕ Ruxsat bermoqchi bo'lgan foydalanuvchining <b>Telegram ID</b> sini "
                "yoki <b>@username</b> ini yuboring:",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.add_allowed_user)
        async def fsm_acl_add(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            raw = (message.text or "").strip()
            if raw.lstrip("-").isdigit():
                await self.db.add_allowed_user(int(raw), added_by=uid)
                msg = f"✅ Foydalanuvchi <code>{raw}</code> qo'shildi."
            elif raw.startswith("@") and len(raw) >= 4:
                await self.db.add_pending_username(raw, added_by=uid)
                msg = f"✅ <b>{html.escape(raw)}</b> ro'yxatga qo'shildi (botga kirishi bilan faollashadi)."
            else:
                await message.answer("❌ Telegram ID (raqam) yoki @username kiriting:")
                return
            await state.clear()
            await message.answer(
                msg,
                reply_markup=back_to_menu_kb(
                    [[InlineKeyboardButton(text="🔐 Ruxsatlar", callback_data="menu:access")]]
                ),
            )

        @r.callback_query(F.data == "acc_acl:del_list")
        async def cb_acl_del_list(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            users, pending = await self.db.list_allowed_users()
            rows: list[list[InlineKeyboardButton]] = []
            for u in users:
                label = f"🚫 {u['user_id']}" + (f" (@{u['username']})" if u.get("username") else "")
                rows.append(
                    [InlineKeyboardButton(text=label[:40], callback_data=f"acc_acl:del:{u['user_id']}")]
                )
            for p in pending:
                rows.append(
                    [InlineKeyboardButton(text=f"🚫 @{p['username']}", callback_data=f"acc_acl:del:@{p['username']}")]
                )
            rows.append([InlineKeyboardButton(text="🔙 Ruxsatlar", callback_data="menu:access")])
            await safe_edit_or_send(
                call, "🚫 Ruxsatini bekor qilmoqchi bo'lgan foydalanuvchini tanlang:", back_to_menu_kb(rows)
            )

        @r.callback_query(F.data.startswith("acc_acl:del:"))
        async def cb_acl_del(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            target = call.data.split(":", 2)[2]
            users, pending = await self.db.list_allowed_users()
            if len(users) + len(pending) <= 1:
                await call.answer("⚠️ Oxirgi ruxsatli foydalanuvchini o'chirib bo'lmaydi!", show_alert=True)
                return
            await self.db.remove_allowed_user_or_username(target)
            await call.answer("Ruxsat bekor qilindi!")
            await cb_access(call, state)

        # ---------------- BACKUP / RESTORE (Render Free Tier Helper) ----------------
        @r.callback_query(F.data == "menu:backup")
        async def cb_backup_menu(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.clear()
            text = (
                "💾 <b>Zaxira va Tiklash (Render uchun foydali)</b>\n\n"
                "Render Free tarifida qayta deploy qilinganda lokal fayllar tozalanishi mumkin.\n"
                "Sozlamalar, manbalar, shifrlangan session va ko'chirilgan xabarlar tarixini JSON qilib "
                "saqlab olishingiz va qayta tiklashingiz mumkin."
            )
            kb = back_to_menu_kb(
                [
                    [InlineKeyboardButton(text="⬇️ Zaxira yuklab olish", callback_data="bkp:export")],
                    [InlineKeyboardButton(text="⬆️ Zaxiradan tiklash", callback_data="bkp:import")],
                ]
            )
            await safe_edit_or_send(call, text, kb)

        @r.callback_query(F.data == "bkp:export")
        async def cb_bkp_export(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            data = await self.db.export_user_backup(uid)
            raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
            doc = BufferedInputFile(raw, filename=f"forwarder_backup_{uid}.json")
            await call.answer()
            if call.message:
                await call.message.answer_document(
                    doc,
                    caption="💾 Zaxira faylingiz (session shifrlangan holda saqlangan). Uni xavfsiz joyda saqlang!",
                )

        @r.callback_query(F.data == "bkp:import")
        async def cb_bkp_import(call: CallbackQuery, state: FSMContext) -> None:
            uid = await self._check_access(call, state)
            if uid is None:
                return
            await state.set_state(BotFSM.restore_backup)
            await safe_edit_or_send(
                call,
                "⬆️ Avval yuklab olingan <code>forwarder_backup_*.json</code> faylini shu yerga yuboring:",
                back_to_menu_kb(),
            )

        @r.message(BotFSM.restore_backup, F.document)
        async def fsm_bkp_import(message: Message, state: FSMContext) -> None:
            uid = await self._check_access(message, state)
            if uid is None:
                return
            doc = message.document
            if not doc or not (doc.file_name or "").endswith(".json"):
                await message.answer("❌ Faqat .json zaxira faylini yuboring.")
                return
            try:
                file_obj = await self.bot.get_file(doc.file_id)
                buf = await self.bot.download_file(file_obj.file_path)
                payload = json.loads(buf.read().decode("utf-8"))
                await self.db.import_user_backup(uid, payload)
            except Exception as exc:
                await message.answer(f"❌ Tiklash xatosi: {html.escape(str(exc))}")
                return
            await state.clear()
            text, kb = await self._render_home(uid)
            await message.answer("✅ Zaxira muvaffaqiyatli tiklandi!\n\n" + text, reply_markup=kb)

    async def _render_forwarder_view(
        self, user_id: int
    ) -> tuple[str, InlineKeyboardMarkup]:
        job = await self.db.get_job(user_id)
        settings = await self.db.get_settings(user_id)
        status = job["status"]
        total_i = max(0, int(job["total_items"]))
        proc_i = int(job["processed_items"])
        pct = (proc_i / total_i * 100.0) if total_i else (100.0 if status == "completed" else 0.0)
        drop_author = bool(settings.get("drop_author", 1))

        text = (
            "▶️ <b>Forwarder Boshqaruvi</b>\n\n"
            f"📌 Holat: <b>{html.escape(status)}</b> | Rejim: <b>{'Avto sinxron' if job['mode'] == 'sync' else 'Bir martalik'}</b>\n"
            f"📡 Manba: <b>{html.escape(job['current_source_title'] or '—')}</b>\n"
            f"📂 Mavzu: <b>{html.escape(job['current_topic_title'] or '—')}</b>\n"
            f"📈 Jarayon: <b>{build_progress_bar(pct)}</b> ({proc_i}/{total_i})\n"
            f"🎬 Ko'chirilgan: <b>{job['copied_media']}</b> | ⏭ O'tkazilgan: <b>{job['skipped_media']}</b> | ⚠️ Xato: <b>{job['errors_count']}</b>\n"
            f"🏷 Forward belgisiz (toza nusxa): <b>{'✅ Ha' if drop_author else '❌ Yoq (forward tegli)'}</b>"
        )
        if job.get("last_error"):
            text += f"\n\nℹ️ <i>{html.escape(job['last_error'][:180])}</i>"

        rows: list[list[InlineKeyboardButton]] = []
        if status == "running" or status == "waiting_session":
            rows.append(
                [
                    InlineKeyboardButton(text="⏸ Vaqtincha to'xtatish", callback_data="fwd:pause"),
                    InlineKeyboardButton(text="⏹ Bekor qilish", callback_data="fwd:cancel"),
                ]
            )
        elif status == "paused":
            rows.append(
                [
                    InlineKeyboardButton(text="▶️ Davom ettirish", callback_data="fwd:resume"),
                    InlineKeyboardButton(text="⏮ Oxirgi joyidan davom", callback_data="fwd:resume"),
                ]
            )
            rows.append([InlineKeyboardButton(text="⏹ Butunlay bekor qilish", callback_data="fwd:cancel")])
        else:
            rows.append(
                [
                    InlineKeyboardButton(text="▶️ Ishga tushirish (1 marta)", callback_data="fwd:start:once"),
                    InlineKeyboardButton(text="🔄 Avto sinxronlash", callback_data="fwd:start:sync"),
                ]
            )
            if status in ("failed", "cancelled"):
                rows.append(
                    [InlineKeyboardButton(text="⏮ Oxirgi joyidan davom ettirish", callback_data="fwd:resume")]
                )

        rows.append(
            [
                InlineKeyboardButton(text="🔁 Yangilash", callback_data="menu:forwarder"),
                InlineKeyboardButton(
                    text="🏷 Forward belgisiz: " + ("Yoqish" if not drop_author else "O'chirish"),
                    callback_data="fwd:toggle_drop_author",
                ),
            ]
        )
        return text, back_to_menu_kb(rows)

    @staticmethod
    def _format_test_report(report: dict[str, Any]) -> str:
        lines = [
            f"🔎 Topilgan mavzular: <b>{report['total_found']}</b>",
            f"✅ Filtrdan o'tgan mavzular: <b>{report['passed_count']}</b>",
            f"🚫 Filtrdan o'tmagan mavzular: <b>{report['rejected_count']}</b>",
            f"🔗 Manzilda mavjud mavzular: <b>{report['existing_dest_count']}</b>",
            f"🎬 Ko'chirilishi kerak media: <b>{report['total_media_to_copy']}</b>",
        ]
        if report.get("passed_topics"):
            lines.append("\n<b>O'tgan mavzular (namuna):</b>")
            for t in report["passed_topics"][:8]:
                tag = " (mavjud)" if t["exists_in_dest"] else ""
                lines.append(
                    f"• {html.escape(t['title'])}{tag}: {t['pending']} ta yangi (100MB+: {t['large_count']})"
                )
        if report.get("rejected_topics"):
            lines.append("\n<b>Filtrdan o'tmaganlar (namuna):</b>")
            for t in report["rejected_topics"][:8]:
                lines.append(f"• {html.escape(t['title'])} — {html.escape(t['reason'])}")
        if report.get("expected_errors"):
            lines.append("\n<b>⚠️ Kutilayotgan muammolar:</b>")
            for err in report["expected_errors"][:5]:
                lines.append(f"• {html.escape(err)}")
        return "\n".join(lines)


# ==============================================================================
# 9. APPLICATION ENTRYPOINT
# ==============================================================================

async def run_app() -> None:
    print("[2/6] Konfiguratsiya tekshirilmoqda...", flush=True)
    try:
        config = Config.from_env()
    except Exception as exc:
        print(f"XATO: Konfiguratsiya xatoligi: {exc}", flush=True)
        sys.exit(1)

    logger = setup_logging(
        config.logs_dir,
        extra_secrets=[config.bot_token, config.api_hash, config.session_secret],
    )
    print("[3/6] Ma'lumotlar bazasi ishga tushirilmoqda...", flush=True)
    db = Database(config.db_path, config)
    await db.init()

    secret_box = SecretBox(config.session_secret)
    sessions = SessionCoordinator(config, db, secret_box, logger)

    print("[4/6] Telegram Bot yaratilmoqda...", flush=True)
    bot = Bot(
        token=config.bot_token,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )
    dp = Dispatcher(storage=MemoryStorage())
    forwarder = ForwarderManager(db, sessions, bot, logger)
    bot_app = BotApp(config, db, sessions, forwarder, bot, logger)
    dp.include_router(bot_app.router)

    print("[5/6] Bot ma'lumotlari tekshirilmoqda...", flush=True)
    try:
        me = await bot.get_me()
        print(f"[6/6] Bot ishga tushdi: @{me.username} (id={me.id})", flush=True)
        logger.info("Bot polling boshlandi: @%s", me.username)
        await bot.delete_webhook(drop_pending_updates=False)
        await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())
    except TelegramForbiddenError as exc:
        print(f"XATO: BOT_TOKEN noto'g'ri yoki bloklangan: {exc}", flush=True)
        sys.exit(1)
    finally:
        await sessions.disconnect_all()
        await db.close()
        await bot.session.close()


def main() -> None:
    def _handle_sig(*_: object) -> None:
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGTERM, _handle_sig)
    except Exception:
        pass

    try:
        asyncio.run(run_app())
    except KeyboardInterrupt:
        print("Dastur to'xtatildi.", flush=True)
    except Exception as exc:
        print(f"XATO: Kutilmagan xatolik: {exc}", flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
