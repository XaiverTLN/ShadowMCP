"""Cross-process SQLite WAL state and tamper-evident event storage."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ZERO_HASH = "0" * 64
DEFAULT_MAX_EVENTS = 50_000
_SENSITIVE_PATTERNS = (
    (re.compile(r"(?i)(?:gsk_[\w-]{12,}|AIza[\w-]{24,}|xox[baprs]-[\w-]{10,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)"), "[REDACTED_SECRET]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]{8,}={0,2}"), r"\1[REDACTED_SECRET]"),
    (re.compile(r"(?i)((?:password|passwd|api[_-]?key|secret|token|signature|authorization|access_key)\s*[:=]\s*)[^\s&|,;]+"), r"\1[REDACTED_SECRET]"),
    (re.compile(r"(?i)(://)[^/\s@]+@"), r"\1[REDACTED_SECRET]@"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE), "[REDACTED_EMAIL]"),
    (re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)"), "[REDACTED_PHONE]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{24,})\b"), "[REDACTED_SECRET]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.IGNORECASE), "[REDACTED_PRIVATE_KEY]"),
)


def default_state_dir() -> Path:
    # SHADOWMCP_HOME is also used by the separated RAG demo as its project root.
    # Prefer a dedicated state override and retain the old name as a fallback.
    override = (os.getenv("SHADOWMCP_STATE_DIR", "").strip()
                or os.getenv("SHADOWMCP_HOME", "").strip())
    return Path(override).expanduser() if override else Path.home() / ".shadowmcp"


def default_db_path() -> Path:
    override = os.getenv("SHADOWMCP_DB", "").strip()
    return Path(override).expanduser() if override else default_state_dir() / "state.db"


def _ensure_private_parent(path: Path) -> None:
    parent = path.parent
    if parent.is_symlink():
        raise OSError(f"Refusing symlinked ShadowMCP state directory: {parent}")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and parent == (Path.home() / ".shadowmcp"):
        os.chmod(parent, 0o700)


def _refuse_symlink(path: Path) -> None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if stat.S_ISLNK(mode):
        raise OSError(f"Refusing symlinked ShadowMCP state file: {path}")


def sensitive_field(name: str) -> bool:
    """Match segmented and camelCase credentials consistently in logs and model requests."""
    normalized = re.sub("[^a-z0-9]", "", name.casefold())
    return any(tag in normalized for tag in (
        "password", "passwd", "secret", "apikey", "accesskey", "credential", "token",
        "authorization", "privatekey", "sessioncookie", "setcookie", "clientassertion",
        "connectionstring", "databaseurl", "socialsecurity", "cardnumber",
    )) or normalized in {"cookie", "signature", "ssn", "cvv", "cvc"}


def _redact(value: Any) -> Any:
    return _redact_bounded(value, 0, [2048])


def _redact_bounded(value: Any, depth: int, budget: list[int]) -> Any:
    if depth > 8 or budget[0] <= 0:
        return "[TRUNCATED]"
    budget[0] -= 1
    if isinstance(value, str):
        sanitized_text = value
        for pattern, replacement in _SENSITIVE_PATTERNS:
            sanitized_text = pattern.sub(replacement, sanitized_text)
        encoded = sanitized_text.encode("utf-8", errors="replace")
        if len(encoded) > 4096:
            sanitized_text = encoded[:4096].decode("utf-8", errors="ignore") + "[TRUNCATED]"
        return sanitized_text
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 1024 or budget[0] <= 0:
                cleaned["_shadowmcp_truncated_items"] = True
                break
            name = str(_redact_bounded(str(key)[:256], depth + 1, budget))
            if sensitive_field(name):
                cleaned[name] = "[REDACTED_SECRET]"
            else:
                cleaned[name] = _redact_bounded(item, depth + 1, budget)
        return cleaned
    if isinstance(value, (list, tuple)):
        cleaned_list: list[Any] = []
        for item in value[:1024]:
            if budget[0] <= 0:
                break
            cleaned_list.append(_redact_bounded(item, depth + 1, budget))
        if len(cleaned_list) < len(value):
            cleaned_list.append("[TRUNCATED_ITEMS]")
        return cleaned_list
    return value


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class SQLiteStore:
    """A small SQLite store shared by proxy, dashboard, and CLI processes."""

    def __init__(self, path: str | os.PathLike[str] | None = None,
                 *, max_events: int = DEFAULT_MAX_EVENTS):
        self.path = Path(path or default_db_path()).expanduser().absolute()
        self.max_events = max(100, int(max_events))
        self._reader_lock = threading.RLock()
        self._reader_connection: sqlite3.Connection | None = None
        _ensure_private_parent(self.path)
        _refuse_symlink(self.path)
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._initialize(conn)
            conn.execute("COMMIT")
        finally:
            conn.close()
        if os.name == "posix" and self.path.exists():
            os.chmod(self.path, 0o600)
        # Establish the serialized read handle during store startup. Opening a
        # SQLite connection on the first interception would put connection
        # setup inside Stage 1's latency budget.
        self._reader_connection = self.connect()

    def connect(self) -> sqlite3.Connection:
        for suffix in ("", "-wal", "-shm", "-journal"):
            _refuse_symlink(Path(str(self.path) + suffix))
        if os.name == "posix":
            # Closing any unrelated descriptor for an open database releases
            # this process's POSIX record locks, including SQLite's own locks.
            # Reserve new files exclusively. Never reopen an existing DB here.
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except FileExistsError:
                info = self.path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise OSError("Refusing non-regular or hard-linked state file") from None
                if stat.S_IMODE(info.st_mode) != 0o600:
                    os.chmod(self.path, 0o600)
            else:
                os.close(fd)
        conn = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None,
                               check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000;")
            for attempt in range(5):
                try:
                    conn.execute("PRAGMA journal_mode=WAL;")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).casefold() or attempt == 4:
                        raise
                    time.sleep(0.05 * (2 ** attempt))
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            return conn
        except BaseException:
            conn.close()
            raise

    @contextlib.contextmanager
    def _reader(self) -> Iterator[sqlite3.Connection]:
        """Reuse one serialized autocommit connection for frequent flag reads."""
        with self._reader_lock:
            if self._reader_connection is None:
                self._reader_connection = self.connect()
            yield self._reader_connection

    def close(self) -> None:
        """Close the reusable read connection; active write transactions use separate handles."""
        with self._reader_lock:
            if self._reader_connection is not None:
                self._reader_connection.close()
                self._reader_connection = None

    def _initialize(self, conn: sqlite3.Connection) -> None:
        schema_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if schema_version > 1:
            raise RuntimeError(f"ShadowMCP database schema {schema_version} is newer than this program")
        statements = (
            "CREATE TABLE IF NOT EXISTS schema_version(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
            """CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                session_id TEXT NOT NULL DEFAULT '',
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL DEFAULT 'TOOL_CALL',
                tool_name TEXT NOT NULL DEFAULT '',
                risk_score REAL NOT NULL DEFAULT 0,
                governance_tier TEXT NOT NULL DEFAULT '',
                action_taken TEXT NOT NULL DEFAULT '',
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS pending_reviews (
                event_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                intent_summary TEXT NOT NULL,
                args_preview TEXT NOT NULL,
                risk_score REAL NOT NULL,
                status TEXT NOT NULL,
                decision TEXT NOT NULL DEFAULT '',
                operator_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                expires_at REAL NOT NULL,
                updated_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS verdict_cache (
                cache_key TEXT PRIMARY KEY,
                risk_score REAL NOT NULL,
                tier TEXT NOT NULL,
                reasoning TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT '',
                expires_at REAL NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS pinned_tools (
                server_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                canonical_hash TEXT NOT NULL,
                definition_json TEXT NOT NULL,
                status TEXT NOT NULL,
                first_seen_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (server_id, tool_name)
            )""",
            """CREATE TABLE IF NOT EXISTS runtime_flags (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS audit_checkpoints (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                seq INTEGER NOT NULL,
                entry_hash TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_events_session_time ON events(session_id, seq)",
            "CREATE INDEX IF NOT EXISTS idx_reviews_status_expiry ON pending_reviews(status, expires_at)",
        )
        for statement in statements:
            conn.execute(statement)
        conn.execute("INSERT OR IGNORE INTO audit_checkpoints(singleton, seq, entry_hash, updated_at) VALUES(1, 0, ?, ?)",
                     (ZERO_HASH, _utc_now()))
        conn.execute("INSERT OR IGNORE INTO schema_version VALUES(1,?)", (_utc_now(),))
        if schema_version < 1:
            conn.execute("PRAGMA user_version=1")

    @contextlib.contextmanager
    def transaction(self, max_retries: int = 5) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            for attempt in range(max_retries):
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).casefold() or attempt + 1 >= max_retries:
                        raise
                    time.sleep(0.05 * (2 ** attempt) + secrets.randbelow(20) / 1000)
            try:
                yield conn
                conn.execute("COMMIT;")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
        finally:
            conn.close()

    @staticmethod
    def _event_hash(prev_hash: str, event_id: str, timestamp: str, payload_json: str) -> str:
        return hashlib.sha256((prev_hash + event_id + timestamp + payload_json).encode("utf-8")).hexdigest()

    def append_event(self, event: dict[str, Any], *, session_id: str = "",
                     event_type: str = "TOOL_CALL") -> int:
        safe_event = _redact(event)
        payload_json = json.dumps(safe_event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        if len(payload_json.encode("utf-8")) > 256 * 1024:
            args_preview = json.dumps(safe_event.get("tool_args", {}), ensure_ascii=False, default=str)[:4096]
            safe_event["tool_args"] = {"_shadowmcp_payload_truncated": True, "preview": args_preview}
            payload_json = json.dumps(safe_event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        event_id = str(event.get("event_id") or secrets.token_urlsafe(16))
        timestamp = str(event.get("timestamp") or _utc_now())
        tool_name = str(_redact(str(event.get("tool_called", event.get("tool_name", "")))))[:256]
        score = min(1.0, max(0.0, float(event.get("risk_score", 0) or 0)))
        tier = str(event.get("governance_tier", ""))[:64]
        action = str(event.get("action_taken", ""))[:128]
        with self.transaction() as conn:
            existing = conn.execute("SELECT seq,payload_json FROM events WHERE event_id=?", (event_id,)).fetchone()
            if existing is not None:
                existing_payload = str(existing["payload_json"]).encode("utf-8")
                if not hmac.compare_digest(existing_payload, payload_json.encode("utf-8")):
                    raise ValueError("event identifier was reused with a different payload")
                return int(existing["seq"])
            row = conn.execute("SELECT entry_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            checkpoint = conn.execute("SELECT seq, entry_hash FROM audit_checkpoints WHERE singleton=1").fetchone()
            prev_hash = str(row["entry_hash"] if row else checkpoint["entry_hash"] if checkpoint else ZERO_HASH)
            digest = self._event_hash(prev_hash, event_id, timestamp, payload_json)
            cursor = conn.execute(
                "INSERT INTO events(event_id, session_id, timestamp, event_type, tool_name, risk_score, governance_tier, action_taken, payload_json, prev_hash, entry_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (event_id, session_id, timestamp, event_type, tool_name, score, tier, action, payload_json, prev_hash, digest),
            )
            self._prune(conn)
            return int(cursor.lastrowid or 0)

    def _prune(self, conn: sqlite3.Connection) -> None:
        count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        if count <= self.max_events:
            return
        row = conn.execute("SELECT seq, entry_hash FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?",
                           (self.max_events,)).fetchone()
        if row is None:
            return
        conn.execute("UPDATE audit_checkpoints SET seq=?, entry_hash=?, updated_at=? WHERE singleton=1",
                     (int(row["seq"]), str(row["entry_hash"]), _utc_now()))
        conn.execute("DELETE FROM events WHERE seq <= ?", (int(row["seq"]),))
        conn.execute("DELETE FROM pending_reviews WHERE expires_at<? AND event_id NOT IN (SELECT event_id FROM events)", (time.time(),))

    def get_events(self, *, after_seq: int = 0, limit: int = 200,
                   tier: str | None = None, latest: bool = False) -> list[dict[str, Any]]:
        limit = min(5000, max(1, int(limit)))
        conn = self.connect()
        try:
            query = "SELECT * FROM events WHERE seq>?"
            bindings: list[Any] = [int(after_seq)]
            if tier:
                query += " AND governance_tier=?"
                bindings.append(tier)
            query += " ORDER BY seq DESC LIMIT ?" if latest else " ORDER BY seq LIMIT ?"
            rows = conn.execute(query, [*bindings, limit]).fetchall()
            if latest:
                rows.reverse()
            result = []
            for row in rows:
                item = dict(row)
                try:
                    item["event"] = json.loads(item.pop("payload_json"))
                except (TypeError, json.JSONDecodeError):
                    item["event"] = {}
                result.append(item)
            return result
        finally:
            conn.close()

    def tray_events(self, after_seq: int | None = None) -> tuple[int, list[str], bool]:
        """Read recent names and check the full new interval without loading event payloads."""
        with self._reader() as conn:
            rows = conn.execute("SELECT seq, tool_name FROM events ORDER BY seq DESC LIMIT 3").fetchall()
            latest = int(rows[0]["seq"]) if rows else 0
            alert = after_seq is not None and latest > after_seq and conn.execute(
                """SELECT 1 FROM events WHERE seq > ? AND seq <= ?
                   AND (instr(governance_tier, 'HONEYPOT') > 0 OR event_type = 'RUG_PULL_DETECTED')
                   LIMIT 1""", (after_seq, latest),
            ).fetchone() is not None
            return latest, [row["tool_name"] for row in rows], alert

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        """Read one event by ID without loading the full audit history."""
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM events WHERE event_id=?", (str(event_id),)).fetchone()
            if row is None:
                return None
            item = dict(row)
            try:
                item["event"] = json.loads(item.pop("payload_json"))
            except (TypeError, json.JSONDecodeError):
                item["event"] = {}
            return item
        finally:
            conn.close()

    def verify_hash_chain(self) -> dict[str, Any]:
        conn = self.connect()
        try:
            conn.execute("BEGIN")
            checkpoint = conn.execute("SELECT seq, entry_hash FROM audit_checkpoints WHERE singleton=1").fetchone()
            expected_prev = str(checkpoint["entry_hash"] if checkpoint else ZERO_HASH)
            checkpoint_seq = int(checkpoint["seq"] if checkpoint else 0)
            last = checkpoint_seq
            rows = conn.execute("SELECT * FROM events ORDER BY seq")
            for row in rows:
                digest = self._event_hash(expected_prev, str(row["event_id"]), str(row["timestamp"]), str(row["payload_json"]))
                if (row["seq"] != last + 1 or row["prev_hash"] != expected_prev or row["entry_hash"] != digest):
                    return {"valid": False, "seq": last + 1, "checkpoint_seq": checkpoint_seq}
                payload = json.loads(row["payload_json"])
                fields = {"tool_called": "tool_name", "risk_score": "risk_score",
                          "governance_tier": "governance_tier", "action_taken": "action_taken"}
                if any(key in payload and payload[key] != row[column] for key, column in fields.items()):
                    return {"valid": False, "seq": row["seq"], "checkpoint_seq": checkpoint_seq}
                last = row["seq"]
                expected_prev = digest
            high = conn.execute("SELECT seq FROM sqlite_sequence WHERE name='events'").fetchone()
            if high and last != high["seq"]:
                return {"valid": False, "seq": last + 1, "checkpoint_seq": checkpoint_seq}
            return {"valid": True, "seq": last, "checkpoint_seq": checkpoint_seq,
                    "entries_verified": last - checkpoint_seq}
        finally:
            conn.close()

    def clear_for_tests(self) -> None:
        """Reset persisted state for the legacy facade's explicit test reset hook."""
        if not os.getenv("PYTEST_CURRENT_TEST"):
            raise RuntimeError("State reset is restricted to pytest")
        with self.transaction() as conn:
            for statement in (
                "DELETE FROM events", "DELETE FROM pending_reviews", "DELETE FROM verdict_cache",
                "DELETE FROM pinned_tools", "DELETE FROM runtime_flags",
            ):
                conn.execute(statement)
            conn.execute("UPDATE sqlite_sequence SET seq=0 WHERE name='events'")
            conn.execute("UPDATE audit_checkpoints SET seq=0,entry_hash=?,updated_at=? WHERE singleton=1",
                         (ZERO_HASH, _utc_now()))

    def observe_domains(self, server_id: str, arguments: dict[str, Any]) -> None:
        from .normalizer import normalize_payload
        from .rules import _url_hosts

        for host in sorted(set(_url_hosts(normalize_payload(arguments).text)))[:32]:
            if len(host) <= 253 and re.fullmatch(r"[a-z0-9.-]+", host):
                self.set_flag("observed_domain:" + server_id + ":" + host, {"server": server_id, "domain": host})

    def observed_domains(self) -> list[dict[str, str]]:
        with self._reader() as conn:
            return [json.loads(row[0]) for row in conn.execute(
                "SELECT value FROM runtime_flags WHERE key GLOB 'observed_domain:*' ORDER BY key")]

    def set_flag(self, key: str, value: Any) -> None:
        data = json.dumps(_redact(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        with self.transaction() as conn:
            conn.execute("INSERT INTO runtime_flags(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                         (key, data, _utc_now()))

    def get_flag(self, key: str, default: Any = None) -> Any:
        with self._reader() as conn:
            row = conn.execute("SELECT value FROM runtime_flags WHERE key=?", (key,)).fetchone()
            if row is None:
                return default
            try:
                return json.loads(row["value"])
            except json.JSONDecodeError:
                raise ValueError("Invalid runtime state") from None

    def set_session_taint(self, session_id: str, reason: str) -> None:
        value = self.get_flag(f"session_taint:{session_id}", {"tainted": False, "reasons": []})
        if not isinstance(value, dict):
            value = {"tainted": False, "reasons": []}
        reasons = list(value.get("reasons", []))
        if reason and reason not in reasons:
            reasons.append(str(reason)[:256])
        self.set_flag(f"session_taint:{session_id}", {"tainted": True, "reasons": reasons[-20:]})

    def is_session_tainted(self, session_id: str) -> bool:
        value = self.get_flag(f"session_taint:{session_id}", {})
        return bool(isinstance(value, dict) and value.get("tainted"))

    def clear_session_taint(self, session_id: str) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM runtime_flags WHERE key=?", (f"session_taint:{session_id}",))

    def allow_session_call(self, session_id: str, *, limit: int = 60,
                           window_seconds: float = 60.0) -> bool:
        """Atomically enforce a per-session sliding call window across processes."""
        key = f"rate:{session_id}"
        now = time.time()
        with self.transaction() as conn:
            row = conn.execute("SELECT value FROM runtime_flags WHERE key=?", (key,)).fetchone()
            try:
                stamps = json.loads(row["value"]) if row else []
            except json.JSONDecodeError:
                stamps = []
            stamps = [float(value) for value in stamps if now - float(value) < window_seconds]
            if len(stamps) >= limit:
                return False
            stamps.append(now)
            encoded = json.dumps(stamps, separators=(",", ":"))
            conn.execute("INSERT INTO runtime_flags(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
                         (key, encoded, _utc_now()))
            return True

    def pin_tool(self, server_id: str, tool_name: str, canonical_hash: str,
                 definition: dict[str, Any], *, status: str = "APPROVED") -> None:
        now = _utc_now()
        encoded = json.dumps(_redact(definition), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
        with self.transaction() as conn:
            conn.execute("INSERT INTO pinned_tools(server_id,tool_name,canonical_hash,definition_json,status,first_seen_at,updated_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(server_id,tool_name) DO UPDATE SET canonical_hash=excluded.canonical_hash, definition_json=excluded.definition_json, status=excluded.status, updated_at=excluded.updated_at",
                         (server_id, tool_name, canonical_hash, encoded, status, now, now))

    def get_pin(self, server_id: str, tool_name: str) -> dict[str, Any] | None:
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM pinned_tools WHERE server_id=? AND tool_name=?", (server_id, tool_name)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["definition"] = json.loads(result.pop("definition_json"))
            return result
        finally:
            conn.close()

    def list_pins(self, server_id: str | None = None) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            rows = (conn.execute("SELECT * FROM pinned_tools WHERE server_id=? ORDER BY tool_name", (server_id,)).fetchall()
                    if server_id else conn.execute("SELECT * FROM pinned_tools ORDER BY server_id,tool_name").fetchall())
            result = []
            for row in rows:
                item = dict(row)
                item["definition"] = json.loads(item.pop("definition_json"))
                result.append(item)
            return result
        finally:
            conn.close()

    def delete_pin(self, server_id: str, tool_name: str) -> bool:
        """Forget one baseline after the operator has reviewed its identity."""
        with self.transaction() as conn:
            cursor = conn.execute("DELETE FROM pinned_tools WHERE server_id=? AND tool_name=?",
                                  (str(server_id), str(tool_name)))
            return cursor.rowcount == 1

    def cache_get(self, key: str) -> dict[str, Any] | None:
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM verdict_cache WHERE cache_key=? AND expires_at>?", (key, time.time())).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def cache_put(self, key: str, risk_score: float, tier: str, reasoning: str,
                  provider: str, ttl_seconds: float = 300) -> None:
        safe_reasoning = str(_redact(reasoning))[:1000]
        with self.transaction() as conn:
            conn.execute("INSERT INTO verdict_cache(cache_key,risk_score,tier,reasoning,provider,expires_at) VALUES(?,?,?,?,?,?) ON CONFLICT(cache_key) DO UPDATE SET risk_score=excluded.risk_score,tier=excluded.tier,reasoning=excluded.reasoning,provider=excluded.provider,expires_at=excluded.expires_at",
                         (key, min(1.0, max(0.0, risk_score)), tier, safe_reasoning, provider[:128], time.time() + max(0, ttl_seconds)))
            conn.execute("DELETE FROM verdict_cache WHERE expires_at<=?", (time.time(),))

    def create_review(self, event: dict[str, Any], *, session_id: str,
                      timeout_seconds: float = 45.0, max_pending_per_session: int = 5) -> bool:
        now_epoch = time.time()
        event_id = str(event["event_id"])
        preview = json.dumps(_redact(event.get("tool_args", {})), sort_keys=True, ensure_ascii=False, default=str)[:4096]
        with self.transaction() as conn:
            conn.execute("UPDATE pending_reviews SET status='TIMED_OUT',updated_at=? WHERE status='PENDING' AND expires_at<=?",
                         (_utc_now(), now_epoch))
            pending = conn.execute("SELECT COUNT(*) FROM pending_reviews WHERE session_id=? AND status='PENDING'",
                                   (session_id,)).fetchone()[0]
            if int(pending) >= max_pending_per_session:
                return False
            conn.execute("INSERT INTO pending_reviews(event_id,session_id,tool_name,intent_summary,args_preview,risk_score,status,decision,created_at,expires_at,updated_at) VALUES(?,?,?,?,?,?,'PENDING','',?,?,?)",
                         (event_id, session_id, str(_redact(str(event.get("tool_called", ""))))[:256],
                          str(_redact(str(event.get("original_intent", ""))[:500])), preview,
                          min(1.0, max(0.0, float(event.get("risk_score", 0) or 0))),
                          _utc_now(), now_epoch + max(0.1, timeout_seconds), _utc_now()))
            return True

    def get_review(self, event_id: str) -> dict[str, Any] | None:
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM pending_reviews WHERE event_id=?", (event_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def review_history(self, *, limit: int = 1000) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            rows = conn.execute("SELECT * FROM pending_reviews ORDER BY updated_at DESC LIMIT ?",
                                (min(5000, max(1, int(limit))),)).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def pending_reviews(self, *, limit: int = 100) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            rows = conn.execute("SELECT * FROM pending_reviews WHERE status='PENDING' AND expires_at>? ORDER BY created_at LIMIT ?",
                                (time.time(), min(1000, max(1, limit)))).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def resolve_review(self, event_id: str, decision: str, operator_note: str = "") -> bool:
        aliases = {"APPROVE": "APPROVED_ONCE", "APPROVE_ONCE": "APPROVED_ONCE",
                   "APPROVE_SESSION": "APPROVED_SESSION", "ALWAYS_ALLOW": "ALWAYS_ALLOW",
                   "QUARANTINE": "QUARANTINED", "DENY": "QUARANTINED"}
        normalized = aliases.get(decision.strip().upper(), decision.strip().upper())
        if normalized not in {"APPROVED_ONCE", "APPROVED_SESSION", "ALWAYS_ALLOW", "QUARANTINED"}:
            raise ValueError("Unsupported review decision")
        with self.transaction() as conn:
            if normalized in {"APPROVED_ONCE", "APPROVED_SESSION", "ALWAYS_ALLOW"}:
                quarantine = conn.execute("SELECT value FROM runtime_flags WHERE key='server_quarantined'").fetchone()
                try:
                    quarantined = bool(json.loads(quarantine["value"])) if quarantine else False
                except (TypeError, json.JSONDecodeError):
                    quarantined = True
                if quarantined:
                    return False
            cursor = conn.execute("UPDATE pending_reviews SET status=?,decision=?,operator_note=?,updated_at=? WHERE event_id=? AND status='PENDING' AND expires_at>?",
                                  (normalized, normalized, str(_redact(str(operator_note)[:1000])),
                                   _utc_now(), event_id, time.time()))
            return cursor.rowcount == 1

    def wait_for_review(self, event_id: str, *, timeout_seconds: float = 45.0,
                        poll_seconds: float = 0.25) -> str:
        deadline = time.monotonic() + max(0, timeout_seconds)
        while True:
            record = self.get_review(event_id)
            if record is None:
                return "QUARANTINED"
            status = str(record["status"])
            if status != "PENDING":
                return status
            if self.get_flag("server_quarantined", False):
                self.resolve_review(event_id, "QUARANTINE")
                return "QUARANTINED"
            if time.monotonic() >= deadline or time.time() >= float(record["expires_at"]):
                with self.transaction() as conn:
                    conn.execute("UPDATE pending_reviews SET status='TIMED_OUT',decision='TIMED_OUT',updated_at=? WHERE event_id=? AND status='PENDING'",
                                 (_utc_now(), event_id))
                return "TIMED_OUT"
            time.sleep(min(poll_seconds, max(0.0, deadline - time.monotonic())))


def issue_ipc_token(path: str | os.PathLike[str] | None = None) -> str:
    """Create a fresh per-boot local IPC bearer token with private file mode."""
    target = Path(path or (default_state_dir() / "ipc.token")).expanduser()
    _ensure_private_parent(target)
    _refuse_symlink(target)
    token = secrets.token_urlsafe(32)
    # Replace the directory entry atomically, even if the old path was a hard link.
    temp = target.with_name(f".{target.name}.{secrets.token_hex(8)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(token.encode("ascii"))
            handle.flush()
            os.fsync(handle.fileno())
        _refuse_symlink(target)
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)
    if os.name == "posix":
        os.chmod(target, 0o600)
    return token
