"""SQLite storage for the dashboard.

Holds four kinds of data: detected events, flow records (bytes up and down
per connection, the token usage proxy), named config documents (the
uploaded baseline and provider policy, stored as the JSON text the CLI uses,
plus dashboard settings), and prompts captured by the opt-in browser extension.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone

from sensor.detector import ApiCallEvent
from sensor.flows import FlowRecord

EVENT_FIELDS = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "dst_port",
    "hostname",
    "provider",
    "usage_type",
    "detection_method",
    "packet_bytes",
    "client_fingerprint",
    "client_type",
)

FLOW_FIELDS = (
    "start",
    "end",
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
    "hostname",
    "provider",
    "usage_type",
    "bytes_up",
    "bytes_down",
    "packets",
)
# Seconds a write waits for another write to finish before failing.
BUSY_TIMEOUT_SECONDS = 30

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    provider TEXT NOT NULL,
    usage_type TEXT NOT NULL DEFAULT 'api',
    detection_method TEXT NOT NULL,
    packet_bytes INTEGER NOT NULL,
    client_fingerprint TEXT NOT NULL DEFAULT '',
    client_type TEXT NOT NULL DEFAULT '',
    UNIQUE (timestamp, src_ip, dst_ip, dst_port, hostname, detection_method)
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    start TEXT NOT NULL,
    "end" TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    hostname TEXT NOT NULL,
    provider TEXT NOT NULL,
    usage_type TEXT NOT NULL,
    bytes_up INTEGER NOT NULL,
    bytes_down INTEGER NOT NULL,
    packets INTEGER NOT NULL,
    UNIQUE (start, "end", src_ip, dst_ip, dst_port, protocol)
);
CREATE INDEX IF NOT EXISTS idx_flows_start ON flows (start);
CREATE INDEX IF NOT EXISTS idx_flows_end ON flows ("end");
CREATE TABLE IF NOT EXISTS config (
    name TEXT PRIMARY KEY,
    body TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS prompts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    user_name TEXT NOT NULL,
    site TEXT NOT NULL,
    page_url TEXT NOT NULL,
    prompt TEXT NOT NULL,
    response TEXT NOT NULL,
    severity TEXT NOT NULL,
    findings TEXT NOT NULL,
    content_hash TEXT NOT NULL UNIQUE,
    src_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_prompts_captured ON prompts (captured_at);
CREATE INDEX IF NOT EXISTS idx_prompts_user ON prompts (user_name);
CREATE TABLE IF NOT EXISTS alert_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    action TEXT NOT NULL,
    alert_time TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    signal TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    by_name TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    client_ip TEXT NOT NULL DEFAULT '',
    resolution TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    baseline_status TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alert_actions_key ON alert_actions (alert_time, src_ip, signal);
"""

PROMPT_FIELDS = (
    "id", "received_at", "captured_at", "user_name", "site", "page_url",
    "prompt", "response", "severity", "findings",
)
ALERT_PROMPT_FIELDS = ("src_ip", "captured_at", "site", "severity", "findings")
ALERT_ACTION_FIELDS = (
    "id", "at", "action", "alert_time", "src_ip", "signal", "severity", "reason", "by_name", "note", "client_ip",
    "resolution", "provider", "baseline_status",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _quoted(fields: tuple[str, ...]) -> str:
    # "end" is an SQL keyword.
    return ", ".join(f'"{f}"' for f in fields)


class SQLiteStore:
    """One database file. Each call opens its own connection, so the store is safe across server threads."""

    def __init__(self, path: str) -> None:
        self.path = path
        with self._connect() as conn:
            # WAL lets page loads read while a sensor upload is writing.
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SQLITE_SCHEMA)
            # Databases created before usage_type existed only hold API detections.
            columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
            if "usage_type" not in columns:
                conn.execute(
                    "ALTER TABLE events ADD COLUMN usage_type TEXT NOT NULL DEFAULT 'api'"
                )
            # Events stored before the dashboard kept TLS fingerprints have none, as DNS events never do.
            for column in ("client_fingerprint", "client_type"):
                if column not in columns:
                    conn.execute(f"ALTER TABLE events ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
            # Exchanges stored before src_ip existed have no address, so they never match an alert.
            columns = {row[1] for row in conn.execute("PRAGMA table_info(prompts)")}
            if "src_ip" not in columns:
                conn.execute("ALTER TABLE prompts ADD COLUMN src_ip TEXT NOT NULL DEFAULT ''")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_prompts_src ON prompts (src_ip, captured_at)")
            # Alert log entries written before these columns existed have them empty.
            columns = {row[1] for row in conn.execute("PRAGMA table_info(alert_actions)")}
            for column in ("resolution", "provider", "baseline_status"):
                if column not in columns:
                    conn.execute(f"ALTER TABLE alert_actions ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_SECONDS)
        # Overwrite deleted rows instead of leaving them in free pages, so data removed
        # by the retention period can't be recovered from the database file.
        conn.execute("PRAGMA secure_delete=ON")
        return conn

    def _insert(self, table: str, fields: tuple[str, ...], records: list) -> int:
        with self._connect() as conn:
            before = conn.total_changes
            conn.executemany(
                f"INSERT OR IGNORE INTO {table} ({_quoted(fields)}) "
                f"VALUES ({', '.join('?' for _ in fields)})",
                [tuple(getattr(r, f) for f in fields) for r in records],
            )
            return conn.total_changes - before

    def _load(self, table: str, fields: tuple[str, ...], time_field: str, since: datetime | None,
              until: datetime | None = None) -> list[dict]:
        query = f"SELECT {_quoted(fields)} FROM {table}"
        conditions, params = [], []
        if since is not None:
            conditions.append(f'"{time_field}" >= ?')
            params.append(since.astimezone(timezone.utc).isoformat())
        if until is not None:
            conditions.append(f'"{time_field}" < ?')
            params.append(until.astimezone(timezone.utc).isoformat())
        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute(query, params)]

    def insert(self, events: list[ApiCallEvent]) -> int:
        return self._insert("events", EVENT_FIELDS, events)

    def load(self, since: datetime | None, until: datetime | None = None) -> list[ApiCallEvent]:
        return [ApiCallEvent(**row) for row in self._load("events", EVENT_FIELDS, "timestamp", since, until)]

    def insert_flows(self, flows: list[FlowRecord]) -> int:
        return self._insert("flows", FLOW_FIELDS, flows)

    def load_flows(self, since: datetime | None, until: datetime | None = None) -> list[FlowRecord]:
        return [FlowRecord(**row) for row in self._load("flows", FLOW_FIELDS, "start", since, until)]

    def put_config(self, name: str, body: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO config (name, body, updated_at) VALUES (?, ?, ?)",
                (name, body, _now()),
            )

    def get_config(self, name: str) -> tuple[str, str] | None:
        """Return (body, updated_at), or None if nothing is stored under name."""
        with self._connect() as conn:
            row = conn.execute("SELECT body, updated_at FROM config WHERE name = ?", (name,)).fetchone()
        return (row[0], row[1]) if row else None

    def add_alert_action(self, action: str, alert: dict, by_name: str, note: str, client_ip: str,
                         resolution: str = "") -> dict:
        """Record an alert being closed (with its resolution) or reopened. The log is never edited or
        trimmed, so it stays an audit trail."""
        row = {
            "at": _now(), "action": action, "alert_time": alert["timestamp"], "src_ip": alert["src_ip"],
            "signal": alert["signal"], "severity": alert.get("severity", ""), "reason": alert.get("reason", ""),
            "by_name": by_name, "note": note, "client_ip": client_ip, "resolution": resolution,
            "provider": alert.get("provider") or "", "baseline_status": alert.get("baseline_status") or "",
        }
        with self._connect() as conn:
            cur = conn.execute(
                f"INSERT INTO alert_actions ({_quoted(tuple(row))}) VALUES ({', '.join('?' * len(row))})",
                tuple(row.values()),
            )
        return {"id": cur.lastrowid} | row

    def closed_alerts(self) -> dict[tuple[str, str, str], dict]:
        """The latest action for each alert whose latest action is a close, keyed by (time, source IP, signal)."""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT {_quoted(ALERT_ACTION_FIELDS)} FROM alert_actions WHERE id IN "
                "(SELECT MAX(id) FROM alert_actions GROUP BY alert_time, src_ip, signal) AND action = 'closed'"
            ).fetchall()
        closed = (dict(zip(ALERT_ACTION_FIELDS, r)) for r in rows)
        return {(c["alert_time"], c["src_ip"], c["signal"]): c for c in closed}

    def purge_alert_actions(self, before: datetime) -> int:
        """Delete alert log entries recorded before the alert log retention cutoff."""
        with self._connect() as conn:
            deleted = conn.execute(
                "DELETE FROM alert_actions WHERE at < ?", (before.astimezone(timezone.utc).isoformat(),)
            ).rowcount
        if deleted:
            self._checkpoint()
        return deleted

    def alert_log(self, limit: int) -> list[dict]:
        """Alert closes and reopens, newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT {_quoted(ALERT_ACTION_FIELDS)} FROM alert_actions ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(zip(ALERT_ACTION_FIELDS, r)) for r in rows]

    def delete_config(self, name: str) -> bool:
        with self._connect() as conn:
            return conn.execute("DELETE FROM config WHERE name = ?", (name,)).rowcount > 0

    # -----------------------------------------
    # Prompts from the opt-in browser extension
    # -----------------------------------------

    def insert_prompt(self, record: dict, analysis: dict, keep_text: bool = True) -> bool:
        """Store one captured exchange. Returns False if the same exchange was already stored.

        With keep_text False only the findings are kept; the prompt and reply are stored empty.
        The duplicate check still uses the full text, so a resent exchange is recognized.
        """
        digest = hashlib.sha256(
            "\x1f".join((record["user"], record["site"], record["prompt"], record["response"])).encode()
        ).hexdigest()
        if not keep_text:
            record = {**record, "prompt": "", "response": ""}
        with self._connect() as conn:
            before = conn.total_changes
            conn.execute(
                "INSERT OR IGNORE INTO prompts (received_at, captured_at, user_name, site, page_url, prompt, "
                "response, severity, findings, content_hash, src_ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (_now(), record["captured_at"], record["user"], record["site"], record["page_url"],
                 record["prompt"], record["response"], analysis["severity"], json.dumps(analysis["findings"]), digest,
                 record.get("src_ip", "")),
            )
            return conn.total_changes > before

    def load_prompts(self, since: datetime | None, user: str | None = None, limit: int = 200) -> list[dict]:
        """Newest first."""
        query = f"SELECT {_quoted(PROMPT_FIELDS)} FROM prompts WHERE 1 = 1"
        params: list = []
        if since is not None:
            query += " AND captured_at >= ?"
            params.append(since.isoformat())
        if user:
            query += " AND user_name = ?"
            params.append(user)
        query += " ORDER BY captured_at DESC, id DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = [dict(row) for row in conn.execute(query, params)]
        for row in rows:
            row["findings"] = json.loads(row["findings"])
        return rows

    def load_prompts_near(self, src_ips: list[str], start: datetime, end: datetime, with_text: bool = False) -> list[dict]:
        """Exchanges from these addresses in a time range, newest first, for showing beside alerts.

        Never selects user_name: alerts stay per IP address, not per person.
        """
        fields = ALERT_PROMPT_FIELDS + (("prompt", "response") if with_text else ())
        marks = ", ".join("?" for _ in src_ips)
        query = (
            f"SELECT {_quoted(fields)} FROM prompts WHERE src_ip IN ({marks}) "
            "AND captured_at >= ? AND captured_at <= ? ORDER BY captured_at DESC, id DESC"
        )
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = [dict(row) for row in conn.execute(query, (*src_ips, start.isoformat(), end.isoformat()))]
        for row in rows:
            row["findings"] = json.loads(row["findings"])
        return rows

    def prompt_counts(self, since: datetime | None) -> dict:
        query = "SELECT severity, COUNT(*) FROM prompts"
        params: tuple = ()
        if since is not None:
            query += " WHERE captured_at >= ?"
            params = (since.isoformat(),)
        with self._connect() as conn:
            counts = dict(conn.execute(query + " GROUP BY severity", params).fetchall())
            users = conn.execute(
                "SELECT COUNT(DISTINCT user_name) FROM prompts" + (" WHERE captured_at >= ?" if params else ""), params
            ).fetchone()[0]
        return {"records": sum(counts.values()), "by_severity": counts, "users": users}

    def delete_prompts(self, user: str) -> int:
        with self._connect() as conn:
            deleted = conn.execute("DELETE FROM prompts WHERE user_name = ?", (user,)).rowcount
        if deleted:
            self._checkpoint()
        return deleted

    def purge_prompts(self, before: datetime) -> int:
        """Delete exchanges captured before the retention cutoff."""
        with self._connect() as conn:
            deleted = conn.execute("DELETE FROM prompts WHERE captured_at < ?", (before.isoformat(),)).rowcount
        if deleted:
            self._checkpoint()
        return deleted

    # -----------------------------------------
    # Retention
    # -----------------------------------------

    def delete_before(self, cutoff: datetime) -> tuple[int, int]:
        """Delete events before cutoff and flows that ended before it; return (events, flows) deleted."""
        # Stored timestamps are UTC ISO 8601, so string comparison orders them correctly.
        cutoff_text = cutoff.astimezone(timezone.utc).isoformat()
        with self._connect() as conn:
            events = conn.execute("DELETE FROM events WHERE timestamp < ?", (cutoff_text,)).rowcount
            flows = conn.execute('DELETE FROM flows WHERE "end" < ?', (cutoff_text,)).rowcount
        if events or flows:
            self._checkpoint()
        return events, flows

    def _checkpoint(self) -> None:
        # Copy deletions into the main file and empty the write-ahead log, which would
        # otherwise still hold the deleted rows. Busy readers make this a no-op.
        with self._connect() as conn:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

