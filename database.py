"""SQLite database setup and helper functions for ShieldCheck."""

import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "shieldcheck.db"


def get_connection() -> sqlite3.Connection:
    """Return a SQLite connection with row factory for dict-like access."""
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # safer for concurrent reads
    return conn


def init_db() -> None:
    """Create all required tables if they do not exist yet."""
    with get_connection() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email       TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role        TEXT NOT NULL DEFAULT 'user',
                created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
            );

            CREATE TABLE IF NOT EXISTS scan_logs (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                target          TEXT NOT NULL,
                scanned_at      TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                overall_score   INTEGER NOT NULL,
                risk_level      TEXT NOT NULL,
                findings_count  INTEGER NOT NULL DEFAULT 0,
                high_count      INTEGER NOT NULL DEFAULT 0,
                medium_count    INTEGER NOT NULL DEFAULT 0,
                low_count       INTEGER NOT NULL DEFAULT 0
            );
        """)


# ── User helpers ──────────────────────────────────────────────────────────────

def create_user(username: str, email: str, password_hash: str, role: str = "user") -> int:
    """Insert a new user and return their new id."""
    with get_connection() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            (username.strip(), email.strip().lower(), password_hash, role),
        )
        return cur.lastrowid


def get_user_by_username(username: str):
    """Return a user row by username, or None."""
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE",
            (username.strip(),),
        ).fetchone()


def get_user_by_id(user_id: int):
    """Return a user row by id, or None."""
    with get_connection() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def get_all_users():
    """Return all users (for admin dashboard)."""
    with get_connection() as conn:
        return conn.execute(
            "SELECT id, username, email, role, created_at FROM users ORDER BY id ASC"
        ).fetchall()


def count_users() -> int:
    with get_connection() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def delete_user(user_id: int) -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


# ── Scan log helpers ──────────────────────────────────────────────────────────

def log_scan(user_id: int, target: str, overall_score: int,
             risk_level: str, findings_count: int,
             high: int, medium: int, low: int) -> None:
    with get_connection() as conn:
        conn.execute(
            """INSERT INTO scan_logs
               (user_id, target, overall_score, risk_level, findings_count, high_count, medium_count, low_count)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (user_id, target, overall_score, risk_level, findings_count, high, medium, low),
        )


def get_scans_for_user(user_id: int, limit: int = 20):
    with get_connection() as conn:
        return conn.execute(
            "SELECT * FROM scan_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()


def get_all_scans(limit: int = 100):
    """Return all scan logs joined with username (for admin)."""
    with get_connection() as conn:
        return conn.execute(
            """SELECT s.*, u.username
               FROM scan_logs s
               JOIN users u ON s.user_id = u.id
               ORDER BY s.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()


def count_scans() -> int:
    with get_connection() as conn:
        return conn.execute("SELECT COUNT(*) FROM scan_logs").fetchone()[0]


def avg_score() -> float:
    with get_connection() as conn:
        val = conn.execute("SELECT AVG(overall_score) FROM scan_logs").fetchone()[0]
        return round(val or 0, 1)


def get_stats() -> dict:
    with get_connection() as conn:
        total_scans = conn.execute("SELECT COUNT(*) FROM scan_logs").fetchone()[0] or 0
        avg_score_val = conn.execute("SELECT AVG(overall_score) FROM scan_logs").fetchone()[0] or 0
        vuln_sums = conn.execute("SELECT SUM(findings_count), SUM(high_count), SUM(medium_count), SUM(low_count) FROM scan_logs").fetchone()
        return {
            "total_scans": total_scans,
            "avg_score": round(avg_score_val, 1),
            "total_vulns": (vuln_sums[0] if vuln_sums and vuln_sums[0] else 0),
            "total_high": (vuln_sums[1] if vuln_sums and vuln_sums[1] else 0),
            "total_medium": (vuln_sums[2] if vuln_sums and vuln_sums[2] else 0),
            "total_low": (vuln_sums[3] if vuln_sums and vuln_sums[3] else 0),
        }
