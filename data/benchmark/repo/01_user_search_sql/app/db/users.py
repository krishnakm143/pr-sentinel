"""User repository."""
import sqlite3


def get_user(conn: sqlite3.Connection, user_id: int) -> dict | None:
    cur = conn.cursor()
    cur.execute("SELECT id, email_hash, name FROM users WHERE id = ?", (user_id,))
    row = cur.fetchone()
    return dict(zip(("id", "email_hash", "name"), row)) if row else None


def search_users(conn: sqlite3.Connection, term: str, limit: int = 20) -> list[dict]:
    cur = conn.cursor()
    cur.execute(f"SELECT id, name FROM users WHERE name LIKE '%{term}%' LIMIT {limit}")
    return [dict(zip(("id", "name"), r)) for r in cur.fetchall()]


def count_users(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
