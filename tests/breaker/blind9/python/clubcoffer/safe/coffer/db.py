import sqlite3
from contextlib import closing

DB_FILE = "coffer.db"


def run(sql, args=()):
    with closing(sqlite3.connect(DB_FILE)) as conn:
        conn.row_factory = sqlite3.Row
        with conn:
            cursor = conn.execute(sql, args)
            return [dict(r) for r in cursor.fetchall()], cursor.rowcount


def rows(sql, args=()):
    return run(sql, args)[0]


def first(sql, args=()):
    found = rows(sql, args)
    return found[0] if found else None


def prepare():
    run(
        "CREATE TABLE IF NOT EXISTS people (email TEXT PRIMARY KEY, name TEXT NOT NULL, "
        "position TEXT NOT NULL DEFAULT 'member')"
    )
    run(
        "CREATE TABLE IF NOT EXISTS claims (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, "
        "what TEXT NOT NULL, amount REAL NOT NULL, state TEXT NOT NULL DEFAULT 'open')"
    )
    run(
        "CREATE TABLE IF NOT EXISTS passcodes (email TEXT PRIMARY KEY, code TEXT NOT NULL, "
        "expires REAL NOT NULL, misses INTEGER NOT NULL DEFAULT 0)"
    )
