"""
db.py - the database part of LogSentinel (Security Log Analyzer).

We use SQLite (a small database stored in one file).
Two tables:
  events : every log line we read (who, from where, what happened)
  alerts : suspicious things our detection rules found
"""

import sqlite3

DB_FILE = "logsentinel.db"


def connect(path=DB_FILE):
    """Open the database file and create the tables if they don't exist yet."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row          # lets us read rows like dictionaries
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp  TEXT,     -- "2026-12-22 10:00:00"
            host       TEXT,     -- which machine
            src_ip     TEXT,     -- where the login came from
            username   TEXT,
            event_type TEXT,     -- e.g. "login"
            status     TEXT      -- "success" or "failure"
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            rule_name   TEXT,    -- which rule fired
            severity    TEXT,    -- "low", "medium" or "high"
            src_ip      TEXT,
            description TEXT,
            evidence    TEXT     -- proof, e.g. "6 failed logins in 60 seconds"
        )""")
    conn.commit()
    return conn


def insert_event(conn, timestamp, host, src_ip, username, event_type, status):
    """Save one log line (event) in the events table."""
    conn.execute(
        "INSERT INTO events (timestamp, host, src_ip, username, event_type, status) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (timestamp, host, src_ip, username, event_type, status))
    conn.commit()


def get_events(conn, status=None):
    """Return all events (oldest first). Use status="failure" to get only failures."""
    if status:
        rows = conn.execute(
            "SELECT * FROM events WHERE status = ? ORDER BY timestamp", (status,))
    else:
        rows = conn.execute("SELECT * FROM events ORDER BY timestamp")
    return [dict(r) for r in rows]


def insert_alert(conn, timestamp, rule_name, severity, src_ip, description, evidence):
    """Save one alert (a suspicious activity found by a rule)."""
    conn.execute(
        "INSERT INTO alerts (timestamp, rule_name, severity, src_ip, description, evidence) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (timestamp, rule_name, severity, src_ip, description, evidence))
    conn.commit()


def get_alerts(conn):
    """Return all alerts, newest first."""
    rows = conn.execute("SELECT * FROM alerts ORDER BY timestamp DESC")
    return [dict(r) for r in rows]


if __name__ == "__main__":
    # Quick test: run  python db.py
    conn = connect(":memory:")              # temporary database, not saved to disk
    insert_event(conn, "2026-12-22 10:00:00", "server1", "10.0.0.5", "admin", "login", "failure")
    insert_alert(conn, "2026-12-22 10:01:00", "repeated_failed_logins", "high",
                 "10.0.0.5", "Possible brute force", "6 failed logins in 60 seconds")
    print("Events:", get_events(conn))
    print("Alerts:", get_alerts(conn))
