import sqlite3
from pathlib import Path
import json
from typing import Dict, Any, Optional

# Use a DB file colocated with the backend code so the project is self-contained
BASE_DIR = Path(__file__).resolve().parent
DB_NAME = str(BASE_DIR / "cratip.db")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create application tables used by the project.

    Tables added:
      - users: kept for compatibility (authentication removed elsewhere)
      - audit_logs: persistent audit entries from the dashboard
      - scans: optional storage for scan results
    """
    conn = get_connection()
    cur = conn.cursor()

    # users table (kept for compatibility; role defaults to 'user')
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        )
        """
    )

    # audit logs table
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            username TEXT,
            action TEXT,
            details TEXT
        )
        """
    )

    # scans table - stores basic metadata and a JSON payload of results
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT,
            target TEXT,
            ports TEXT,
            results_json TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        )
        """
    )

    conn.commit()
    conn.close()


def log_audit(entry: Dict[str, Any]) -> None:
    """Insert an audit log entry into the `audit_logs` table.

    Expects a dict containing at least `time` and `action`. Other keys are optional.
    """
    conn = get_connection()
    cur = conn.cursor()
    timestamp = entry.get("time") or entry.get("timestamp") or entry.get("ts")
    username = entry.get("user") or entry.get("username")
    action = entry.get("action")
    details = entry.get("details")
    cur.execute(
        "INSERT INTO audit_logs (timestamp, username, action, details) VALUES (?, ?, ?, ?)",
        (timestamp, username, action, json.dumps(details) if isinstance(details, (dict, list)) else details),
    )
    conn.commit()
    conn.close()


def save_scan(scan_type: str, target: Optional[str], ports: Optional[str], results: Any) -> None:
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scans (scan_type, target, ports, results_json) VALUES (?, ?, ?, ?)",
        (scan_type, target, ports, json.dumps(results)),
    )
    conn.commit()
    conn.close()
