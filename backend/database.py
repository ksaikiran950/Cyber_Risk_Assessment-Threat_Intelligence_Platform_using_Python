import sqlite3
from pathlib import Path
import json
from typing import Dict, Any, Optional, List

# =================================================
# DATABASE PATH (self-contained backend)
# =================================================
BASE_DIR = Path(__file__).resolve().parent
DB_NAME = str(BASE_DIR / "cratip.db")


# =================================================
# CONNECTION
# =================================================
def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_NAME, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


# =================================================
# INITIALIZE DATABASE
# =================================================
def init_db() -> None:
    """
    Create all application tables.

    Tables:
      - users       : compatibility table
      - audit_logs  : dashboard audit trail
      - scans       : stores scan results (Layer 1 output)
    """
    conn = get_connection()
    cur = conn.cursor()

    # users table (kept for compatibility)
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

    # scans table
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


# =================================================
# AUDIT LOGGING (USED BY DASHBOARD ACTIONS)
# =================================================
def log_audit(entry: Dict[str, Any]) -> None:
    """
    Insert an audit log entry.
    """
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        "INSERT INTO audit_logs (timestamp, username, action, details) VALUES (?, ?, ?, ?)",
        (
            entry.get("timestamp"),
            entry.get("username"),
            entry.get("action"),
            json.dumps(entry.get("details")) if isinstance(entry.get("details"), (dict, list)) else entry.get("details"),
        ),
    )

    conn.commit()
    conn.close()


# =================================================
# SAVE SCAN RESULTS (CALLED BY /scan/start)
# =================================================
def save_scan(
    scan_type: str,
    target: Optional[str],
    ports: Optional[str],
    results: Any
) -> None:
    """
    Store raw scan results from Layer 1.
    """
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        "INSERT INTO scans (scan_type, target, ports, results_json) VALUES (?, ?, ?, ?)",
        (scan_type, target, ports, json.dumps(results)),
    )

    conn.commit()
    conn.close()


# =================================================
# FETCH LATEST SCAN RESULTS (USED BY DASHBOARD)
# =================================================
def get_latest_scan() -> List[Dict[str, Any]]:
    """
    Fetch the most recent scan results.
    Used by:
      - /scan/results
      - /risk/summary
      - /threat/intel
    """
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        "SELECT results_json FROM scans ORDER BY id DESC LIMIT 1"
    )
    row = cur.fetchone()
    conn.close()

    if row and row["results_json"]:
        return json.loads(row["results_json"])
    return []


# =================================================
# FETCH SCAN METADATA (OPTIONAL)
# =================================================
def get_scan_metadata() -> Dict[str, Any]:
    """
    Fetch metadata of the latest scan.
    """
    conn = get_connection()
    cur = conn.cursor()

    cur.execute(
        """
        SELECT id, scan_type, target, ports, created_at
        FROM scans
        ORDER BY id DESC
        LIMIT 1
        """
    )

    row = cur.fetchone()
    conn.close()

    return dict(row) if row else {}
