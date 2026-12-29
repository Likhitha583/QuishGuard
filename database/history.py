
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

# Database location
DB_PATH = Path(__file__).resolve().parent.parent / "scan_history.db"


# Create database and table
def init_db():
    conn = sqlite3.connect(DB_PATH)

    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                final_url TEXT,
                status TEXT NOT NULL,
                risk_score REAL,
                verdict TEXT,
                timestamp TEXT NOT NULL
            )
        """)

        conn.commit()
        print("Database initialized successfully!")

    finally:
        conn.close()


# Save scan result
def save_scan(url, final_url, status, risk_score, verdict):
    conn = sqlite3.connect(DB_PATH)

    try:
        timestamp = datetime.now(timezone.utc).isoformat()

        cursor = conn.execute("""
            INSERT INTO scan_history
            (url, final_url, status, risk_score, verdict, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (url, final_url, status, risk_score, verdict, timestamp))

        conn.commit()
        return cursor.lastrowid

    finally:
        conn.close()


# Get recent scans
def get_recent_scans(limit=10):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        cursor = conn.execute("""
            SELECT * FROM scan_history
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return [dict(row) for row in cursor.fetchall()]

    finally:
        conn.close()


# Get all scans
def get_all_scans():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    try:
        cursor = conn.execute("""
            SELECT * FROM scan_history
            ORDER BY id DESC
        """)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        conn.close()
