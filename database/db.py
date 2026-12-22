import sqlite3
from datetime import datetime

DB_NAME = "database/bhar_gv.db"


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            status TEXT NOT NULL,
            total_findings INTEGER DEFAULT 0,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0
        )
    """)

    conn.commit()
    conn.close()


def save_scan(
    target_url,
    status,
    total_findings,
    critical_count,
    high_count,
    medium_count,
    low_count
):
    conn = get_connection()

    conn.execute("""
        INSERT INTO scans (
            target_url,
            scan_date,
            status,
            total_findings,
            critical_count,
            high_count,
            medium_count,
            low_count
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        target_url,
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        status,
        total_findings,
        critical_count,
        high_count,
        medium_count,
        low_count
    ))

    conn.commit()
    conn.close()


def get_scan_history():
    conn = get_connection()

    scans = conn.execute("""
        SELECT *
        FROM scans
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return scans
