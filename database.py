import sqlite3
from pathlib import Path
from datetime import datetime, timezone, timedelta

# Always store the database inside the project folder.
DATABASE_NAME = Path(__file__).resolve().parent / "security_logs.db"


def connect_db():
    connection = sqlite3.connect(DATABASE_NAME, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    """Create all tables required by the Mini-SIEM."""

    connection = connect_db()
    cursor = connection.cursor()

    # Existing uploaded-log events
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            username TEXT,
            ip_address TEXT,
            status TEXT
        )
    """)

    # Existing security alerts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT,
            attempts INTEGER,
            severity TEXT,
            message TEXT,
            first_seen TEXT,
            last_seen TEXT
        )
    """)

    # Application users
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
                CHECK(role IN ('admin', 'analyst', 'user')),
            is_active INTEGER NOT NULL DEFAULT 1,
            failed_login_count INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL
        )
    """)

    # Actual login attempts made through the web application
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            status TEXT NOT NULL
                CHECK(status IN ('SUCCESS', 'FAILED')),
            timestamp TEXT NOT NULL,
            user_agent TEXT
        )
    """)

    # Temporary IP blocks managed by the security system
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS ip_blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL UNIQUE,
            reason TEXT NOT NULL,
            blocked_until TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # Indexes for faster dashboard queries
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_login_timestamp
        ON login_events(timestamp)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_login_ip
        ON login_events(ip_address)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_login_username
        ON login_events(username)
    """)

    connection.commit()
    connection.close()


def save_scan(events, alerts):
    """Save uploaded-log analysis without deleting previous scans."""

    connection = connect_db()
    cursor = connection.cursor()

    try:
        for event in events:
            cursor.execute("""
                INSERT INTO security_events
                (timestamp, username, ip_address, status)
                VALUES (?, ?, ?, ?)
            """, (
                event["timestamp"].isoformat(),
                event["username"],
                event["ip_address"],
                event["status"]
            ))

        for alert in alerts:
            cursor.execute("""
                INSERT INTO security_alerts
                (
                    ip_address, attempts, severity, message,
                    first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                alert["ip_address"],
                alert["attempts"],
                alert["severity"],
                alert["message"],
                alert["first_seen"].isoformat(),
                alert["last_seen"].isoformat()
            ))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def get_database_summary():
    connection = connect_db()

    total_events = connection.execute(
        "SELECT COUNT(*) FROM security_events"
    ).fetchone()[0]

    failed_logins = connection.execute("""
        SELECT COUNT(*) FROM security_events
        WHERE status = 'FAILED'
    """).fetchone()[0]

    total_alerts = connection.execute(
        "SELECT COUNT(*) FROM security_alerts"
    ).fetchone()[0]

    connection.close()

    return {
        "total_events": total_events,
        "failed_logins": failed_logins,
        "total_alerts": total_alerts
    }


def get_all_events():
    connection = connect_db()

    events = connection.execute("""
        SELECT * FROM security_events
        ORDER BY id DESC
    """).fetchall()

    connection.close()
    return events

def get_all_login_events():
    """Get recent live login events from the database."""
    connection = connect_db()

    try:
        events = connection.execute("""
            SELECT id, username, ip_address, status, timestamp
            FROM login_events
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        return events

    finally:
        connection.close()

def get_all_alerts():
    connection = connect_db()

    alerts = connection.execute("""
        SELECT * FROM security_alerts
        ORDER BY id DESC
    """).fetchall()

    connection.close()
    return alerts


# --------------------------------------------------
# USER ACCOUNT FUNCTIONS
# --------------------------------------------------

def create_user(username, password_hash, role="user"):
    """Create an account using an already-hashed password."""

    if role not in ("admin", "analyst", "user"):
        raise ValueError("Invalid user role.")

    connection = connect_db()

    try:
        connection.execute("""
            INSERT INTO users
            (username, password_hash, role, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            password_hash,
            role,
            datetime.now(timezone.utc).isoformat()
        ))

        connection.commit()

    finally:
        connection.close()


def get_user_by_username(username):
    connection = connect_db()

    user = connection.execute("""
        SELECT * FROM users
        WHERE username = ?
    """, (username,)).fetchone()

    connection.close()
    return user


def get_all_users():
    connection = connect_db()

    users = connection.execute("""
        SELECT id, username, role, is_active,
               failed_login_count, locked_until, created_at
        FROM users
        ORDER BY id DESC
    """).fetchall()

    connection.close()
    return users


# --------------------------------------------------
# LIVE LOGIN MONITORING FUNCTIONS
# --------------------------------------------------

def record_login_event(username, ip_address, status, user_agent=None):
    """Record a login result. Never store the submitted password."""

    if status not in ("SUCCESS", "FAILED"):
        raise ValueError("Invalid login status.")

    connection = connect_db()

    try:
        connection.execute("""
            INSERT INTO login_events
            (username, ip_address, status, timestamp, user_agent)
            VALUES (?, ?, ?, ?, ?)
        """, (
            username,
            ip_address,
            status,
            datetime.now(timezone.utc).isoformat(),
            user_agent
        ))

        connection.commit()

    finally:
        connection.close()


def get_recent_login_events(limit=100):
    connection = connect_db()

    events = connection.execute("""
        SELECT * FROM login_events
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    connection.close()
    return events


def get_live_login_summary():
    connection = connect_db()

    total = connection.execute("""
        SELECT COUNT(*) FROM login_events
    """).fetchone()[0]

    successful = connection.execute("""
        SELECT COUNT(*) FROM login_events
        WHERE status = 'SUCCESS'
    """).fetchone()[0]

    failed = connection.execute("""
        SELECT COUNT(*) FROM login_events
        WHERE status = 'FAILED'
    """).fetchone()[0]

    connection.close()

    return {
        "total_logins": total,
        "successful_logins": successful,
        "failed_logins": failed
    }


# --------------------------------------------------
# ACCOUNT LOCKING AND IP BLOCKING
# --------------------------------------------------

def update_failed_login_count(username, count, locked_until=None):
    connection = connect_db()

    connection.execute("""
        UPDATE users
        SET failed_login_count = ?, locked_until = ?
        WHERE username = ?
    """, (count, locked_until, username))

    connection.commit()
    connection.close()


def reset_failed_login_count(username):
    connection = connect_db()

    connection.execute("""
        UPDATE users
        SET failed_login_count = 0, locked_until = NULL
        WHERE username = ?
    """, (username,))

    connection.commit()
    connection.close()


def set_user_active(username, is_active):
    connection = connect_db()

    connection.execute("""
        UPDATE users
        SET is_active = ?
        WHERE username = ?
    """, (1 if is_active else 0, username))

    connection.commit()
    connection.close()


def block_ip(ip_address, reason, blocked_until):
    connection = connect_db()

    connection.execute("""
        INSERT INTO ip_blocks
        (ip_address, reason, blocked_until, created_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(ip_address) DO UPDATE SET
            reason = excluded.reason,
            blocked_until = excluded.blocked_until
    """, (
        ip_address,
        reason,
        blocked_until,
        datetime.now(timezone.utc).isoformat()
    ))

    connection.commit()
    connection.close()


def is_ip_blocked(ip_address):
    connection = connect_db()

    block = connection.execute("""
        SELECT blocked_until FROM ip_blocks
        WHERE ip_address = ?
    """, (ip_address,)).fetchone()

    connection.close()

    if block is None:
        return False

    expiry = datetime.fromisoformat(block["blocked_until"])
    return expiry > datetime.now(timezone.utc)


def get_all_ip_blocks():
    connection = connect_db()

    blocks = connection.execute("""
        SELECT * FROM ip_blocks
        ORDER BY id DESC
    """).fetchall()

    connection.close()
    return blocks


def remove_ip_block(ip_address):
    connection = connect_db()

    connection.execute("""
        DELETE FROM ip_blocks
        WHERE ip_address = ?
    """, (ip_address,))

    connection.commit()
    connection.close()

# --------------------------------------------------
# LIVE BRUTE-FORCE DETECTION SUPPORT
# --------------------------------------------------

def get_failed_login_events_for_ip(ip_address, since_timestamp):
    """Get failed login events for an IP within a time window."""

    connection = connect_db()

    rows = connection.execute("""
        SELECT username, ip_address, status, timestamp
        FROM login_events
        WHERE ip_address = ?
          AND status = 'FAILED'
          AND timestamp >= ?
        ORDER BY timestamp ASC
    """, (ip_address, since_timestamp)).fetchall()

    connection.close()

    events = []

    for row in rows:
        events.append({
            "username": row["username"],
            "ip_address": row["ip_address"],
            "status": row["status"],
            "timestamp": datetime.fromisoformat(row["timestamp"])
        })

    return events


def save_live_alert(alert):
    """Update an ongoing brute-force alert instead of creating duplicates."""

    connection = connect_db()

    try:
        now = datetime.now(timezone.utc)
        cutoff = (now - timedelta(minutes=5)).isoformat()

        # Find an alert for this IP from the last five minutes.
        existing = connection.execute("""
            SELECT id
            FROM security_alerts
            WHERE ip_address = ?
              AND julianday(last_seen) >= julianday(?)
            ORDER BY last_seen DESC
            LIMIT 1
        """, (alert["ip_address"], cutoff)).fetchone()

        if existing:
            # Update the existing alert.
            connection.execute("""
                UPDATE security_alerts
                SET attempts = ?,
                    severity = ?,
                    message = ?,
                    last_seen = ?
                WHERE id = ?
            """, (
                alert["attempts"],
                alert["severity"],
                alert["message"],
                alert["last_seen"].isoformat(),
                existing["id"]
            ))
        else:
            # Create a new alert if no recent alert exists.
            connection.execute("""
                INSERT INTO security_alerts
                (
                    ip_address,
                    attempts,
                    severity,
                    message,
                    first_seen,
                    last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                alert["ip_address"],
                alert["attempts"],
                alert["severity"],
                alert["message"],
                alert["first_seen"].isoformat(),
                alert["last_seen"].isoformat()
            ))

        connection.commit()
        return True

    finally:
        connection.close()

if __name__ == "__main__":
    initialize_database()
    print("MINI-SIEM database initialized successfully!")