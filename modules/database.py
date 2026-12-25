
import sqlite3
import os
import json

from datetime import datetime


# =========================================================
# AURELIA — DATABASE CONFIGURATION
# =========================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATABASE_PATH = os.path.join(
    BASE_DIR,
    "aurelia.db"
)


def get_connection():

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30
    )

    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def initialize_database():

    connection = get_connection()

    cursor = connection.cursor()

    # -----------------------------------------
    # INVESTIGATIONS TABLE
    # -----------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id TEXT UNIQUE NOT NULL,
            risk TEXT NOT NULL,
            total_indicators INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            indicators TEXT NOT NULL
        )
    """)

    # -----------------------------------------
    # PROCESSED GMAIL MESSAGES
    # -----------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS processed_gmail_messages (
            message_id TEXT PRIMARY KEY,
            report_id TEXT NOT NULL,
            processed_at TEXT NOT NULL,
            FOREIGN KEY (report_id)
                REFERENCES investigations(report_id)
        )
    """)

    # -----------------------------------------
    # GMAIL MONITORING SETTINGS
    # -----------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS gmail_monitoring_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT
        )
    """)

    # -----------------------------------------
    # GMAIL MONITORING SCAN HISTORY
    # -----------------------------------------

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS gmail_monitoring_scans (
            scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            discovered_count INTEGER DEFAULT 0,
            analyzed_count INTEGER DEFAULT 0,
            duplicate_count INTEGER DEFAULT 0,
            status TEXT NOT NULL,
            error_message TEXT
        )
    """)

    connection.commit()
    connection.close()


# =========================================================
# SAVE INVESTIGATION
# =========================================================

def save_investigation(report):

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            INSERT INTO investigations (
                report_id,
                risk,
                total_indicators,
                timestamp,
                indicators
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            report["report_id"],
            report["risk"],
            report["total_indicators"],
            report["timestamp"].isoformat(),
            json.dumps(report["indicators"])
        ))

        connection.commit()

    finally:

        connection.close()


# =========================================================
# GENERATE NEXT REPORT ID
# =========================================================

def generate_next_report_id():

    connection = get_connection()
    cursor = connection.cursor()

    current_date = datetime.now().strftime("%Y%m%d")

    prefix = f"AUR-{current_date}-"

    cursor.execute("""
        SELECT MAX(
            CAST(SUBSTR(report_id, ?) AS INTEGER)
        )
        FROM investigations
        WHERE report_id LIKE ?
    """, (
        len(prefix) + 1,
        f"{prefix}%"
    ))

    last_number = cursor.fetchone()[0] or 0

    connection.close()

    next_number = last_number + 1

    return f"{prefix}{next_number:04d}"


# =========================================================
# SAVE GMAIL INVESTIGATION — DUPLICATE PROTECTION
# =========================================================

def save_gmail_investigation(report, message_id):

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            SELECT message_id
            FROM processed_gmail_messages
            WHERE message_id = ?
        """, (message_id,))

        existing_message = cursor.fetchone()

        if existing_message:
            return False

        cursor.execute("""
            INSERT INTO investigations (
                report_id,
                risk,
                total_indicators,
                timestamp,
                indicators
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            report["report_id"],
            report["risk"],
            report["total_indicators"],
            report["timestamp"].isoformat(),
            json.dumps(report["indicators"])
        ))

        cursor.execute("""
            INSERT INTO processed_gmail_messages (
                message_id,
                report_id,
                processed_at
            )
            VALUES (?, ?, ?)
        """, (
            message_id,
            report["report_id"],
            datetime.now().isoformat()
        ))

        connection.commit()

        return True

    except Exception:

        connection.rollback()
        raise

    finally:

        connection.close()


# =========================================================
# CHECK IF GMAIL MESSAGE WAS PROCESSED
# =========================================================

def is_gmail_message_processed(message_id):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT 1
        FROM processed_gmail_messages
        WHERE message_id = ?
    """, (message_id,))

    result = cursor.fetchone()

    connection.close()

    return result is not None


# =========================================================
# GET ALL INVESTIGATIONS
# =========================================================

def get_all_investigations():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            report_id,
            risk,
            total_indicators,
            timestamp,
            indicators
        FROM investigations
        ORDER BY id ASC
    """)

    rows = cursor.fetchall()

    connection.close()

    investigations = []

    for row in rows:

        investigations.append({

            "report_id": row[0],
            "risk": row[1],
            "total_indicators": row[2],
            "timestamp": datetime.fromisoformat(row[3]),
            "indicators": json.loads(row[4])

        })

    return investigations


# =========================================================
# GMAIL MONITORING SETTINGS — SAVE
# =========================================================

def set_gmail_monitoring_setting(key, value):

    connection = get_connection()
    cursor = connection.cursor()

    if value is not None:
        value = str(value)

    try:

        cursor.execute("""
            INSERT INTO gmail_monitoring_settings (
                setting_key,
                setting_value
            )
            VALUES (?, ?)

            ON CONFLICT(setting_key)
            DO UPDATE SET
                setting_value = excluded.setting_value
        """, (key, value))

        connection.commit()

    finally:

        connection.close()


# =========================================================
# GMAIL MONITORING SETTINGS — RETRIEVE
# =========================================================

def get_gmail_monitoring_setting(key, default=None):

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT setting_value
        FROM gmail_monitoring_settings
        WHERE setting_key = ?
    """, (key,))

    result = cursor.fetchone()

    connection.close()

    if result is None:
        return default

    return result[0]


# =========================================================
# GET ALL GMAIL MONITORING SETTINGS
# =========================================================

def get_all_gmail_monitoring_settings():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT setting_key, setting_value
        FROM gmail_monitoring_settings
    """)

    rows = cursor.fetchall()

    connection.close()

    return {
        key: value
        for key, value in rows
    }


# =========================================================
# CLEAR GMAIL MONITORING SETTINGS
# =========================================================

def clear_gmail_monitoring_settings():

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            DELETE FROM gmail_monitoring_settings
        """)

        connection.commit()

    finally:

        connection.close()


# =========================================================
# GMAIL MONITORING ANALYTICS
# =========================================================

def get_gmail_monitoring_analytics():

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            SELECT COUNT(*)
            FROM processed_gmail_messages
        """)

        total_analyzed = cursor.fetchone()[0]

        cursor.execute("""
            SELECT
                i.risk,
                COUNT(*)
            FROM investigations i
            INNER JOIN processed_gmail_messages g
                ON i.report_id = g.report_id
            GROUP BY i.risk
        """)

        risk_rows = cursor.fetchall()

        risk_distribution = {
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

        for risk, count in risk_rows:
            risk_distribution[risk] = count

        cursor.execute("""
            SELECT
                i.report_id,
                i.risk,
                i.total_indicators,
                i.timestamp,
                i.indicators,
                g.message_id,
                g.processed_at
            FROM investigations i
            INNER JOIN processed_gmail_messages g
                ON i.report_id = g.report_id
            ORDER BY g.processed_at DESC
            LIMIT 10
        """)

        recent_rows = cursor.fetchall()

        recent_investigations = []

        for row in recent_rows:

            recent_investigations.append({

                "report_id": row[0],
                "risk": row[1],
                "total_indicators": row[2],
                "timestamp": datetime.fromisoformat(row[3]),
                "indicators": json.loads(row[4]),
                "message_id": row[5],
                "processed_at": datetime.fromisoformat(row[6])

            })

        cursor.execute("""
            SELECT COALESCE(SUM(i.total_indicators), 0)
            FROM investigations i
            INNER JOIN processed_gmail_messages g
                ON i.report_id = g.report_id
        """)

        total_indicators = cursor.fetchone()[0]

        return {

            "total_analyzed": total_analyzed,
            "risk_distribution": risk_distribution,
            "recent_investigations": recent_investigations,
            "total_indicators": total_indicators

        }

    finally:

        connection.close()


# =========================================================
# DUPLICATE MESSAGE COUNTER
# =========================================================

def increment_gmail_duplicate_count():

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            SELECT setting_value
            FROM gmail_monitoring_settings
            WHERE setting_key = 'duplicate_count'
        """)

        result = cursor.fetchone()

        current_count = (
            int(result[0])
            if result and result[0]
            else 0
        )

        new_count = current_count + 1

        cursor.execute("""
            INSERT INTO gmail_monitoring_settings (
                setting_key,
                setting_value
            )
            VALUES ('duplicate_count', ?)

            ON CONFLICT(setting_key)
            DO UPDATE SET
                setting_value = excluded.setting_value
        """, (str(new_count),))

        connection.commit()

        return new_count

    finally:

        connection.close()


# =========================================================
# GET DUPLICATE MESSAGE COUNT
# =========================================================

def get_gmail_duplicate_count():

    return int(
        get_gmail_monitoring_setting(
            "duplicate_count",
            "0"
        )
    )


# =========================================================
# START GMAIL MONITORING SCAN
# =========================================================

def start_gmail_monitoring_scan():

    connection = get_connection()
    cursor = connection.cursor()

    try:

        started_at = datetime.now().isoformat()

        cursor.execute("""
            INSERT INTO gmail_monitoring_scans (
                started_at,
                discovered_count,
                analyzed_count,
                duplicate_count,
                status
            )
            VALUES (?, 0, 0, 0, 'Running')
        """, (started_at,))

        scan_id = cursor.lastrowid

        connection.commit()

        return scan_id

    finally:

        connection.close()


# =========================================================
# COMPLETE GMAIL MONITORING SCAN
# =========================================================

def complete_gmail_monitoring_scan(
    scan_id,
    discovered_count=0,
    analyzed_count=0,
    duplicate_count=0,
    status="Completed",
    error_message=None
):

    allowed_statuses = {
        "Completed",
        "Partial",
        "Failed"
    }

    if status not in allowed_statuses:
        raise ValueError("Invalid monitoring scan status.")

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            UPDATE gmail_monitoring_scans
            SET
                completed_at = ?,
                discovered_count = ?,
                analyzed_count = ?,
                duplicate_count = ?,
                status = ?,
                error_message = ?
            WHERE scan_id = ?
        """, (
            datetime.now().isoformat(),
            max(0, int(discovered_count)),
            max(0, int(analyzed_count)),
            max(0, int(duplicate_count)),
            status,
            error_message,
            scan_id
        ))

        if cursor.rowcount == 0:
            raise ValueError("Monitoring scan ID not found.")

        connection.commit()

    finally:

        connection.close()


# =========================================================
# GET GMAIL MONITORING SCAN HISTORY
# =========================================================

def get_gmail_monitoring_scan_history(limit=50):

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            SELECT
                scan_id,
                started_at,
                completed_at,
                discovered_count,
                analyzed_count,
                duplicate_count,
                status,
                error_message
            FROM gmail_monitoring_scans
            ORDER BY scan_id DESC
            LIMIT ?
        """, (max(1, int(limit)),))

        rows = cursor.fetchall()

        return [

            {
                "scan_id": row[0],
                "started_at": datetime.fromisoformat(row[1]),
                "completed_at": (
                    datetime.fromisoformat(row[2])
                    if row[2]
                    else None
                ),
                "discovered_count": row[3],
                "analyzed_count": row[4],
                "duplicate_count": row[5],
                "status": row[6],
                "error_message": row[7]
            }

            for row in rows

        ]

    finally:

        connection.close()


# =========================================================
# GET GMAIL MONITORING SCAN STATISTICS
# =========================================================

def get_gmail_monitoring_scan_statistics():

    connection = get_connection()
    cursor = connection.cursor()

    try:

        cursor.execute("""
            SELECT
                COUNT(*),
                COALESCE(SUM(discovered_count), 0),
                COALESCE(SUM(analyzed_count), 0),
                COALESCE(SUM(duplicate_count), 0)
            FROM gmail_monitoring_scans
        """)

        totals = cursor.fetchone()

        cursor.execute("""
            SELECT status, COUNT(*)
            FROM gmail_monitoring_scans
            GROUP BY status
        """)

        status_rows = cursor.fetchall()

        status_distribution = {
            "Running": 0,
            "Completed": 0,
            "Partial": 0,
            "Failed": 0
        }

        for status, count in status_rows:
            status_distribution[status] = count

        return {

            "total_scans": totals[0],
            "total_discovered": totals[1],
            "total_analyzed": totals[2],
            "total_duplicates": totals[3],
            "status_distribution": status_distribution

        }

    finally:

        connection.close()
