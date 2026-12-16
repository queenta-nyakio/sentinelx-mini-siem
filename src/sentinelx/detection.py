
import sqlite3

from sentinelx.database import DATABASE_PATH


# Detection threshold and monitoring window
FAILED_ATTEMPT_THRESHOLD = 5
TIME_WINDOW_MINUTES = 5


# Detect repeated failed login attempts from the same IP
def detect_brute_force(source_ip):

    with sqlite3.connect(DATABASE_PATH) as connection:

        # Count failed attempts within the last five minutes (UTC)
        result = connection.execute("""
            SELECT COUNT(*)
            FROM auth_events
            WHERE source_ip = ?
            AND event_type = 'login_failure'
            AND timestamp >= datetime('now', ?)
        """, (
            source_ip,
            f"-{TIME_WINDOW_MINUTES} minutes"
        )).fetchone()

    # Extract the number of failed attempts
    failed_attempts = result[0]

    # Flag the source when the threshold is reached
    if failed_attempts >= FAILED_ATTEMPT_THRESHOLD:
        return {
            "source_ip": source_ip,
            "failed_attempts": failed_attempts,
            "status": "FLAGGED",
            "message": "Possible brute-force activity detected."
        }

    return {
        "source_ip": source_ip,
        "failed_attempts": failed_attempts,
        "status": "NORMAL",
        "message": "No suspicious activity detected."
    }
