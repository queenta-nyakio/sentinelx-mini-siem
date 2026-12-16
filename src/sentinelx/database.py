
import sqlite3
from pathlib import Path
from werkzeug.security import generate_password_hash, check_password_hash

# Locate the project's data directory
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATABASE_PATH = PROJECT_ROOT / "data" / "sentinelx.db"



# Create the database tables
def initialize_database():
    with sqlite3.connect(DATABASE_PATH) as connection:

        # Store registered users
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Store authentication security events
        connection.execute("""
            CREATE TABLE IF NOT EXISTS auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                source_ip TEXT,
                event_type TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Store detected security alerts
        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'OPEN',
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)



# Register a user using a hashed password
def create_user(username, password):
    password_hash = generate_password_hash(password)

    try:
        with sqlite3.connect(DATABASE_PATH) as connection:
            connection.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash)
            )
        return True

    except sqlite3.IntegrityError:
        return False


# Verify submitted login credentials
def verify_user(username, password):
    with sqlite3.connect(DATABASE_PATH) as connection:
        user = connection.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,)
        ).fetchone()

    # Check the submitted password against its stored hash
    if user and check_password_hash(user[0], password):
        return True

    return False


# Record a successful or failed login attempt
def log_auth_event(username, source_ip, event_type):
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute("""
            INSERT INTO auth_events (username, source_ip, event_type)
            VALUES (?, ?, ?)
        """, (username, source_ip, event_type))


# Save a detected security alert
def create_alert(source_ip, alert_type, failed_attempts, severity):

    with sqlite3.connect(DATABASE_PATH) as connection:

        # Check whether an open alert already exists for this source
        existing_alert = connection.execute("""
            SELECT id
            FROM alerts
            WHERE source_ip = ?
            AND alert_type = ?
            AND status = 'OPEN'
        """, (source_ip, alert_type)).fetchone()

        # Avoid creating duplicate open alerts
        if existing_alert:
            return False

        # Store the new security alert
        connection.execute("""
            INSERT INTO alerts (
                source_ip,
                alert_type,
                failed_attempts,
                severity
            )
            VALUES (?, ?, ?, ?)
        """, (
            source_ip,
            alert_type,
            failed_attempts,
            severity
        ))

        return True
