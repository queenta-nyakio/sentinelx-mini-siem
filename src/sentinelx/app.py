
import os
import sqlite3
import secrets
import hmac

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    jsonify
)

# Import database functions and database location
from sentinelx.database import (
    DATABASE_PATH,
    verify_user,
    log_auth_event,
    create_alert
)

# Import the threat detection engine and its configuration
from sentinelx.detection import (
    detect_brute_force,
    FAILED_ATTEMPT_THRESHOLD,
    TIME_WINDOW_MINUTES
)

# Create the Flask application
app = Flask(__name__)

# Load the session secret from an environment variable
app.secret_key = os.environ.get("SENTINELX_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "SENTINELX_SECRET_KEY is not set. "
        "Configure it before starting SentinelX."
    )

# Configure session and cookie protections
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.environ.get("SENTINELX_HTTPS", "false").lower() == "true"
    )
)


# Generate a CSRF token for the authenticated session
def generate_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)

    return session["csrf_token"]


# Validate the CSRF token sent by the browser
def validate_csrf_token():
    session_token = session.get("csrf_token")
    request_token = request.headers.get("X-CSRF-Token")

    if not session_token or not request_token:
        return False

    return hmac.compare_digest(session_token, request_token)


# Display the login page
@app.route("/")
def home():
    return render_template("login.html")


# Process login submissions
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    source_ip = request.remote_addr or "unknown"

    # Check the submitted credentials
    if verify_user(username, password):
        log_auth_event(username, source_ip, "login_success")

        # Start a fresh authenticated session
        session.clear()
        session["username"] = username

        # Generate a new CSRF token for this session
        generate_csrf_token()

        return redirect(url_for("dashboard"))

    # Record failed authentication
    log_auth_event(username, source_ip, "login_failure")

    # Check for suspicious activity
    detection_result = detect_brute_force(source_ip)

    if detection_result["status"] == "FLAGGED":
        alert_created = create_alert(
            source_ip=source_ip,
            alert_type="BRUTE_FORCE",
            failed_attempts=detection_result["failed_attempts"],
            severity="HIGH"
        )

        if alert_created:
            print("\n[SENTINELX SECURITY ALERT]")
            print(detection_result["message"])
            print(f"Source IP: {source_ip}")
            print(f"Failed attempts: {detection_result['failed_attempts']}")
            print("Alert saved successfully.")

    return render_template(
        "login.html",
        error="Invalid username or password."
    ), 401


# Display the security monitoring dashboard
@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        return redirect(url_for("home"))

    csrf_token = generate_csrf_token()

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        total_events = connection.execute(
            "SELECT COUNT(*) FROM auth_events"
        ).fetchone()[0]

        successful_logins = connection.execute("""
            SELECT COUNT(*) FROM auth_events
            WHERE event_type = 'login_success'
        """).fetchone()[0]

        failed_logins = connection.execute("""
            SELECT COUNT(*) FROM auth_events
            WHERE event_type = 'login_failure'
        """).fetchone()[0]

        active_alerts = connection.execute("""
            SELECT COUNT(*) FROM alerts
            WHERE status = 'OPEN'
        """).fetchone()[0]

        recent_events = connection.execute("""
            SELECT username, source_ip, event_type, timestamp
            FROM auth_events
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        # Retrieve recent alerts, including their unique database IDs
        recent_alerts = connection.execute("""
            SELECT source_ip, alert_type, failed_attempts,
                   severity, status, timestamp, id
            FROM alerts
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

    return render_template(
        "dashboard.html",
        total_events=total_events,
        successful_logins=successful_logins,
        failed_logins=failed_logins,
        active_alerts=active_alerts,
        recent_events=recent_events,
        recent_alerts=recent_alerts,
        username=session["username"],
        csrf_token=csrf_token
    )


# Provide dashboard data for automatic updates
@app.route("/api/dashboard-data")
def dashboard_data():
    if "username" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        total_events = connection.execute(
            "SELECT COUNT(*) FROM auth_events"
        ).fetchone()[0]

        successful_logins = connection.execute("""
            SELECT COUNT(*) FROM auth_events
            WHERE event_type = 'login_success'
        """).fetchone()[0]

        failed_logins = connection.execute("""
            SELECT COUNT(*) FROM auth_events
            WHERE event_type = 'login_failure'
        """).fetchone()[0]

        active_alerts = connection.execute("""
            SELECT COUNT(*) FROM alerts
            WHERE status = 'OPEN'
        """).fetchone()[0]

        recent_events = connection.execute("""
            SELECT username, source_ip, event_type, timestamp
            FROM auth_events
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        # Retrieve recent alerts, including their unique database IDs
        recent_alerts = connection.execute("""
            SELECT source_ip, alert_type, failed_attempts,
                   severity, status, timestamp, id
            FROM alerts
            ORDER BY id DESC
            LIMIT 10
        """).fetchall()

        # Group authentication events into hourly activity
        activity_data = connection.execute("""
            SELECT
                strftime('%m-%d %H:00', timestamp) AS hour,
                SUM(CASE WHEN event_type = 'login_success'
                    THEN 1 ELSE 0 END) AS successful_logins,
                SUM(CASE WHEN event_type = 'login_failure'
                    THEN 1 ELSE 0 END) AS failed_logins
            FROM auth_events
            WHERE timestamp >= datetime('now', '-24 hours')
            GROUP BY strftime('%Y-%m-%d %H', timestamp)
            ORDER BY strftime('%Y-%m-%d %H', timestamp)
        """).fetchall()

    return jsonify({
        "total_events": total_events,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "active_alerts": active_alerts,
        "recent_events": [dict(event) for event in recent_events],
        "recent_alerts": [dict(alert) for alert in recent_alerts],
        "activity_data": [dict(row) for row in activity_data]
    })


# Retrieve investigation details for an individual alert
@app.route("/api/alerts/<int:alert_id>")
def investigate_alert(alert_id):

    # Only authenticated analysts can investigate alerts
    if "username" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.row_factory = sqlite3.Row

        # Retrieve the selected alert
        alert = connection.execute("""
            SELECT id, source_ip, alert_type, failed_attempts,
                   severity, status, timestamp
            FROM alerts
            WHERE id = ?
        """, (alert_id,)).fetchone()

        if alert is None:
            return jsonify({"error": "Alert not found"}), 404

        # Retrieve related failed authentication events
        related_events = connection.execute("""
            SELECT id, username, source_ip, event_type, timestamp
            FROM auth_events
            WHERE source_ip = ?
            AND event_type = 'login_failure'
            AND timestamp BETWEEN
                datetime(?, ?)
                AND datetime(?)
            ORDER BY id DESC
        """, (
            alert["source_ip"],
            alert["timestamp"],
            f"-{TIME_WINDOW_MINUTES} minutes",
            alert["timestamp"]
        )).fetchall()

    return jsonify({
        "alert": dict(alert),
        "investigation": {
            "detection_rule": "BRUTE_FORCE",
            "description": "Repeated failed authentication attempts",
            "threshold": FAILED_ATTEMPT_THRESHOLD,
            "time_window_minutes": TIME_WINDOW_MINUTES,
            "evidence_count": len(related_events)
        },
        "related_events": [
            dict(event) for event in related_events
        ]
    }), 200


# Resolve an individual security alert
@app.route("/api/alerts/<int:alert_id>/resolve", methods=["POST"])
def resolve_alert(alert_id):

    # Ensure that only authenticated users can resolve alerts
    if "username" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    # Reject requests without a valid CSRF token
    if not validate_csrf_token():
        return jsonify({
            "error": "Invalid or missing CSRF token"
        }), 403

    with sqlite3.connect(DATABASE_PATH) as connection:
        cursor = connection.execute("""
            UPDATE alerts
            SET status = 'RESOLVED'
            WHERE id = ? AND status = 'OPEN'
        """, (alert_id,))

        # Check whether an alert was actually updated
        if cursor.rowcount == 0:
            return jsonify({
                "error": "Alert not found or already resolved"
            }), 404

    return jsonify({
        "message": "Alert successfully resolved",
        "alert_id": alert_id,
        "status": "RESOLVED"
    }), 200


# Start the application
if __name__ == "__main__":
    debug_mode = (
        os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    )

    app.run(debug=debug_mode)
