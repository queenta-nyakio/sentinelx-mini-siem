
import os
import sqlite3
import importlib
from unittest.mock import Mock

import pytest


# Set a test-only secret before importing the Flask application
os.environ.setdefault(
    "SENTINELX_SECRET_KEY",
    "sentinelx-test-secret-key"
)

app_module = importlib.import_module("sentinelx.app")


@pytest.fixture
def test_app(tmp_path, monkeypatch):
    """Create an isolated test application and database."""

    database_path = tmp_path / "test_sentinelx.db"

    with sqlite3.connect(database_path) as connection:
        connection.execute("""
            CREATE TABLE auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                source_ip TEXT,
                event_type TEXT NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'OPEN',
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

    monkeypatch.setattr(
        app_module,
        "DATABASE_PATH",
        database_path
    )

    app_module.app.config["TESTING"] = True

    client = app_module.app.test_client()

    yield client, database_path


def test_dashboard_redirects_unauthenticated_users(test_app):
    client, _ = test_app

    response = client.get("/dashboard")

    assert response.status_code == 302
    assert response.location.endswith("/")


def test_successful_login_creates_authenticated_session(
    test_app,
    monkeypatch
):
    client, _ = test_app

    monkeypatch.setattr(
        app_module,
        "verify_user",
        Mock(return_value=True)
    )

    monkeypatch.setattr(
        app_module,
        "log_auth_event",
        Mock()
    )

    response = client.post(
        "/login",
        data={
            "username": "analyst",
            "password": "test-password"
        }
    )

    assert response.status_code == 302
    assert response.location.endswith("/dashboard")

    with client.session_transaction() as session:
        assert session["username"] == "analyst"
        assert "csrf_token" in session


def test_invalid_login_is_rejected(test_app, monkeypatch):
    client, _ = test_app

    monkeypatch.setattr(
        app_module,
        "verify_user",
        Mock(return_value=False)
    )

    log_event = Mock()

    monkeypatch.setattr(
        app_module,
        "log_auth_event",
        log_event
    )

    monkeypatch.setattr(
        app_module,
        "detect_brute_force",
        Mock(return_value={
            "status": "NORMAL",
            "failed_attempts": 1,
            "message": "No suspicious activity detected."
        })
    )

    response = client.post(
        "/login",
        data={
            "username": "analyst",
            "password": "wrong-password"
        }
    )

    assert response.status_code == 401
    assert b"Invalid username or password" in response.data

    log_event.assert_called_once_with(
        "analyst",
        "127.0.0.1",
        "login_failure"
    )


def test_dashboard_data_requires_authentication(test_app):
    client, _ = test_app

    response = client.get("/api/dashboard-data")

    assert response.status_code == 401


def test_alert_resolution_rejects_missing_csrf_token(test_app):
    client, database_path = test_app

    with sqlite3.connect(database_path) as connection:
        cursor = connection.execute("""
            INSERT INTO alerts (
                source_ip,
                alert_type,
                failed_attempts,
                severity
            )
            VALUES (?, ?, ?, ?)
        """, ("192.0.2.10", "BRUTE_FORCE", 5, "HIGH"))

        alert_id = cursor.lastrowid

    with client.session_transaction() as session:
        session["username"] = "analyst"
        session["csrf_token"] = "valid-test-token"

    response = client.post(
        f"/api/alerts/{alert_id}/resolve"
    )

    assert response.status_code == 403

    with sqlite3.connect(database_path) as connection:
        status = connection.execute(
            "SELECT status FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()[0]

    assert status == "OPEN"


def test_alert_resolution_accepts_valid_csrf_token(test_app):
    client, database_path = test_app

    with sqlite3.connect(database_path) as connection:
        cursor = connection.execute("""
            INSERT INTO alerts (
                source_ip,
                alert_type,
                failed_attempts,
                severity
            )
            VALUES (?, ?, ?, ?)
        """, ("192.0.2.20", "BRUTE_FORCE", 6, "HIGH"))

        alert_id = cursor.lastrowid

    csrf_token = "valid-test-token"

    with client.session_transaction() as session:
        session["username"] = "analyst"
        session["csrf_token"] = csrf_token

    response = client.post(
        f"/api/alerts/{alert_id}/resolve",
        headers={
            "X-CSRF-Token": csrf_token
        }
    )

    assert response.status_code == 200
    assert response.json["status"] == "RESOLVED"

    with sqlite3.connect(database_path) as connection:
        status = connection.execute(
            "SELECT status FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()[0]

    assert status == "RESOLVED"


def test_alert_resolution_requires_authentication(test_app):
    client, _ = test_app

    response = client.post("/api/alerts/1/resolve")

    assert response.status_code == 401
