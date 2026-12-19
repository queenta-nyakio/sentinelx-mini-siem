
import sqlite3

import pytest

from sentinelx import detection


@pytest.fixture
def test_database(tmp_path, monkeypatch):
    """Create a temporary database for each test."""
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

    monkeypatch.setattr(
        detection,
        "DATABASE_PATH",
        database_path
    )

    return database_path


def add_failed_attempts(database_path, source_ip, count, old=False):
    """Insert sample failed login events."""
    with sqlite3.connect(database_path) as connection:
        for _ in range(count):
            timestamp = (
                "datetime('now', '-10 minutes')"
                if old
                else "datetime('now')"
            )

            connection.execute(
                f"""
                INSERT INTO auth_events (
                    username,
                    source_ip,
                    event_type,
                    timestamp
                )
                VALUES (?, ?, 'login_failure', {timestamp})
                """,
                ("test_user", source_ip)
            )


def test_four_failed_attempts_are_not_flagged(test_database):
    add_failed_attempts(test_database, "192.0.2.10", 4)

    result = detection.detect_brute_force("192.0.2.10")

    assert result["status"] == "NORMAL"
    assert result["failed_attempts"] == 4


def test_five_failed_attempts_trigger_detection(test_database):
    add_failed_attempts(test_database, "192.0.2.20", 5)

    result = detection.detect_brute_force("192.0.2.20")

    assert result["status"] == "FLAGGED"
    assert result["failed_attempts"] == 5


def test_old_attempts_are_not_counted(test_database):
    add_failed_attempts(
        test_database,
        "192.0.2.30",
        5,
        old=True
    )

    result = detection.detect_brute_force("192.0.2.30")

    assert result["status"] == "NORMAL"
    assert result["failed_attempts"] == 0


def test_attempts_from_different_ips_are_separate(test_database):
    add_failed_attempts(test_database, "192.0.2.40", 3)
    add_failed_attempts(test_database, "192.0.2.50", 2)

    first_result = detection.detect_brute_force("192.0.2.40")
    second_result = detection.detect_brute_force("192.0.2.50")

    assert first_result["failed_attempts"] == 3
    assert second_result["failed_attempts"] == 2
    assert first_result["status"] == "NORMAL"
    assert second_result["status"] == "NORMAL"