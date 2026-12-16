
import sqlite3

from sentinelx.database import DATABASE_PATH


# Retrieve the latest security alerts
with sqlite3.connect(DATABASE_PATH) as connection:
    alerts = connection.execute("""
        SELECT
            id,
            source_ip,
            alert_type,
            failed_attempts,
            severity,
            status,
            timestamp
        FROM alerts
        ORDER BY id DESC
        LIMIT 10
    """).fetchall()


# Display the stored alerts
print("\nSENTINELX - SECURITY ALERTS")
print("-" * 65)

if alerts:
    for alert in alerts:
        print(f"Alert ID: {alert[0]}")
        print(f"Source IP: {alert[1]}")
        print(f"Alert Type: {alert[2]}")
        print(f"Failed Attempts: {alert[3]}")
        print(f"Severity: {alert[4]}")
        print(f"Status: {alert[5]}")
        print(f"Timestamp: {alert[6]}")
        print("-" * 65)
else:
    print("No security alerts recorded yet.")
