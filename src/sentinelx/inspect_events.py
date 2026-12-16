
import sqlite3
from sentinelx.database import DATABASE_PATH


# Retrieve the latest authentication events
with sqlite3.connect(DATABASE_PATH) as connection:
    rows = connection.execute("""
        SELECT id, username, source_ip, event_type, timestamp
        FROM auth_events
        ORDER BY id DESC
        LIMIT 10
    """).fetchall()


# Display the collected events
print("\nSENTINELX - AUTHENTICATION EVENTS")
print("-" * 60)

if rows:
    for row in rows:
        print(row)
else:
    print("No authentication events recorded yet.")