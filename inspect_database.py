import sqlite3
from pathlib import Path

db_path = Path("database/nid_tms.db")
print("Database exists:", db_path.exists())
print("Database path:", db_path.resolve())

if db_path.exists():
    connection = sqlite3.connect(db_path)
    tables = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ).fetchall()

    for (table_name,) in tables:
        print(f"\nTABLE: {table_name}")
        columns = connection.execute(
            f'PRAGMA table_info("{table_name}")'
        ).fetchall()

        for column in columns:
            print(column)

    connection.close()
