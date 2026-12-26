import sqlite3

DB_NAME = "users.db"


def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                mfa_secret TEXT,
                mfa_enabled INTEGER DEFAULT 0,
                last_totp_step INTEGER DEFAULT -1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

    print("Database initialized successfully!")


if __name__ == "__main__":
    init_db()