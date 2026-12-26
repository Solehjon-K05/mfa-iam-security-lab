import json
import logging

from pathlib import Path
from datetime import datetime, timezone
from flask import request


LOG_FILE = Path(__file__).resolve().parent / "security.log"

logger = logging.getLogger("mfa_security")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:

    handler = logging.FileHandler(
        LOG_FILE,
        encoding="utf-8"
    )

    handler.setFormatter(
        logging.Formatter("%(message)s")
    )

    logger.addHandler(handler)


def audit(event, username="unknown", status="info"):

    entry = {

        "timestamp": datetime.now(timezone.utc).isoformat(),

        "application": "MFA-Security-Lab",

        "event": event,

        "username": username,

        "source_ip": request.remote_addr,

        "status": status
    }

    logger.info(json.dumps(entry))



import sqlite3
import time

from database import DB_NAME


MAX_FAILURES = 5
LOCK_DURATION = 600
FAILURE_WINDOW = 900


def init_security_db():

    with sqlite3.connect(DB_NAME) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS account_security (
                user_id INTEGER PRIMARY KEY,
                failed_attempts INTEGER DEFAULT 0,
                window_start REAL DEFAULT 0,
                locked_until REAL DEFAULT 0
            )
        """)


def is_locked(user_id):

    with sqlite3.connect(DB_NAME) as conn:

        row = conn.execute("""
            SELECT locked_until
            FROM account_security
            WHERE user_id = ?
        """, (user_id,)).fetchone()

    return bool(row and row[0] > time.time())


def record_failure(user_id, username):

    now = time.time()

    with sqlite3.connect(DB_NAME) as conn:

        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute("""
            SELECT failed_attempts,
                   window_start,
                   locked_until
            FROM account_security
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        if row and row[2] > now:

            return True

        if not row or now - row[1] >= FAILURE_WINDOW or row[2]:

            attempts = 0
            window_start = now

        else:

            attempts = row[0]
            window_start = row[1]

        attempts += 1

        locked_until = 0

        if attempts >= MAX_FAILURES:

            locked_until = now + LOCK_DURATION

        conn.execute("""
            INSERT INTO account_security
            (user_id, failed_attempts,
             window_start, locked_until)

            VALUES (?, ?, ?, ?)

            ON CONFLICT(user_id) DO UPDATE SET
                failed_attempts = excluded.failed_attempts,
                window_start = excluded.window_start,
                locked_until = excluded.locked_until
        """, (
            user_id,
            attempts,
            window_start,
            locked_until
        ))

    if locked_until:

        audit(
            "account_locked",
            username,
            "blocked"
        )

        return True

    return False