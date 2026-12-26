
import sqlite3
import secrets
import hashlib
import time
import re

from flask import (
    session, request, render_template_string,
    redirect, url_for, abort
)

from database import DB_NAME

from security import (
    audit,
    is_locked,
    record_failure
)


RECOVERY_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>MFA Recovery</title>

    <style>
        body {
            background: #0f172a;
            color: white;
            font-family: Arial;
            display: grid;
            place-items: center;
            min-height: 100vh;
            margin: 0;
        }

        .card {
            background: #1e293b;
            width: 360px;
            max-width: 80vw;
            padding: 35px;
            border-radius: 14px;
        }

        input, button {
            box-sizing: border-box;
            width: 100%;
            padding: 13px;
            margin: 8px 0;
            border: none;
            border-radius: 6px;
        }

        button {
            background: #2563eb;
            color: white;
            cursor: pointer;
        }

        pre {
            background: #0f172a;
            padding: 12px;
            border-radius: 6px;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            color: #22c55e;
        }

        a { color: #60a5fa; }

        .error { color: #f87171; }
    </style>

</head>

<body>

<div class="card">

    <h1>MFA Security Lab</h1>

    <h2>{{ title }}</h2>

    {% if codes %}

        <p>Save these codes somewhere secure.</p>
        <p>They will not be displayed again.</p>

        {% for code in codes %}
            <pre>{{ code }}</pre>
        {% endfor %}

        <a href="/dashboard">Return to dashboard</a>

    {% elif mode == "generate" %}

        <p>Unused recovery codes: {{ remaining }}</p>

        <p>
            Generating new codes invalidates all
            previously generated recovery codes.
        </p>

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token }}">

            <button>Generate 10 Recovery Codes</button>

        </form>

        <a href="/dashboard">Return to dashboard</a>

    {% elif mode == "recover" %}

        <p>Enter one of your unused recovery codes.</p>

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token }}">

            <input name="code"
                   maxlength="35"
                   placeholder="Recovery code"
                   autocomplete="off"
                   required>

            <button>Verify Recovery Code</button>

        </form>

        <a href="/mfa">Return to MFA verification</a>

    {% endif %}

    {% if message %}
        <p class="error">{{ message }}</p>
    {% endif %}

</div>

</body>
</html>
"""


# CREATE RECOVERY CODE DATABASE

def init_recovery_db():

    with sqlite3.connect(DB_NAME) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS recovery_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                used_at REAL,
                UNIQUE(user_id, code_hash)
            )
        """)


# HASH RECOVERY CODE

def hash_code(code):

    normalized = code.strip().replace("-", "").lower()

    return hashlib.sha256(
        normalized.encode()
    ).hexdigest()


# GENERATE RECOVERY CODES

def generate_codes():

    codes = []

    for _ in range(10):

        raw = secrets.token_hex(16)

        formatted = "-".join(
            raw[i:i+8]
            for i in range(0, len(raw), 8)
        )

        codes.append(formatted)

    return codes


# RENDER RECOVERY PAGES

def recovery_page(title, mode, message="", **kwargs):

    session.setdefault(
        "csrf_token",
        secrets.token_hex(32)
    )

    return render_template_string(
        RECOVERY_PAGE,
        title=title,
        mode=mode,
        message=message,
        csrf_token=session["csrf_token"],
        **kwargs
    )


# REGISTER RECOVERY ROUTES

def register_recovery_routes(app, limiter, check_csrf):

    @app.route("/recovery-codes", methods=["GET", "POST"])
    @limiter.limit("3 per minute", methods=["POST"])
    def recovery_codes():

        user_id = session.get("user_id")

        username = session.get("username", "unknown")

        verified_at = session.get("totp_verified_at", 0)

        if not user_id:

            return redirect(url_for("login"))

        # Require recent TOTP authentication
        # Recovery authentication cannot generate new codes

        if time.time() - verified_at > 300:

            abort(
                403,
                description="Log in with password and TOTP again."
            )

        if is_locked(user_id):

            abort(403)

        if request.method == "POST":

            check_csrf()

            codes = generate_codes()

            with sqlite3.connect(DB_NAME) as conn:

                conn.execute("BEGIN IMMEDIATE")

                user = conn.execute("""
                    SELECT mfa_enabled
                    FROM users
                    WHERE id = ?
                """, (user_id,)).fetchone()

                if not user or not user[0]:

                    abort(403)

                locked = conn.execute("""
                    SELECT 1
                    FROM account_security
                    WHERE user_id = ?
                    AND locked_until > ?
                """, (user_id, time.time())).fetchone()

                if locked:

                    abort(403)

                # Revoke previous recovery codes

                conn.execute("""
                    DELETE FROM recovery_codes
                    WHERE user_id = ?
                """, (user_id,))

                # Store hashes, not original codes

                conn.executemany("""
                    INSERT INTO recovery_codes
                    (user_id, code_hash)
                    VALUES (?, ?)
                """, [
                    (user_id, hash_code(code))
                    for code in codes
                ])

            audit(
                "recovery_codes_generated",
                username,
                "success"
            )

            return recovery_page(
                "Your Recovery Codes",
                "generate",
                codes=codes
            )

        with sqlite3.connect(DB_NAME) as conn:

            remaining = conn.execute("""
                SELECT COUNT(*)
                FROM recovery_codes
                WHERE user_id = ?
                AND used_at IS NULL
            """, (user_id,)).fetchone()[0]

        return recovery_page(
            "Recovery Codes",
            "generate",
            remaining=remaining
        )


    @app.route("/recover", methods=["GET", "POST"])
    @limiter.limit("5 per minute", methods=["POST"])
    def recover():

        user_id = session.get("pending_id")

        pending_since = session.get("pending_since", 0)

        username = session.get(
            "pending_username", "unknown"
        )

        if not user_id or time.time() - pending_since > 300:

            session.clear()

            return redirect(url_for("login"))

        if is_locked(user_id):

            audit(
                "locked_account_attempt",
                username,
                "blocked"
            )

            session.clear()

            abort(403)

        message = ""

        if request.method == "POST":

            check_csrf()

            code = request.form.get("code", "").strip()

            normalized = code.replace("-", "").lower()

            accepted = False

            if re.fullmatch(r"[0-9a-f]{32}", normalized):

                with sqlite3.connect(DB_NAME) as conn:

                    conn.execute("BEGIN IMMEDIATE")

                    result = conn.execute("""
                        UPDATE recovery_codes

                        SET used_at = ?

                        WHERE user_id = ?
                        AND code_hash = ?
                        AND used_at IS NULL

                        AND EXISTS (
                            SELECT 1 FROM users
                            WHERE id = ?
                            AND mfa_enabled = 1
                        )

                        AND NOT EXISTS (
                            SELECT 1
                            FROM account_security
                            WHERE user_id = ?
                            AND locked_until > ?
                        )
                    """, (
                        time.time(),
                        user_id,
                        hash_code(code),
                        user_id,
                        user_id,
                        time.time()
                    ))

                    accepted = result.rowcount == 1

                    if accepted:

                        conn.execute("""
                            DELETE FROM account_security
                            WHERE user_id = ?
                        """, (user_id,))

            if accepted:

                audit(
                    "recovery_code_used",
                    username,
                    "success"
                )

                audit(
                    "authentication_success",
                    username,
                    "success"
                )

                session.clear()

                session["user_id"] = user_id
                session["username"] = username

                return redirect(url_for("dashboard"))

            audit(
                "recovery_code_failed",
                username,
                "failed"
            )

            locked = record_failure(
                user_id, username
            )

            if locked:

                session.clear()

                abort(403)

            message = "Invalid or previously used recovery code."

        return recovery_page(
            "Emergency Authentication",
            "recover",
            message
        )
