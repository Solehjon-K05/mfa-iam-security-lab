
import sqlite3
import json
import time
import sys
import secrets
from flask import request, flash

from collections import deque
from datetime import datetime, timezone
from flask import (
    session, redirect, url_for,
    render_template_string, abort
)

from database import DB_NAME

from security import (
    audit,
    is_locked,
    LOG_FILE,
    logger
)


# INITIALIZE USER ROLES

def init_roles():

    with sqlite3.connect(DB_NAME) as conn:

        columns = conn.execute("""
            PRAGMA table_info(users)
        """).fetchall()

        names = [column[1] for column in columns]

        if "role" not in names:

            conn.execute("""
                ALTER TABLE users
                ADD COLUMN role TEXT NOT NULL
                DEFAULT 'user'
                CHECK (role IN ('user', 'admin'))
            """)

            print("RBAC database initialized.")


# RETRIEVE CURRENT USER ROLE

def get_role(user_id):

    with sqlite3.connect(DB_NAME) as conn:

        result = conn.execute("""
            SELECT role
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    return result[0] if result else None


# ASSIGN ROLES THROUGH LOCAL ADMINISTRATION

def set_role(username, role):

    if role not in ("admin", "user"):

        raise ValueError("Invalid role.")

    with sqlite3.connect(DB_NAME) as conn:

        result = conn.execute("""
            UPDATE users
            SET role = ?
            WHERE username = ?
        """, (role, username))

        if result.rowcount != 1:

            raise ValueError("Account not found.")

    logger.info(json.dumps({

        "timestamp": datetime.now(timezone.utc).isoformat(),

        "application": "MFA-Security-Lab",

        "event": "role_changed",

        "username": username,

        "new_role": role,

        "source_ip": None,

        "actor": "local_cli",

        "status": "success"
    }))

    print(f"Role assigned: {username} -> {role}")


# ADMINISTRATOR DASHBOARD

ADMIN_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Security Administration</title>

    <style>
        body {
            background: #0f172a;
            color: white;
            font-family: Arial;
            padding: 35px;
        }

        .card {
            background: #1e293b;
            padding: 25px;
            border-radius: 12px;
            margin-bottom: 25px;
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
        }

        td, th {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #334155;
        }

        th { color: #94a3b8; }

        a { color: #60a5fa; }

        .success { color: #22c55e; }

        .error { color: #f87171; }

        .admin { color: #60a5fa; }

        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-bottom: 25px;
        }

        .stat {
            background: #1e293b;
            padding: 22px;
            border-radius: 12px;
        }

        .stat strong {
            display: block;
            font-size: 30px;
            margin-top: 10px;
        }

        button.unlock {
            background: #2563eb;
            color: white;
            border: none;
            padding: 9px 15px;
            border-radius: 6px;
            cursor: pointer;
        }

        .notice {
            background: #1e293b;
            padding: 15px;
            border-radius: 8px;
            margin-bottom: 15px;
        }
    </style>

</head>

<body>

    <h1>Security Administration</h1>

    <p>Administrator: {{ username }}</p>

    <p>
        <a href="/dashboard">Return to dashboard</a>
    </p>

    {% for message in get_flashed_messages() %}
        <div class="notice">{{ message }}</div>
    {% endfor %}

    <div class="stats">
        <div class="stat">
            Total Users
            <strong>{{ total_users }}</strong>
        </div>
        <div class="stat">
            MFA Enrolled
            <strong class="success">{{ mfa_users }}</strong>
        </div>
        <div class="stat">
            Locked Accounts
            <strong class="error">{{ locked_users }}</strong>
        </div>
        <div class="stat">
            Active Accounts
            <strong>{{ total_users - locked_users }}</strong>
        </div>
    </div>

    <div class="card">

        <h2>User Management</h2>

        <table>

            <tr>
                <th>Username</th>
                <th>Role</th>
                <th>MFA Status</th>
                <th>Failed Attempts</th>
                <th>Account Status</th>
                <th>Actions</th>
            </tr>

            {% for user in users %}

            <tr>

                <td>{{ user[0] }}</td>

                <td class="admin">{{ user[1] }}</td>

                <td>
                    {% if user[2] %}
                        <span class="success">Enabled</span>
                    {% else %}
                        Not enrolled
                    {% endif %}
                </td>

                <td>{{ user[3] }}</td>

                <td>
                    {% if user[4] > now %}
                        <span class="error">LOCKED</span>
                    {% else %}
                        <span class="success">ACTIVE</span>
                    {% endif %}
                </td>

                <td>
                    {% if user[4] > now and user[1] == "user" %}
                        <form method="POST" action="{{ url_for('admin') }}">
                            <input type="hidden" name="csrf_token"
                                   value="{{ csrf_token }}">
                            <input type="hidden" name="target_username"
                                   value="{{ user[0] }}">
                            <button class="unlock" type="submit">
                                Unlock Account
                            </button>
                        </form>
                    {% else %}
                        -
                    {% endif %}
                </td>

            </tr>

            {% endfor %}

        </table>

    </div>

    <div class="card">

        <h2>Recent Security Events</h2>

        <table>

            <tr>
                <th>Timestamp (UTC)</th>
                <th>Event</th>
                <th>Username</th>
                <th>Source IP</th>
                <th>Status</th>
            </tr>

            {% for event in events %}

            <tr>

                <td>{{ event.get("timestamp", "") }}</td>
                <td>{{ event.get("event", "") }}</td>
                <td>{{ event.get("username", "") }}</td>
                <td>{{ event.get("source_ip") or "-" }}</td>

                <td>

                    {% if event.get("status") == "success" %}

                        <span class="success">Success</span>

                    {% else %}

                        <span class="error">
                            {{ event.get("status", "") }}
                        </span>

                    {% endif %}

                </td>

            </tr>

            {% endfor %}

        </table>

    </div>

</body>
</html>
"""


# READ RECENT AUDIT LOGS

def recent_events():

    events = deque(maxlen=20)

    if LOG_FILE.exists():

        with LOG_FILE.open(
            encoding="utf-8"
        ) as file:

            for line in file:

                try:

                    event = json.loads(line)

                    if isinstance(event, dict):
                        events.append(event)

                except json.JSONDecodeError:

                    continue

    return list(reversed(events))


# REGISTER ADMINISTRATOR ROUTE

def register_rbac_routes(app, check_csrf):

    @app.route("/admin", methods=["GET", "POST"])
    def admin():

        user_id = session.get("user_id")

        username = session.get(
            "username", "unknown"
        )

        if not user_id:

            return redirect(url_for("login"))

        # Check role on the server

        if get_role(user_id) != "admin":

            audit(
                "authorization_denied",
                username,
                "blocked"
            )

            abort(403)

        # Administrator requires recent TOTP verification

        verified_at = session.get(
            "totp_verified_at", 0
        )

        if is_locked(user_id) or time.time() - verified_at > 300:

            audit(
                "admin_reauthentication_required",
                username,
                "blocked"
            )

            abort(
                403,
                description="Log in again using password and TOTP."
            )

        if request.method == "POST":
            check_csrf()

            target = request.form.get(
                "target_username", ""
            ).strip().lower()

            with sqlite3.connect(DB_NAME) as conn:
                result = conn.execute("""
                    DELETE FROM account_security
                    WHERE user_id = (
                        SELECT id FROM users
                        WHERE username = ?
                        AND role = 'user'
                        AND id != ?
                    )
                    AND locked_until > ?
                """, (target, user_id, time.time()))

                unlocked = result.rowcount == 1

            logger.info(json.dumps({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "application": "MFA-Security-Lab",
                "event": "admin_account_unlock",
                "username": target[:50],
                "actor": username,
                "source_ip": request.remote_addr,
                "status": "success" if unlocked else "blocked"
            }))

            flash(
                "Account unlocked successfully."
                if unlocked else
                "Account cannot be unlocked."
            )

            return redirect(url_for("admin"))

        if not session.get("csrf_token"):
            session["csrf_token"] = secrets.token_hex(32)

        with sqlite3.connect(DB_NAME) as conn:

            users = conn.execute("""
                SELECT
                    users.username,
                    users.role,
                    users.mfa_enabled,
                    COALESCE(account_security.failed_attempts, 0),
                    COALESCE(account_security.locked_until, 0)

                FROM users

                LEFT JOIN account_security
                ON users.id = account_security.user_id

                ORDER BY users.username
            """).fetchall()

        audit(
            "admin_access",
            username,
            "success"
        )

        return render_template_string(
            ADMIN_PAGE,
            username=username,
            users=users,
            events=recent_events(),
            csrf_token=session["csrf_token"],
            total_users=len(users),
            mfa_users=sum(bool(u[2]) for u in users),
            locked_users=sum(u[4] > time.time() for u in users),
            now=time.time()
        )


# LOCAL ROLE MANAGEMENT COMMAND

if __name__ == "__main__":

    init_roles()

    if len(sys.argv) == 3:

        set_role(
            sys.argv[1].strip().lower(),
            sys.argv[2]
        )

    else:

        print("Usage: python rbac.py username admin")
        print("Usage: python rbac.py username user")
