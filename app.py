from rbac import init_roles, get_role, register_rbac_routes
from recovery import (
    init_recovery_db,
    register_recovery_routes
)
from crypto import encrypt_secret, decrypt_secret, verify_encrypted_db
import sqlite3
import secrets
import pyotp
import qrcode
import base64
import io
import time
import re

from flask import (
    Flask, request, render_template_string,
    redirect, url_for, session, abort
)

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from database import init_db, DB_NAME

from security import (
    audit,
    init_security_db,
    is_locked,
    record_failure
)


# APPLICATION CONFIGURATION

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    MAX_CONTENT_LENGTH=16384
)

ph = PasswordHasher()

DUMMY_HASH = ph.hash(secrets.token_hex(32))

limiter = Limiter(
    get_remote_address,
    app=app,
    storage_uri="memory://"
)


# WEBSITE DESIGN

PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>MFA Security Lab</title>
    <meta name="viewport"
          content="width=device-width, initial-scale=1">

    <style>
        body {
            background: #0f172a;
            color: white;
            font-family: Arial, sans-serif;
            display: grid;
            place-items: center;
            min-height: 100vh;
            margin: 0;
        }

        .card {
            background: #1e293b;
            padding: 35px;
            border-radius: 14px;
            width: 340px;
            max-width: 80vw;
            box-shadow: 0 10px 40px #0003;
        }

        input, button {
            box-sizing: border-box;
            width: 100%;
            padding: 14px;
            margin: 8px 0;
            border-radius: 6px;
            border: none;
            font-size: 15px;
        }

        button {
            background: #2563eb;
            color: white;
            cursor: pointer;
        }

        button:hover {
            background: #1d4ed8;
        }

        a { color: #60a5fa; }

        p { line-height: 1.5; }

        .success { color: #22c55e; }

        .error { color: #f87171; }

        .subtitle {
            color: #94a3b8;
            font-size: 14px;
        }

        .qr {
            display: block;
            width: 220px;
            margin: 20px auto;
            border-radius: 8px;
        }

        .status {
            background: #0f172a;
            padding: 15px;
            border-radius: 8px;
            margin: 15px 0;
        }
    </style>

</head>

<body>

<div class="card">

    <h1>MFA Security Lab</h1>

    <p class="subtitle">
        Identity and Access Management
    </p>

    <h2>{{ title }}</h2>

    {% if mode == "login" or mode == "register" %}

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token }}">

            <input name="username"
                   placeholder="Username"
                   maxlength="50"
                   required>

            <input name="password"
                   type="password"
                   placeholder="Password"
                   maxlength="128"
                   required>

            <button type="submit">
                {{ title }}
            </button>

        </form>

        <p>
            <a href="/register">Register</a> |
            <a href="/login">Login</a>
        </p>

    {% elif mode == "mfa" %}

        {% if qr_image %}

            <p>
                Scan this QR code using your authenticator.
            </p>

            <img class="qr"
                 src="data:image/png;base64,{{ qr_image }}"
                 alt="Authenticator enrollment QR code">

        {% else %}

            <p>Open your authenticator application.</p>

        {% endif %}

        <form method="POST">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token }}">

            <input name="code"
                   placeholder="000000"
                   maxlength="6"
                   inputmode="numeric"
                   autocomplete="one-time-code"
                   pattern="[0-9]{6}"
                   required>

            <button type="submit">Verify MFA</button>

        </form>

        {% if not qr_image %}
    <p>
        <a href="/recover">Use a recovery code</a>
    </p>
{% endif %}

<a href="/login">Return to login</a>


    {% elif mode == "dashboard" %}

        <h2 class="success">ACCESS GRANTED</h2>

        <p>Welcome, {{ username }}</p>

        <p>Role: {{ role }}</p>

        {% if role == "admin" %}
            <p>
                <a href="/admin">Security Administration</a>
            </p>
        {% endif %}

        <div class="status">

            <p class="success">
                Password Authentication: PASSED
            </p>

            <p class="success">
                MFA Verification: PASSED
            </p>

            <p class="success">
                Security Monitoring: ACTIVE
            </p>

                </div>

        <p>
            <a href="/recovery-codes">
                Manage Recovery Codes
            </a>
        </p>

        <form method="POST" action="/logout">

            <input type="hidden"
                   name="csrf_token"
                   value="{{ csrf_token }}">

            <button type="submit">Logout</button>

        </form>

    {% endif %}

    {% if message %}
        <p class="error">{{ message }}</p>
    {% endif %}

</div>

</body>
</html>
"""


# PAGE RENDERING

def page(title, mode, message="", **kwargs):

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return render_template_string(
        PAGE,
        title=title,
        mode=mode,
        message=message,
        csrf_token=session["csrf_token"],
        **kwargs
    )


# CSRF PROTECTION

def check_csrf():

    token = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")

    if not expected or not secrets.compare_digest(
        token.encode(), expected.encode()
    ):

        audit("csrf_failed", status="blocked")

        abort(403)


# HOMEPAGE

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# REGISTRATION

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def register():

    if request.method == "POST":

        check_csrf()

        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if not 3 <= len(username) <= 50:

            return page(
                "Register", "register",
                "Invalid username."
            )

        if not 12 <= len(password) <= 128:

            return page(
                "Register", "register",
                "Password must contain 12-128 characters."
            )

        password_hash = ph.hash(password)

        try:

            with sqlite3.connect(DB_NAME) as conn:

                conn.execute("""
                    INSERT INTO users
                    (username, password_hash)
                    VALUES (?, ?)
                """, (username, password_hash))

            audit(
                "registration_success",
                username,
                "success"
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            audit(
                "registration_failed",
                username,
                "failed"
            )

            return page(
                "Register", "register",
                "Username already exists."
            )

    return page("Register", "register")


# PASSWORD AUTHENTICATION

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():

    if request.method == "POST":

        check_csrf()
        session.clear()

        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if len(password) > 128 or len(username) > 50:

            audit(
                "password_failed",
                username[:50],
                "failed"
            )

            return page(
                "Login", "login",
                "Invalid credentials."
            )

        with sqlite3.connect(DB_NAME) as conn:

            user = conn.execute("""
                SELECT id, password_hash
                FROM users
                WHERE username = ?
            """, (username,)).fetchone()

        # Check whether account is locked

        if user and is_locked(user[0]):

            audit(
                "locked_account_attempt",
                username,
                "blocked"
            )

            return page(
                "Login", "login",
                "Authentication unavailable. Try again later."
            )

        # Verify password

        try:

            ph.verify(
                user[1] if user else DUMMY_HASH,
                password
            )

            verified = user is not None

        except VerificationError:

            verified = False

        if not verified:

            audit(
                "password_failed",
                username,
                "failed"
            )

            if user:

                record_failure(user[0], username)

            return page(
                "Login", "login",
                "Invalid credentials."
            )

        # Password verified, but MFA still required

        audit(
            "password_success",
            username,
            "success"
        )

        session["pending_id"] = user[0]
        session["pending_since"] = time.time()
        session["pending_username"] = username

        return redirect(url_for("mfa"))

    return page("Login", "login")


# MFA AUTHENTICATION

@app.route("/mfa", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def mfa():

    user_id = session.get("pending_id")
    pending_since = session.get("pending_since", 0)
    username = session.get("pending_username", "unknown")

    # Pending authentication timeout

    if not user_id or time.time() - pending_since > 300:

        session.clear()

        return redirect(url_for("login"))

    if request.method == "POST":

        check_csrf()

    # Check persistent account lockout

    if is_locked(user_id):

        audit(
            "locked_account_attempt",
            username,
            "blocked"
        )

        session.clear()

        return page(
            "Login", "login",
            "Authentication unavailable. Try again later."
        ), 403

    # Retrieve or generate MFA secret

    with sqlite3.connect(DB_NAME) as conn:

        conn.execute("""
            UPDATE users
            SET mfa_secret = ?
            WHERE id = ?
            AND mfa_secret IS NULL
        """, (
            encrypt_secret(pyotp.random_base32()),
            user_id
        ))

        user = conn.execute("""
            SELECT username,
                   mfa_secret,
                   mfa_enabled
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    if not user:

        session.clear()

        return redirect(url_for("login"))

    username, stored_secret, enabled = user

    secret = decrypt_secret(stored_secret)

    totp = pyotp.TOTP(secret)

    message = ""

    # Verify MFA code

    if request.method == "POST":

        code = request.form.get("code", "").strip()

        step = int(time.time()) // totp.interval

        expected_code = totp.at(
            step * totp.interval
        )

        valid_format = re.fullmatch(
            r"[0-9]{6}", code
        )

        accepted = False

        if valid_format and secrets.compare_digest(
            code, expected_code
        ):

            # Atomic replay and lockout protection

            with sqlite3.connect(DB_NAME) as conn:

                result = conn.execute("""
                    UPDATE users
                    SET mfa_enabled = 1,
                        last_totp_step = ?
                    WHERE id = ?
                    AND mfa_secret = ?
                    AND last_totp_step < ?
                    AND NOT EXISTS (
                        SELECT 1
                        FROM account_security
                        WHERE user_id = ?
                        AND locked_until > ?
                    )
                """, (
                    step,
                    user_id,
                    stored_secret,
                    step,
                    user_id,
                    time.time()
                ))

                accepted = result.rowcount == 1

                if accepted:

                    # Reset failures after both factors pass

                    conn.execute("""
                        DELETE FROM account_security
                        WHERE user_id = ?
                    """, (user_id,))

        if accepted:

            audit(
                "mfa_success",
                username,
                "success"
            )

            if not enabled:

                audit(
                    "mfa_enrollment_success",
                    username,
                    "success"
                )

            session.clear()
            session["user_id"] = user_id
            session["username"] = username
            session["totp_verified_at"] = time.time()

            audit(
                "authentication_success",
                username,
                "success"
            )

            return redirect(url_for("dashboard"))

        # Failed MFA attempt

        audit(
            "mfa_failed",
            username,
            "failed"
        )

        locked = record_failure(
            user_id, username
        )

        if locked:

            session.clear()

            return page(
                "Login", "login",
                "Authentication unavailable. Try again later."
            ), 403

        message = "Invalid or already used MFA code."

    # Generate enrollment QR

    qr_image = None

    if not enabled:

        uri = totp.provisioning_uri(
            name=username,
            issuer_name="MFA Security Lab"
        )

        qr = qrcode.make(uri)

        buffer = io.BytesIO()

        qr.save(buffer, format="PNG")

        qr_image = base64.b64encode(
            buffer.getvalue()
        ).decode()

    return page(
        "MFA Verification",
        "mfa",
        message,
        qr_image=qr_image
    )


# PROTECTED DASHBOARD

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:

        audit(
            "unauthorized_dashboard_access",
            status="blocked"
        )

        return redirect(url_for("login"))

    return page(
        "Secure Dashboard",
        "dashboard",
        username=session["username"],
        role=get_role(session["user_id"])
    )


# LOGOUT

@app.route("/logout", methods=["POST"])
def logout():

    check_csrf()

    audit(
        "logout",
        session.get("username", "unknown"),
        "success"
    )

    session.clear()

    return redirect(url_for("login"))


# RATE LIMIT EVENT HANDLER

@app.errorhandler(429)
def rate_limit_handler(error):

    audit(
        "rate_limit_exceeded",
        session.get(
            "pending_username",
            session.get("username", "unknown")
        ),
        "blocked"
    )

    return "Too many requests. Please try again later.", 429


# HTTP SECURITY HEADERS

@app.after_request
def security_headers(response):

    response.headers["Cache-Control"] = "no-store"

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    return response


# START SERVER

register_rbac_routes(app, check_csrf)

register_recovery_routes(
    app,
    limiter,
    check_csrf
)


if __name__ == "__main__":

    init_db()
    init_security_db()
    init_recovery_db()
    verify_encrypted_db()
    init_roles()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )



