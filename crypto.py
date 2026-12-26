
import os
import sqlite3
from pathlib import Path

from cryptography.fernet import Fernet

from database import DB_NAME


KEY_DIR = Path(os.environ["LOCALAPPDATA"]) / "MFA-Security-Lab"

KEY_FILE = KEY_DIR / "mfa.key"

PREFIX = "enc:v1:"


# LOAD ENCRYPTION KEY

def load_cipher():

    if not KEY_FILE.exists():

        raise RuntimeError(
            "Encryption key is missing. Do not generate a replacement."
        )

    return Fernet(KEY_FILE.read_bytes())


# ENCRYPT SECRET

def encrypt_secret(secret):

    cipher = load_cipher()

    encrypted = cipher.encrypt(
        secret.encode("utf-8")
    )

    return PREFIX + encrypted.decode("ascii")


# DECRYPT SECRET

def decrypt_secret(encrypted):

    if not encrypted.startswith(PREFIX):

        raise RuntimeError(
            "Unencrypted MFA secret detected."
        )

    cipher = load_cipher()

    token = encrypted[len(PREFIX):]

    return cipher.decrypt(
        token.encode("ascii")
    ).decode("utf-8")


# MIGRATE EXISTING MFA SECRETS

def migrate_secrets():

    with sqlite3.connect(DB_NAME) as conn:

        conn.execute("PRAGMA secure_delete = ON")

        conn.execute("BEGIN IMMEDIATE")

        users = conn.execute("""
            SELECT id, mfa_secret
            FROM users
            WHERE mfa_secret IS NOT NULL
        """).fetchall()

        KEY_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        # Create a key only if no encrypted data exists

        if not KEY_FILE.exists():

            if any(
                secret.startswith(PREFIX)
                for _, secret in users
            ):

                raise RuntimeError(
                    "Existing encryption key is missing."
                )

            with KEY_FILE.open("xb") as file:

                file.write(Fernet.generate_key())

            print("Encryption key created.")

        load_cipher()

        count = 0

        for user_id, secret in users:

            if secret.startswith(PREFIX):

                decrypt_secret(secret)

                continue

            encrypted = encrypt_secret(secret)

            conn.execute("""
                UPDATE users
                SET mfa_secret = ?
                WHERE id = ?
            """, (encrypted, user_id))

            count += 1

        print(f"Encrypted {count} existing MFA secrets.")

    print("Migration successful.")


# VALIDATE ENCRYPTION AT STARTUP

def verify_encrypted_db():

    load_cipher()

    with sqlite3.connect(DB_NAME) as conn:

        users = conn.execute("""
            SELECT mfa_secret
            FROM users
            WHERE mfa_secret IS NOT NULL
        """).fetchall()

        for (secret,) in users:

            decrypt_secret(secret)

    print("MFA encryption verified.")


if __name__ == "__main__":

    migrate_secrets()
