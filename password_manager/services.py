"""Application services: CRUD orchestration and password generation."""

import secrets
import sqlite3
import string

from password_manager import database
from password_manager.crypto import decrypt_password, encrypt_password


def add_password(
    connection: sqlite3.Connection,
    key: bytes,
    service: str,
    username: str,
    password: str,
    url: str = "",
    notes: str = "",
) -> int:
    entry_id = database.insert_entry(connection, service, username, url, notes)
    nonce, ciphertext = encrypt_password(key, entry_id, password)
    database.set_encrypted_password(connection, entry_id, nonce, ciphertext)
    return entry_id


def reveal_password(
    connection: sqlite3.Connection, key: bytes, entry_id: int
) -> dict | None:
    row = database.get_entry(connection, entry_id)
    if row is None:
        return None
    result = dict(row)
    result["password"] = decrypt_password(
        key, row["id"], row["nonce"], row["encrypted_password"]
    )
    return result


def update_password(
    connection: sqlite3.Connection,
    key: bytes,
    entry_id: int,
    *,
    service: str,
    username: str,
    password: str | None,
    url: str,
    notes: str,
) -> bool:
    if database.get_entry(connection, entry_id) is None:
        return False

    database.update_entry(connection, entry_id, service, username, url, notes)
    if password is not None:
        nonce, ciphertext = encrypt_password(key, entry_id, password)
        database.set_encrypted_password(connection, entry_id, nonce, ciphertext)
    return True


def generate_password(length: int = 24) -> str:
    if not 12 <= length <= 128:
        raise ValueError("Password length must be between 12 and 128.")

    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    # Ensure at least one character from each broad character class.
    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*()-_=+"),
    ]
    remaining = [secrets.choice(alphabet) for _ in range(length - len(required))]
    combined = required + remaining
    secrets.SystemRandom().shuffle(combined)
    return "".join(combined)
