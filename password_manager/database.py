"""SQLite persistence layer."""

import os
import sqlite3
from pathlib import Path
from typing import Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS vault_metadata (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    salt BLOB NOT NULL,
    verifier BLOB NOT NULL,
    kdf_name TEXT NOT NULL,
    kdf_parameters TEXT NOT NULL,
    schema_version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passwords (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service TEXT NOT NULL,
    username TEXT NOT NULL,
    encrypted_password BLOB NOT NULL,
    nonce BLOB NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_passwords_service
    ON passwords(service COLLATE NOCASE);
"""


def prepare_data_directory(db_path: Path) -> None:
    db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(db_path.parent, 0o700)
    except OSError:
        pass


def connect(db_path: Path) -> sqlite3.Connection:
    prepare_data_directory(db_path)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA secure_delete = ON")
    connection.execute("PRAGMA journal_mode = DELETE")
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    return connection


def initialize_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(SCHEMA)
    connection.commit()


def vault_exists(db_path: Path) -> bool:
    if not db_path.exists() or db_path.stat().st_size == 0:
        return False
    try:
        with sqlite3.connect(db_path) as connection:
            row = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name='vault_metadata'"
            ).fetchone()
            return row is not None
    except sqlite3.DatabaseError:
        return False


def create_vault_metadata(
    connection: sqlite3.Connection,
    salt: bytes,
    verifier: bytes,
    kdf_parameters: str,
) -> None:
    connection.execute(
        """INSERT INTO vault_metadata
           (id, salt, verifier, kdf_name, kdf_parameters, schema_version)
           VALUES (1, ?, ?, 'Argon2id', ?, 1)""",
        (salt, verifier, kdf_parameters),
    )
    connection.commit()


def get_vault_metadata(connection: sqlite3.Connection) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT * FROM vault_metadata WHERE id = 1"
    ).fetchone()


def list_entries(connection: sqlite3.Connection) -> list[sqlite3.Row]:
    return connection.execute(
        """SELECT id, service, username, url, created_at, updated_at
           FROM passwords ORDER BY service COLLATE NOCASE"""
    ).fetchall()


def search_entries(connection: sqlite3.Connection, term: str) -> list[sqlite3.Row]:
    pattern = f"%{term}%"
    return connection.execute(
        """SELECT id, service, username, url, created_at, updated_at
           FROM passwords
           WHERE service LIKE ? COLLATE NOCASE
              OR username LIKE ? COLLATE NOCASE
           ORDER BY service COLLATE NOCASE""",
        (pattern, pattern),
    ).fetchall()


def get_entry(connection: sqlite3.Connection, entry_id: int) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT * FROM passwords WHERE id = ?", (entry_id,)
    ).fetchone()


def insert_entry(
    connection: sqlite3.Connection,
    service: str,
    username: str,
    url: str,
    notes: str,
) -> int:
    cursor = connection.execute(
        """INSERT INTO passwords
           (service, username, encrypted_password, nonce, url, notes)
           VALUES (?, ?, X'', X'', ?, ?)""",
        (service, username, url, notes),
    )
    connection.commit()
    return int(cursor.lastrowid)


def set_encrypted_password(
    connection: sqlite3.Connection,
    entry_id: int,
    nonce: bytes,
    ciphertext: bytes,
) -> None:
    connection.execute(
        """UPDATE passwords
           SET encrypted_password = ?, nonce = ?, updated_at = CURRENT_TIMESTAMP
           WHERE id = ?""",
        (ciphertext, nonce, entry_id),
    )
    connection.commit()


def update_entry(
    connection: sqlite3.Connection,
    entry_id: int,
    service: str,
    username: str,
    url: str,
    notes: str,
) -> None:
    connection.execute(
        """UPDATE passwords
           SET service = ?, username = ?, url = ?, notes = ?,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?""",
        (service, username, url, notes, entry_id),
    )
    connection.commit()


def delete_entry(connection: sqlite3.Connection, entry_id: int) -> None:
    connection.execute("DELETE FROM passwords WHERE id = ?", (entry_id,))
    connection.commit()
