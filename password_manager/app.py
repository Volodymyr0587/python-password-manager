"""Application orchestration and command loop."""

import json
import sqlite3
import sys

from argon2.low_level import Type

from password_manager import __version__, database, services, ui
from password_manager.config import (
    APP_NAME,
    DB_PATH,
    DEFAULT_PASSWORD_LENGTH,
    MAX_PASSWORD_LENGTH,
    MIN_MASTER_PASSWORD_LENGTH,
)
from password_manager.crypto import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    InvalidMasterPassword,
    create_salt,
    create_verifier,
    derive_material,
    verify_master_password,
)


def unlock_vault(connection: sqlite3.Connection) -> bytes:
    metadata = database.get_vault_metadata(connection)
    if metadata is None:
        raise RuntimeError("Vault metadata is missing.")

    salt = metadata["salt"]
    expected_verifier = metadata["verifier"]
    for attempt in range(3):
        master_password = ui.prompt_master_password()
        encryption_key, verifier_key = derive_material(master_password, salt)
        if verify_master_password(verifier_key, expected_verifier):
            return encryption_key
        print(f"Incorrect master password. Attempts remaining: {2 - attempt}")
    raise InvalidMasterPassword("Too many incorrect attempts.")


def create_vault(connection: sqlite3.Connection) -> bytes:
    master_password = ui.prompt_new_master_password(MIN_MASTER_PASSWORD_LENGTH)
    salt = create_salt()
    encryption_key, verifier_key = derive_material(master_password, salt)
    parameters = json.dumps(
        {
            "time_cost": ARGON2_TIME_COST,
            "memory_cost": ARGON2_MEMORY_COST,
            "parallelism": ARGON2_PARALLELISM,
            "hash_length": 64,
            "type": Type.ID.name,
        },
        sort_keys=True,
    )
    database.initialize_schema(connection)
    database.create_vault_metadata(
        connection, salt, create_verifier(verifier_key), parameters
    )
    return encryption_key


def add_entry(connection: sqlite3.Connection, key: bytes) -> None:
    ui.section("Add new password")
    service = ui.prompt_required("Service")
    username = ui.prompt_required("Username / email")
    password = ui.getpass("Password: ")
    if not password:
        print("Password cannot be empty.")
        return
    url = ui.prompt_optional("Website URL")
    notes = ui.prompt_optional("Notes")
    entry_id = services.add_password(
        connection, key, service, username, password, url, notes
    )
    print(f"Entry #{entry_id} added.")


def view_entry(connection: sqlite3.Connection, key: bytes) -> None:
    ui.section("View password")
    try:
        entry_id = int(input("Entry ID: "))
    except ValueError:
        print("Enter a valid numeric ID.")
        return
    entry = services.reveal_password(connection, key, entry_id)
    if entry is None:
        print("Entry not found.")
        return
    for label, field in (
        ("Service", "service"),
        ("Username", "username"),
        ("Password", "password"),
        ("URL", "url"),
        ("Notes", "notes"),
        ("Created", "created_at"),
        ("Updated", "updated_at"),
    ):
        print(f"{label:<10}: {entry[field]}")


def update_entry(connection: sqlite3.Connection, key: bytes) -> None:
    ui.section("Update password")
    try:
        entry_id = int(input("Entry ID: "))
    except ValueError:
        print("Enter a valid numeric ID.")
        return
    current = database.get_entry(connection, entry_id)
    if current is None:
        print("Entry not found.")
        return

    print("Leave a field empty to keep its current value.")
    service = ui.prompt_optional("Service", current["service"])
    username = ui.prompt_optional("Username", current["username"])
    new_password = ui.getpass("New password (empty = unchanged): ")
    url = ui.prompt_optional("URL", current["url"])
    notes = ui.prompt_optional("Notes", current["notes"])

    updated = services.update_password(
        connection,
        key,
        entry_id,
        service=service,
        username=username,
        password=new_password or None,
        url=url,
        notes=notes,
    )
    print("Entry updated." if updated else "Entry not found.")


def delete_entry(connection: sqlite3.Connection) -> None:
    ui.section("Delete password")
    try:
        entry_id = int(input("Entry ID: "))
    except ValueError:
        print("Enter a valid numeric ID.")
        return
    entry = database.get_entry(connection, entry_id)
    if entry is None:
        print("Entry not found.")
        return
    if ui.confirm(f"Delete entry for {entry['service']}?"):
        database.delete_entry(connection, entry_id)
        print("Entry deleted.")
    else:
        print("Deletion cancelled.")


def generate_entry() -> None:
    ui.section("Generate password")
    raw_length = input(f"Length (12-{MAX_PASSWORD_LENGTH}, default {DEFAULT_PASSWORD_LENGTH}): ")
    try:
        length = int(raw_length) if raw_length else DEFAULT_PASSWORD_LENGTH
        password = services.generate_password(length)
    except ValueError as error:
        print(error)
        return
    print(f"\nGenerated password:\n{password}")
    print("Copy it now. It is not saved automatically.")


def run_menu(connection: sqlite3.Connection, key: bytes) -> None:
    actions = {
        "1": lambda: add_entry(connection, key),
        "2": lambda: ui.print_entries(database.list_entries(connection)),
        "3": lambda: ui.print_entries(
            database.search_entries(connection, input("Search: ").strip())
        ),
        "4": lambda: view_entry(connection, key),
        "5": lambda: update_entry(connection, key),
        "6": lambda: delete_entry(connection),
        "7": generate_entry,
    }

    while True:
        ui.show_header(__version__)
        ui.show_menu()
        choice = input("Select an option: ").strip()
        if choice == "0":
            print("Vault locked. Goodbye!")
            return
        action = actions.get(choice)
        if action is None:
            print("Invalid option. Choose 0-7.")
        else:
            try:
                action()
            except (ValueError, sqlite3.Error) as error:
                print(f"Operation failed: {error}")
            except Exception as error:
                # In particular, do not print decrypted data on an error.
                print(f"Operation failed ({type(error).__name__}).")
        ui.pause()


def main() -> int:
    connection = None
    try:
        connection = database.connect(DB_PATH)
        if database.vault_exists(DB_PATH):
            key = unlock_vault(connection)
        else:
            ui.section(f"Welcome to {APP_NAME}")
            print(f"Creating vault: {DB_PATH}")
            key = create_vault(connection)
        run_menu(connection, key)
        return 0
    except (KeyboardInterrupt, EOFError):
        print("\nVault locked.")
        return 130
    except InvalidMasterPassword as error:
        print(f"\n{error}", file=sys.stderr)
        return 1
    except Exception as error:
        print(f"\nUnable to start application: {error}", file=sys.stderr)
        return 1
    finally:
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
