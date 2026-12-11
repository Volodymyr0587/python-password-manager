import sqlite3

import pytest

from password_manager import database, services
from password_manager.crypto import create_salt, create_verifier, derive_material


@pytest.fixture
def vault(tmp_path):
    connection = database.connect(tmp_path / "test.db")
    database.initialize_schema(connection)
    salt = create_salt()
    key, verifier_key = derive_material("correct horse battery staple", salt)
    database.create_vault_metadata(connection, salt, create_verifier(verifier_key), "{}")
    yield connection, key
    connection.close()


def test_crud_password_entry(vault):
    connection, key = vault
    entry_id = services.add_password(
        connection, key, "GitHub", "user@example.com", "secret-value",
        "https://github.com", "work account"
    )
    entry = services.reveal_password(connection, key, entry_id)
    assert entry["password"] == "secret-value"
    assert entry["service"] == "GitHub"

    assert services.update_password(
        connection, key, entry_id,
        service="GitHub updated",
        username="new@example.com",
        password="new-secret",
        url="https://github.com",
        notes="updated",
    )
    updated = services.reveal_password(connection, key, entry_id)
    assert updated["password"] == "new-secret"
    assert updated["service"] == "GitHub updated"

    database.delete_entry(connection, entry_id)
    assert services.reveal_password(connection, key, entry_id) is None


def test_password_generator_policy():
    password = services.generate_password(32)
    assert len(password) == 32
    assert any(char.islower() for char in password)
    assert any(char.isupper() for char in password)
    assert any(char.isdigit() for char in password)
    assert any(char in "!@#$%^&*()-_=+" for char in password)


def test_password_generator_rejects_short_length():
    with pytest.raises(ValueError):
        services.generate_password(8)
