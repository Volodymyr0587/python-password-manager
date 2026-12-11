import pytest
from cryptography.exceptions import InvalidTag

from password_manager.crypto import (
    create_salt,
    create_verifier,
    decrypt_password,
    derive_material,
    encrypt_password,
    verify_master_password,
)


def test_password_round_trip():
    key, _ = derive_material("correct horse battery staple", create_salt())
    nonce, ciphertext = encrypt_password(key, 42, "S3cret! пароль")
    assert decrypt_password(key, 42, nonce, ciphertext) == "S3cret! пароль"


def test_ciphertext_cannot_be_moved_to_another_record():
    key, _ = derive_material("correct horse battery staple", create_salt())
    nonce, ciphertext = encrypt_password(key, 42, "secret")
    with pytest.raises(InvalidTag):
        decrypt_password(key, 43, nonce, ciphertext)


def test_tampered_ciphertext_is_rejected():
    key, _ = derive_material("correct horse battery staple", create_salt())
    nonce, ciphertext = encrypt_password(key, 42, "secret")
    changed = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
    with pytest.raises(InvalidTag):
        decrypt_password(key, 42, nonce, changed)


def test_master_password_verifier():
    salt = create_salt()
    _, verifier_key = derive_material("correct horse battery staple", salt)
    verifier = create_verifier(verifier_key)
    assert verify_master_password(verifier_key, verifier)
    _, wrong_verifier_key = derive_material("wrong password", salt)
    assert not verify_master_password(wrong_verifier_key, verifier)
