"""Password-based key derivation and authenticated encryption.

The vault key is derived with Argon2id. AES-256-GCM encrypts each stored
password and authenticates it. The nonce must never be reused with the same
key; a fresh random 96-bit nonce is generated for every encryption.
"""

import hashlib
import hmac
import secrets
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # KiB (64 MiB)
ARGON2_PARALLELISM = 2
ARGON2_HASH_LENGTH = 64
SALT_LENGTH = 16
NONCE_LENGTH = 12
KEY_LENGTH = 32
VERIFIER_CONTEXT = b"python-password-manager:v1:master-password-verifier"
AAD_PREFIX = b"python-password-manager:v1:password:"


class InvalidMasterPassword(Exception):
    """Raised when the supplied master password does not unlock the vault."""


def derive_material(master_password: str, salt: bytes) -> tuple[bytes, bytes]:
    """Return independent encryption and verifier keys derived with Argon2id."""
    if not isinstance(master_password, str) or not master_password:
        raise ValueError("Master password cannot be empty.")

    material = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LENGTH,
        type=Type.ID,
    )
    return material[:KEY_LENGTH], material[KEY_LENGTH:]


def create_salt() -> bytes:
    return secrets.token_bytes(SALT_LENGTH)


def create_verifier(verifier_key: bytes) -> bytes:
    """Create a keyed verifier; this is not the master password itself."""
    return hmac.new(verifier_key, VERIFIER_CONTEXT, hashlib.sha256).digest()


def verify_master_password(verifier_key: bytes, expected: bytes) -> bool:
    return hmac.compare_digest(create_verifier(verifier_key), expected)


def encrypt_password(
    encryption_key: bytes, record_id: int, plaintext: str
) -> tuple[bytes, bytes]:
    """Encrypt a password; record ID is authenticated as additional data."""
    nonce = secrets.token_bytes(NONCE_LENGTH)
    aad = AAD_PREFIX + str(record_id).encode("ascii")
    ciphertext = AESGCM(encryption_key).encrypt(
        nonce, plaintext.encode("utf-8"), aad
    )
    return nonce, ciphertext


def decrypt_password(
    encryption_key: bytes, record_id: int, nonce: bytes, ciphertext: bytes
) -> str:
    """Authenticate and decrypt a password for its original record ID."""
    aad = AAD_PREFIX + str(record_id).encode("ascii")
    plaintext = AESGCM(encryption_key).decrypt(nonce, ciphertext, aad)
    return plaintext.decode("utf-8")
