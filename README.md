# Python Password Manager

A local terminal password manager written in Python. It stores credentials in SQLite and encrypts each password with AES-256-GCM. The encryption key is derived from a master password using Argon2id.

> **Security status:** educational/personal project. It has not undergone an independent security audit and should not yet replace an established, audited password manager for critical credentials.

## Features

- Create, list, search, view, update, and delete password entries.
- SQLite storage using Python's standard library.
- AES-256-GCM authenticated encryption for each stored password.
- Argon2id key derivation from a master password.
- Password generator using Python's `secrets` module.
- Master password is never stored directly.
- Modular structure and automated tests.

## Requirements

- Python 3.12+
- `pip`
- Dependencies in `requirements.txt`

No SQLCipher, external database server, or OpenSSL command-line utility is required.

## Installation

```bash
git clone https://github.com/Volodymyr0587/python-password-manager.git
cd python-password-manager

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run

```bash
python password_manager.py
```

On first launch, create a master password of at least 12 characters. On later launches, enter it to unlock the vault. The master password is read with `getpass`, so it is not echoed to the terminal.

## Menu

```text
1. Add new password
2. Show all passwords
3. Search password
4. View password
5. Update password
6. Delete password
7. Generate password
0. Lock and exit
```

The list and search views do not reveal passwords. Use **View password** to reveal an individual entry.

## Storage location

By default, the SQLite database is stored in the `data/` directory in the project root:

```text
python-password-manager/
└── data/
    └── vault.db
```

The application uses the following environment variables to customize the storage location:

**Override the data directory:**

```bash
PPM_DATA_DIR="$HOME/my-vault" python password_manager.py
```

The database will be stored at:

```text
$HOME/my-vault/vault.db
```

**Specify a custom database file:**

```bash
PPM_DB_PATH="$HOME/my-vault/custom.db" python password_manager.py
```

`PPM_DB_PATH` takes precedence over `PPM_DATA_DIR` when determining the database file location.

The `data/` directory is excluded from Git to prevent accidentally committing the database containing sensitive information.

The application attempts to set the data directory permissions to `700` and database file permissions to `600` on POSIX systems. Keep the encrypted database backed up; losing the master password means the vault cannot be unlocked.

## Cryptography design

- **KDF:** Argon2id, configured with 64 MiB memory, 3 iterations, and parallelism 2.
- **Key material:** Argon2id derives 64 bytes; the first 32 bytes are used as the AES key and the second 32 bytes as a separate verifier key.
- **Encryption:** AES-256-GCM with a fresh random 96-bit nonce for every password encryption.
- **Authentication:** GCM authenticates ciphertext and associated data. The record ID is included as associated data, so ciphertext cannot simply be moved to another record.
- **Salt:** unique random 128-bit salt per vault.
- **Master password verifier:** HMAC-SHA256 using the separate derived verifier key. The master password itself is not stored.

The salt, nonce, ciphertext, and verifier are stored in SQLite. They are not secret, but are required for key derivation, decryption, and verification. Passwords are encrypted individually; service names, usernames, URLs, notes, and timestamps remain visible in the SQLite file.

## Security limitations

- This is not a security-audited product. Use an established audited password manager for high-value credentials until this project has undergone review.
- The master password is not recoverable. Keep a secure backup of the encrypted database.
- Python cannot guarantee secure erasure of immutable strings or bytes from process memory. The derived key and decrypted passwords may remain in memory until reclaimed by the runtime.
- Revealed passwords appear in terminal output and may remain in terminal scrollback or screen recordings.
- Database metadata other than password values is not encrypted.
- SQLite journaling is configured to `DELETE`, and `secure_delete` is enabled, but neither is a guarantee of forensic erasure on SSDs, copy-on-write filesystems, snapshots, or backups.
- The current implementation does not include automatic locking after inactivity, clipboard integration, encrypted export/import, or a recovery mechanism.
- Back up the database only while the application is closed, or use SQLite's online backup API in a future version.

## Tests

Install development dependencies:

```bash
python -m pip install -r requirements-dev.txt
```

Run tests:

```bash
pytest -v
```

The tests cover encryption/decryption, ciphertext tampering, record binding, master-password verification, CRUD operations, and password generation.

## Project structure

```text
python-password-manager/
├── password_manager.py
├── password_manager/
│   ├── __init__.py
│   ├── app.py
│   ├── config.py
│   ├── crypto.py
│   ├── database.py
│   ├── services.py
│   └── ui.py
├── tests/
│   ├── test_crypto.py
│   └── test_services.py
├── requirements.txt
├── requirements-dev.txt
├── pyproject.toml
├── README.md
├── CHANGELOG.md
├── LICENSE
└── .gitignore
```

## License

MIT. See [LICENSE](LICENSE).
