"""Application configuration and filesystem paths."""

import os
from pathlib import Path

APP_NAME = "Python Password Manager"
APP_VERSION = "1.0.0"

DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"

DATA_DIR = Path(os.environ.get("PPM_DATA_DIR", DEFAULT_DATA_DIR))
DB_PATH = Path(os.environ.get("PPM_DB_PATH", DATA_DIR / "vault.db"))

MIN_MASTER_PASSWORD_LENGTH = 12
DEFAULT_PASSWORD_LENGTH = 24
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
