import os
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _get_or_create_master_key() -> bytes:
    """Load Fernet master key from env or an out-of-database key file."""
    env_key = os.environ.get("PHISHGUARD_MASTER_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    key_path = Path(current_app.config["MASTER_KEY_PATH"])
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        return key_path.read_bytes().strip()

    new_key = Fernet.generate_key()
    key_path.write_bytes(new_key)
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return new_key


def encrypt_secret(plaintext: Optional[str]) -> Optional[str]:
    if not plaintext:
        return None
    f = Fernet(_get_or_create_master_key())
    return f.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: Optional[str]) -> Optional[str]:
    if not ciphertext:
        return None
    f = Fernet(_get_or_create_master_key())
    try:
        return f.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return None


def mask_secret(secret: Optional[str]) -> str:
    if not secret:
        return "Not configured"
    if len(secret) <= 8:
        return "••••••••"
    return f"{secret[:4]}••••••••{secret[-4:]}"
