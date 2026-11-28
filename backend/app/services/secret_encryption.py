"""Encrypt and decrypt secrets used by external integrations."""

import os

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

load_dotenv()

def _get_cipher() -> Fernet:
    """Load the integration encryption key when needed."""

    key = os.getenv("INTEGRATION_ENCRYPTION_KEY")

    if not key:
        raise RuntimeError(
            "INTEGRATION_ENCRYPTION_KEY is not configured."
        )

    try:
        return Fernet(key.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise RuntimeError(
            "INTEGRATION_ENCRYPTION_KEY is invalid."
        ) from exc

def encrypt_secret(secret: str) -> str:
    """Encrypt an external integration secret."""

    if not secret:
        raise ValueError("Secret cannot be empty.")

    return _get_cipher().encrypt(
        secret.encode("utf-8")
    ).decode("utf-8")

def decrypt_secret(encrypted_secret: str) -> str:
    """Decrypt an external integration secret."""

    try:
        return _get_cipher().decrypt(
            encrypted_secret.encode("utf-8")
        ).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError(
            "Unable to decrypt integration secret."
        ) from exc