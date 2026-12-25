"""Secrets at rest: Fernet (AES-128-CBC + HMAC-SHA256) for credentials and evidence; scrypt for passwords."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from apisec.config.settings import get_settings
from apisec.domain.errors import ApisecError, ValidationFailed


class CryptoError(ApisecError):
    code = "crypto_error"


def _load_key() -> bytes:
    s = get_settings()
    if s.secret_key:
        return s.secret_key.encode()
    if s.env == "production":
        raise CryptoError("APISEC_SECRET_KEY must be set in production")
    path = Path(s.data_dir) / "secret.key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(Fernet.generate_key())
    return path.read_bytes().strip()


def _fernet() -> Fernet:
    try:
        return Fernet(_load_key())
    except (ValueError, TypeError) as exc:
        raise CryptoError("APISEC_SECRET_KEY is not a valid Fernet key (see `apisec admin gen-key`)") from exc


def encrypt(data: bytes | str) -> str:
    return _fernet().encrypt(data.encode() if isinstance(data, str) else data).decode()


def decrypt(token: str | bytes) -> bytes:
    try:
        return _fernet().decrypt(token.encode() if isinstance(token, str) else token)
    except InvalidToken as exc:
        raise CryptoError("stored secret cannot be decrypted with the current key") from exc


def check_env_name(name: str) -> str:
    """Refuse references to APIsec's own settings (encryption key, database URL...).

    An env: reference is sent to whatever host it is configured for, by people who may administer one
    project and not the installation, so it must never be able to name the installation's secrets.
    """
    if name.upper().startswith("APISEC_"):
        raise ValidationFailed("credential references cannot name APIsec's own APISEC_* variables")
    return name


def resolve_secret(secret_ref: str, encrypted_secret: str) -> str:
    """Turn a stored credential reference into the credential, in memory only."""
    if secret_ref.startswith("env:"):
        value = os.environ.get(check_env_name(secret_ref[4:]), "")
        if not value:
            raise ValidationFailed(f"environment variable {secret_ref[4:]} is not set")
        return value
    if secret_ref == "stored" and encrypted_secret:
        return decrypt(encrypted_secret).decode()
    raise ValidationFailed("credential has neither an env: reference nor a stored secret")


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValidationFailed("password must be at least 12 characters")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, dk_b64 = stored.split("$")
        salt, expected = base64.b64decode(salt_b64), base64.b64decode(dk_b64)
    except ValueError:
        return False
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(dk, expected)


def new_token() -> tuple[str, str]:
    """Return (plaintext token shown once, sha256 stored)."""
    token = "apisec_" + secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
