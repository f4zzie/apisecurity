"""Object storage for raw evidence and artifacts, behind one interface (filesystem or S3)."""

from __future__ import annotations

import io
import os
import re
from pathlib import Path
from typing import Protocol

from apisec.config.settings import Settings, get_settings
from apisec.domain.errors import NotFound, ValidationFailed

_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,480}$")


def validate_key(key: str) -> str:
    if not _KEY.match(key) or ".." in key.split("/") or "//" in key or key.endswith("/"):
        raise ValidationFailed("invalid object key")
    return key


class ObjectStore(Protocol):
    def put(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None: ...
    def get(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...
    def exists(self, key: str) -> bool: ...
    def healthy(self) -> bool: ...


class FilesystemStore:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        path = (self.root / validate_key(key)).resolve()
        if not path.is_relative_to(self.root):
            raise ValidationFailed("invalid object key")
        return path

    def put(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)

    def get(self, key: str) -> bytes:
        path = self._path(key)
        if not path.is_file():
            raise NotFound("object not found")
        return path.read_bytes()

    def delete(self, key: str) -> None:
        """Best-effort secure deletion: overwrite, flush, unlink."""
        path = self._path(key)
        if not path.is_file():
            return
        size = path.stat().st_size
        with open(path, "r+b") as fh:
            fh.write(os.urandom(size))
            fh.flush()
            os.fsync(fh.fileno())
        path.unlink()

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def healthy(self) -> bool:
        return self.root.is_dir() and os.access(self.root, os.W_OK)


class S3Store:
    def __init__(self, endpoint: str, access_key: str, secret_key: str, bucket: str, secure: bool) -> None:
        from minio import Minio

        self._client = Minio(endpoint, access_key=access_key, secret_key=secret_key, secure=secure)
        self.bucket = bucket
        self._ensured = False

    def _ensure(self) -> None:
        if not self._ensured:
            if not self._client.bucket_exists(self.bucket):
                self._client.make_bucket(self.bucket)
            self._ensured = True

    def put(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> None:
        self._ensure()
        self._client.put_object(self.bucket, validate_key(key), io.BytesIO(data), len(data), content_type=content_type)

    def get(self, key: str) -> bytes:
        from minio.error import S3Error

        self._ensure()
        try:
            resp = self._client.get_object(self.bucket, validate_key(key))
        except S3Error as exc:
            if exc.code in ("NoSuchKey", "NoSuchObject"):
                raise NotFound("object not found") from exc
            raise
        try:
            return resp.read()
        finally:
            resp.close()
            resp.release_conn()

    def delete(self, key: str) -> None:
        self._ensure()
        self._client.remove_object(self.bucket, validate_key(key))

    def exists(self, key: str) -> bool:
        from minio.error import S3Error

        self._ensure()
        try:
            self._client.stat_object(self.bucket, validate_key(key))
            return True
        except S3Error:
            return False

    def healthy(self) -> bool:
        try:
            self._ensure()
            return True
        except Exception:  # noqa: BLE001 - health probe reports, never raises
            return False


_store: ObjectStore | None = None


def build_store(settings: Settings | None = None) -> ObjectStore:
    s = settings or get_settings()
    if s.object_store == "s3":
        return S3Store(s.s3_endpoint, s.s3_access_key, s.s3_secret_key, s.s3_bucket, s.s3_secure)
    return FilesystemStore(Path(s.data_dir) / "objects")


def get_store() -> ObjectStore:
    global _store
    if _store is None:
        _store = build_store()
    return _store


def set_store(store: ObjectStore | None) -> None:
    global _store
    _store = store
