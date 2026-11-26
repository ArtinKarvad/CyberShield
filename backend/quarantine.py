"""Per-user DPAPI-protected quarantine for confirmed file actions."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import uuid
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path


MAX_FILE_BYTES = 256 * 1024 * 1024
CRYPTPROTECT_UI_FORBIDDEN = 0x1


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


class QuarantineError(RuntimeError):
    pass


class QuarantineStore:
    def __init__(self):
        if os.name != "nt":
            raise QuarantineError("Encrypted quarantine requires Windows DPAPI.")
        root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        self.root = root / "CyberShield" / "Quarantine"
        self.root.mkdir(parents=True, exist_ok=True)
        self.crypt32 = ctypes.WinDLL("Crypt32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("Kernel32", use_last_error=True)
        self.crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
            wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
        ]
        self.crypt32.CryptProtectData.restype = wintypes.BOOL
        self.crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(DATA_BLOB),
            wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
        ]
        self.crypt32.CryptUnprotectData.restype = wintypes.BOOL
        self.kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        self.kernel32.LocalFree.restype = wintypes.HLOCAL

    @staticmethod
    def _blob(data: bytes):
        buffer = ctypes.create_string_buffer(data, len(data))
        blob = DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
        return blob, buffer

    def _protect(self, data: bytes) -> bytes:
        source, keepalive = self._blob(data)
        destination = DATA_BLOB()
        description = "CyberShield encrypted quarantine"
        ok = self.crypt32.CryptProtectData(
            ctypes.byref(source), description, None, None, None,
            CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(destination),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(destination.pbData, destination.cbData)
        finally:
            self.kernel32.LocalFree(destination.pbData)

    def _unprotect(self, data: bytes) -> bytes:
        source, keepalive = self._blob(data)
        destination = DATA_BLOB()
        description = wintypes.LPWSTR()
        ok = self.crypt32.CryptUnprotectData(
            ctypes.byref(source), ctypes.byref(description), None, None, None,
            CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(destination),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(destination.pbData, destination.cbData)
        finally:
            self.kernel32.LocalFree(destination.pbData)
            if description:
                self.kernel32.LocalFree(description)

    def quarantine_file(self, path: str, metadata: dict | None = None) -> dict:
        requested = Path(path).expanduser()
        if requested.is_symlink():
            raise QuarantineError("Symbolic links cannot be quarantined.")
        source = requested.resolve(strict=True)
        if not source.is_file():
            raise QuarantineError("Only regular files can be quarantined.")
        source_stat = source.stat()
        size = source_stat.st_size
        if size > MAX_FILE_BYTES:
            raise QuarantineError("Files larger than 256 MiB must be handled in Windows Security.")
        payload = source.read_bytes()
        after_read = source.stat()
        identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        if identity(source_stat) != identity(after_read) or len(payload) != source_stat.st_size:
            raise QuarantineError("The file changed while it was being prepared; it was left in place.")
        digest = hashlib.sha256(payload).hexdigest()
        protected = self._protect(payload)
        item_id = uuid.uuid4().hex
        encrypted_path = self.root / f"{item_id}.csq"
        manifest_path = self.root / f"{item_id}.json"
        manifest = {
            "id": item_id,
            "original_path": str(source),
            "sha256": digest,
            "size_bytes": size,
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
            "metadata": metadata or {},
        }
        try:
            with encrypted_path.open("xb") as handle:
                handle.write(protected)
                handle.flush()
                os.fsync(handle.fileno())
            with manifest_path.open("x", encoding="utf-8") as handle:
                json.dump(manifest, handle, ensure_ascii=False)
                handle.flush()
                os.fsync(handle.fileno())
            if identity(source_stat) != identity(source.stat()):
                raise QuarantineError("The file changed before quarantine completed; it was left in place.")
            source.unlink()
        except Exception:
            encrypted_path.unlink(missing_ok=True)
            manifest_path.unlink(missing_ok=True)
            raise
        return {key: manifest[key] for key in ("id", "original_path", "sha256", "size_bytes", "quarantined_at")}

    def list_items(self) -> list[dict]:
        items = []
        for path in self.root.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                items.append({key: data.get(key) for key in ("id", "original_path", "sha256", "size_bytes", "quarantined_at")})
            except (OSError, ValueError):
                continue
        return sorted(items, key=lambda item: item.get("quarantined_at") or "", reverse=True)

    def restore(self, item_id: str) -> dict:
        if not item_id or any(char not in "0123456789abcdef" for char in item_id.lower()):
            raise QuarantineError("Invalid quarantine item ID.")
        encrypted_path = self.root / f"{item_id}.csq"
        manifest_path = self.root / f"{item_id}.json"
        if not encrypted_path.is_file() or not manifest_path.is_file():
            raise FileNotFoundError("Quarantine item was not found.")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        destination = Path(manifest["original_path"])
        if destination.exists():
            raise QuarantineError("The original path already contains a file. Move it before restoring.")
        if not destination.parent.is_dir():
            raise QuarantineError("The original folder no longer exists.")
        payload = self._unprotect(encrypted_path.read_bytes())
        if hashlib.sha256(payload).hexdigest() != manifest.get("sha256"):
            raise QuarantineError("Quarantine integrity check failed; the file was not restored.")
        temporary = destination.with_name(f".{destination.name}.{item_id}.restore")
        try:
            with temporary.open("xb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            # Windows os.rename refuses to replace an existing destination.
            # That protects a newly-created user file from being overwritten.
            os.rename(temporary, destination)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        encrypted_path.unlink()
        manifest_path.unlink()
        return {"id": item_id, "restored_path": str(destination), "sha256": manifest["sha256"]}
