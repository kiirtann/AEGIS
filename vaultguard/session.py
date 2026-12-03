"""Hardened session manager with auto-lock timeout, rate limiting, and clipboard hygiene."""

from __future__ import annotations

import math
import threading
import time
from pathlib import Path
from typing import Optional

from .clipboard import clear_copied_secret_now
from .config import VaultConfig
from .models import CredentialEntry, MaskedEntryView, ServiceMetadata
from .storage import AuthenticationError, VaultError, VaultStorage

DEFAULT_LOCK_TIMEOUT_SECONDS = 120
MAX_FREE_FAILED_ATTEMPTS = 3
MAX_LOCKOUT_SECONDS = 60


class SessionLockedError(VaultError):
    """Raised when an operation requires an unlocked session."""


class RateLimitError(AuthenticationError):
    """Raised when too many failed master password attempts trigger backoff."""

    def __init__(self, wait_seconds: int) -> None:
        self.wait_seconds = wait_seconds
        super().__init__(
            f"Too many failed unlock attempts. Please wait {wait_seconds}s before trying again."
        )


class VaultSession:
    """Manages an in-memory unlocked session with idle auto-lock and brute-force rate limiting."""

    def __init__(
        self,
        storage: Optional[VaultStorage] = None,
        timeout_seconds: Optional[int] = None,
    ) -> None:
        self.storage = storage or VaultStorage()
        self.config = VaultConfig.load(self.storage.data_dir)
        effective_timeout = (
            timeout_seconds if timeout_seconds is not None else self.config.auto_lock_seconds
        )
        self.timeout_seconds = max(10, int(effective_timeout))
        self._lock = threading.RLock()
        self._master_password: Optional[str] = None
        self._last_activity: float = 0.0
        self._failed_attempts: int = 0
        self._lockout_until: float = 0.0

    def is_initialized(self) -> bool:
        return self.storage.is_initialized()

    def set_timeout(self, seconds: int) -> None:
        with self._lock:
            self.timeout_seconds = max(10, min(3600, int(seconds)))
            self.config.auto_lock_seconds = self.timeout_seconds
            self.config.save(self.storage.data_dir)

    def initialize(self, master_password: str) -> None:
        with self._lock:
            self.storage.initialize(master_password)
            self._master_password = master_password
            self._last_activity = time.monotonic()
            self._failed_attempts = 0
            self._lockout_until = 0.0

    def unlock(self, master_password: str) -> None:
        with self._lock:
            now = time.monotonic()
            if now < self._lockout_until:
                wait_sec = max(1, int(math.ceil(self._lockout_until - now)))
                raise RateLimitError(wait_sec)

            if not self.storage.verify_master(master_password):
                self._failed_attempts += 1
                threshold = max(2, int(self.config.max_failed_attempts))
                if self._failed_attempts >= threshold:
                    exponent = self._failed_attempts - threshold
                    cooldown = min(MAX_LOCKOUT_SECONDS, 2 * (2**exponent))
                    self._lockout_until = time.monotonic() + cooldown
                    raise RateLimitError(cooldown)
                raise AuthenticationError("Invalid master password.")

            self._failed_attempts = 0
            self._lockout_until = 0.0
            self._master_password = master_password
            self._last_activity = time.monotonic()

    def lock(self) -> None:
        with self._lock:
            self._master_password = None
            self._last_activity = 0.0
            should_clear = self.config.clear_clipboard_on_lock
        if should_clear:
            clear_copied_secret_now()

    def _check_expiry_locked(self) -> None:
        if self._master_password is None:
            return
        if time.monotonic() - self._last_activity >= self.timeout_seconds:
            self._master_password = None
            self._last_activity = 0.0
            if self.config.clear_clipboard_on_lock:
                clear_copied_secret_now()

    def is_unlocked(self) -> bool:
        with self._lock:
            self._check_expiry_locked()
            return self._master_password is not None

    def remaining_seconds(self) -> int:
        with self._lock:
            self._check_expiry_locked()
            if self._master_password is None:
                return 0
            elapsed = time.monotonic() - self._last_activity
            return max(0, int(self.timeout_seconds - elapsed))

    def _require_unlocked_secret(self) -> str:
        with self._lock:
            self._check_expiry_locked()
            if self._master_password is None:
                raise SessionLockedError("Vault is locked. Enter your master password to unlock.")
            self._last_activity = time.monotonic()
            return self._master_password

    # --- Safe locked-friendly metadata methods ---

    def list_services(self) -> list[ServiceMetadata]:
        return self.storage.list_services()

    def find_services_for_domain(self, url_or_domain: str) -> list[ServiceMetadata]:
        return self.storage.find_services_for_domain(url_or_domain)

    def find_service(self, query: str) -> Optional[ServiceMetadata]:
        return self.storage.find_service(query)

    def get_masked_views(self, service_id: Optional[str] = None) -> list[MaskedEntryView]:
        """Always returns random-length asterisks without touching encrypted secrets."""
        return self.storage.get_masked_views(service_id=service_id)

    # --- Unlocked secret operations ---

    def add_credential(
        self,
        *,
        service_name: str,
        username: str,
        password: str,
        category: str = "web",
        domains: Optional[list[str]] = None,
        label: str = "",
        notes: str = "",
        url: str = "",
    ) -> tuple[ServiceMetadata, CredentialEntry]:
        secret = self._require_unlocked_secret()
        return self.storage.add_credential(
            secret,
            service_name=service_name,
            username=username,
            password=password,
            category=category,
            domains=domains,
            label=label,
            notes=notes,
            url=url,
        )

    def update_credential(
        self,
        service_id: str,
        entry_id: str,
        *,
        username: Optional[str] = None,
        password: Optional[str] = None,
        label: Optional[str] = None,
        notes: Optional[str] = None,
        url: Optional[str] = None,
        domains: Optional[list[str]] = None,
    ) -> tuple[ServiceMetadata, CredentialEntry]:
        secret = self._require_unlocked_secret()
        return self.storage.update_credential(
            secret,
            service_id,
            entry_id,
            username=username,
            password=password,
            label=label,
            notes=notes,
            url=url,
            domains=domains,
        )

    def add_credential_sealed(
        self,
        *,
        service_name: str,
        username: str,
        password: str,
        category: str = "web",
        domains: Optional[list[str]] = None,
        label: str = "",
        notes: str = "",
        url: str = "",
    ) -> tuple[ServiceMetadata, CredentialEntry]:
        """Store a new credential while locked using X25519 public-key sealing."""
        return self.storage.add_credential_sealed(
            service_name=service_name,
            username=username,
            password=password,
            category=category,
            domains=domains,
            label=label,
            notes=notes,
            url=url,
        )

    def get_service_entries(self, service_id: str) -> list[CredentialEntry]:
        secret = self._require_unlocked_secret()
        return self.storage.get_service_entries(secret, service_id)

    def delete_entry(self, service_id: str, entry_id: str) -> bool:
        secret = self._require_unlocked_secret()
        return self.storage.delete_entry(secret, service_id, entry_id)

    def delete_service(self, service_id: str) -> bool:
        secret = self._require_unlocked_secret()
        return self.storage.delete_service(secret, service_id)

    def change_master_password(self, old_master_password: str, new_master_password: str) -> int:
        with self._lock:
            count = self.storage.change_master_password(old_master_password, new_master_password)
            self._master_password = new_master_password
            self._last_activity = time.monotonic()
            return count

    def export_encrypted_backup(self, output_path: Path) -> int:
        secret = self._require_unlocked_secret()
        return self.storage.export_encrypted_backup(secret, output_path)

    def import_encrypted_backup(
        self,
        backup_path: Path,
        backup_master_password: str,
    ) -> tuple[int, int]:
        current = self._require_unlocked_secret() if self.is_initialized() else None
        return self.storage.import_encrypted_backup(
            backup_path,
            backup_master_password,
            current_master_password=current,
        )
