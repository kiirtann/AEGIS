"""Per-service isolated encrypted vault storage on Linux."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .crypto import (
    CryptoError,
    create_master_verifier,
    create_sealed_keypair,
    decrypt_sealed_private_key,
    decrypt_service_blob,
    encrypt_service_blob,
    random_asterisk_mask,
    seal_service_entry,
    unseal_service_entry,
    verify_master_password,
)
from .models import CredentialEntry, MaskedEntryView, ServiceMetadata, utc_now_iso


class VaultError(Exception):
    """Base error for vault storage operations."""


class VaultNotInitializedError(VaultError):
    """Raised when the vault has not been initialized with a master password."""


class AuthenticationError(VaultError):
    """Raised when the master password is incorrect."""


class ServiceNotFoundError(VaultError):
    """Raised when a requested service vault does not exist."""


def default_data_dir() -> Path:
    """Return the XDG-compliant data directory on Linux."""
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg) if xdg else Path.home() / ".local" / "share"
    return base / "vaultguard"


def normalize_domain(raw: str) -> str:
    """Extract and normalize a hostname from a URL or domain string."""
    raw = raw.strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        # Handle host:port or host/path
        host = raw.split("/", 1)[0].split(":", 1)[0]
    if host.startswith("www."):
        host = host[4:]
    return host


def make_service_id(name: str, category: str = "web") -> str:
    """Generate a deterministic, filesystem-safe service identifier."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-") or "service"
    digest = hashlib.sha256(f"{category}:{name.strip().lower()}".encode("utf-8")).hexdigest()[:8]
    return f"{slug[:32]}_{digest}"


def _secure_write_json(path: Path, payload: dict) -> None:
    """Atomically write JSON with restrictive 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, path)
    os.chmod(path, 0o600)


class VaultStorage:
    """Manages the master verifier, service index, and per-service encrypted vault files."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.data_dir = Path(data_dir) if data_dir else default_data_dir()
        self.vaults_dir = self.data_dir / "vaults"
        self.master_file = self.data_dir / "master.json"
        self.index_file = self.data_dir / "index.json"

    def is_initialized(self) -> bool:
        return self.master_file.is_file()

    def initialize(self, master_password: str) -> None:
        """Initialize VaultGuard with a new master password."""
        if self.is_initialized():
            raise VaultError("VaultGuard is already initialized.")
        if len(master_password) < 8:
            raise VaultError("Master password must be at least 8 characters long.")
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.vaults_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.data_dir, 0o700)
        os.chmod(self.vaults_dir, 0o700)

        verifier = create_master_verifier(master_password)
        _secure_write_json(self.master_file, verifier)
        _secure_write_json(self.index_file, {"version": 1, "services": {}})

    def verify_master(self, master_password: str) -> bool:
        if not self.is_initialized():
            raise VaultNotInitializedError("VaultGuard is not initialized.")
        record = json.loads(self.master_file.read_text(encoding="utf-8"))
        ok = verify_master_password(master_password, record)
        # Auto-upgrade older vaults to include an X25519 keypair for passwordless saving
        if ok and "sealed_public_key" not in record:
            record.update(create_sealed_keypair(master_password))
            _secure_write_json(self.master_file, record)
        return ok

    def has_sealed_public_key(self) -> bool:
        if not self.is_initialized():
            return False
        record = json.loads(self.master_file.read_text(encoding="utf-8"))
        return bool(record.get("sealed_public_key"))

    def _get_sealed_public_key(self) -> Optional[str]:
        if not self.is_initialized():
            return None
        record = json.loads(self.master_file.read_text(encoding="utf-8"))
        return record.get("sealed_public_key")

    def _require_master(self, master_password: str) -> None:
        if not self.verify_master(master_password):
            raise AuthenticationError("Invalid master password.")

    def _load_index(self) -> dict[str, ServiceMetadata]:
        if not self.is_initialized():
            raise VaultNotInitializedError("VaultGuard is not initialized.")
        if not self.index_file.is_file():
            return {}
        raw = json.loads(self.index_file.read_text(encoding="utf-8"))
        return {
            sid: ServiceMetadata.from_dict(meta)
            for sid, meta in raw.get("services", {}).items()
        }

    def _save_index(self, services: dict[str, ServiceMetadata]) -> None:
        payload = {
            "version": 1,
            "services": {sid: meta.to_dict() for sid, meta in services.items()},
        }
        _secure_write_json(self.index_file, payload)

    def _service_vault_path(self, meta: ServiceMetadata) -> Path:
        return self.vaults_dir / meta.vault_file

    def list_services(self) -> list[ServiceMetadata]:
        """List all registered services (no secrets decrypted)."""
        services = self._load_index()
        return sorted(services.values(), key=lambda s: s.name.lower())

    def get_masked_views(self, service_id: Optional[str] = None) -> list[MaskedEntryView]:
        """Return locked views with random-length asterisks (never decrypts passwords)."""
        services = self._load_index()
        targets = [services[service_id]] if service_id and service_id in services else list(services.values())
        views: list[MaskedEntryView] = []
        for svc in sorted(targets, key=lambda s: s.name.lower()):
            for summary in svc.entry_summaries:
                views.append(
                    MaskedEntryView(
                        service_id=svc.service_id,
                        service_name=svc.name,
                        entry_id=summary["entry_id"],
                        username=summary["username"],
                        label=summary.get("label", ""),
                        masked_password=random_asterisk_mask(),
                        url=svc.domains[0] if svc.domains else None,
                    )
                )
        return views

    def find_services_for_domain(self, url_or_domain: str) -> list[ServiceMetadata]:
        """Find services whose registered domains match the given URL or hostname."""
        host = normalize_domain(url_or_domain)
        if not host:
            return []
        matches: list[ServiceMetadata] = []
        for svc in self.list_services():
            for dom in svc.domains:
                norm_dom = normalize_domain(dom)
                if not norm_dom:
                    continue
                if host == norm_dom or host.endswith("." + norm_dom):
                    matches.append(svc)
                    break
        return matches

    def find_service(self, query: str) -> Optional[ServiceMetadata]:
        """Find a service by exact service_id, case-insensitive name, or matching domain."""
        services = self._load_index()
        if query in services:
            return services[query]
        q_lower = query.strip().lower()
        for svc in services.values():
            if svc.name.lower() == q_lower:
                return svc
        domain_matches = self.find_services_for_domain(query)
        return domain_matches[0] if domain_matches else None

    def _read_service_entries(self, meta: ServiceMetadata, master_password: str) -> list[CredentialEntry]:
        path = self._service_vault_path(meta)
        if not path.is_file():
            return []
        blob = json.loads(path.read_text(encoding="utf-8"))
        entries: list[CredentialEntry] = []

        if "ciphertext" in blob:
            try:
                raw_bytes = decrypt_service_blob(blob, master_password, meta.service_id)
            except CryptoError as exc:
                raise AuthenticationError(str(exc)) from exc
            data = json.loads(raw_bytes.decode("utf-8"))
            entries.extend(CredentialEntry.from_dict(item) for item in data.get("entries", []))

        sealed_list = blob.get("sealed_entries", [])
        if sealed_list:
            master_record = json.loads(self.master_file.read_text(encoding="utf-8"))
            try:
                priv_key = decrypt_sealed_private_key(master_record, master_password)
                for s_blob in sealed_list:
                    raw = unseal_service_entry(s_blob, priv_key, meta.service_id)
                    entries.append(CredentialEntry.from_dict(json.loads(raw.decode("utf-8"))))
            except CryptoError as exc:
                raise AuthenticationError(str(exc)) from exc

        return entries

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
        """Encrypt & store a new credential using ONLY the X25519 public key (no master password needed)."""
        if not self.is_initialized():
            raise VaultNotInitializedError("AEGIS is not initialized.")
        pub_key = self._get_sealed_public_key()
        if not pub_key:
            raise AuthenticationError(
                "Unlock AEGIS once with your Master Password to enable passwordless saving."
            )

        service_name = service_name.strip()
        if not service_name:
            raise VaultError("Service or application name cannot be empty.")
        if not username.strip():
            raise VaultError("Username cannot be empty.")
        if not password:
            raise VaultError("Password cannot be empty.")

        services = self._load_index()
        existing = self.find_service(service_name)

        norm_domains = sorted({normalize_domain(d) for d in (domains or []) if normalize_domain(d)})
        if url:
            u_dom = normalize_domain(url)
            if u_dom and u_dom not in norm_domains:
                norm_domains.append(u_dom)
                norm_domains.sort()

        if existing:
            meta = services[existing.service_id]
            meta.domains = sorted(set(meta.domains) | set(norm_domains))
            meta.updated_at = utc_now_iso()
        else:
            service_id = make_service_id(service_name, category)
            vault_file = f"{service_id}.vgvault"
            meta = ServiceMetadata(
                service_id=service_id,
                name=service_name,
                vault_file=vault_file,
                category=category,
                domains=norm_domains,
            )

        entry = CredentialEntry(
            username=username.strip(),
            password=password,
            label=label.strip(),
            notes=notes.strip(),
            url=url.strip(),
        )
        sealed_blob = seal_service_entry(
            json.dumps(entry.to_dict(), separators=(",", ":")).encode("utf-8"),
            pub_key,
            meta.service_id,
        )

        vault_path = self._service_vault_path(meta)
        if vault_path.is_file():
            existing_blob = json.loads(vault_path.read_text(encoding="utf-8"))
        else:
            existing_blob = {"version": 1, "service_id": meta.service_id}
        existing_blob.setdefault("sealed_entries", []).append(sealed_blob)
        _secure_write_json(vault_path, existing_blob)

        meta.entry_summaries.append(
            {"entry_id": entry.entry_id, "username": entry.username, "label": entry.label}
        )
        services[meta.service_id] = meta
        self._save_index(services)
        return meta, entry

    def _write_service_entries(
        self,
        meta: ServiceMetadata,
        entries: list[CredentialEntry],
        master_password: str,
    ) -> None:
        payload = json.dumps(
            {"service_id": meta.service_id, "entries": [e.to_dict() for e in entries]},
            separators=(",", ":"),
        ).encode("utf-8")
        blob = encrypt_service_blob(payload, master_password, meta.service_id)
        _secure_write_json(self._service_vault_path(meta), blob)

    def add_credential(
        self,
        master_password: str,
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
        """Store a credential inside its own per-service isolated vault file."""
        self._require_master(master_password)
        service_name = service_name.strip()
        if not service_name:
            raise VaultError("Service or application name cannot be empty.")
        if not username.strip():
            raise VaultError("Username cannot be empty.")
        if not password:
            raise VaultError("Password cannot be empty.")

        services = self._load_index()
        existing = self.find_service(service_name)

        norm_domains = sorted({normalize_domain(d) for d in (domains or []) if normalize_domain(d)})
        if url:
            u_dom = normalize_domain(url)
            if u_dom and u_dom not in norm_domains:
                norm_domains.append(u_dom)
                norm_domains.sort()

        if existing:
            meta = services[existing.service_id]
            entries = self._read_service_entries(meta, master_password)
            merged_domains = sorted(set(meta.domains) | set(norm_domains))
            meta.domains = merged_domains
            meta.updated_at = utc_now_iso()
        else:
            service_id = make_service_id(service_name, category)
            vault_file = f"{service_id}.vgvault"
            meta = ServiceMetadata(
                service_id=service_id,
                name=service_name,
                vault_file=vault_file,
                category=category,
                domains=norm_domains,
            )
            entries = []

        # Update if same username+label exists, otherwise append
        updated_entry: Optional[CredentialEntry] = None
        for entry in entries:
            if entry.username == username and entry.label == label:
                entry.password = password
                entry.notes = notes
                entry.url = url or entry.url
                entry.updated_at = utc_now_iso()
                updated_entry = entry
                break

        if updated_entry is None:
            updated_entry = CredentialEntry(
                username=username,
                password=password,
                label=label,
                notes=notes,
                url=url,
            )
            entries.append(updated_entry)

        self._write_service_entries(meta, entries, master_password)
        meta.entry_summaries = [
            {"entry_id": e.entry_id, "username": e.username, "label": e.label}
            for e in entries
        ]
        services[meta.service_id] = meta
        self._save_index(services)
        return meta, updated_entry

    def get_service_entries(self, master_password: str, service_id: str) -> list[CredentialEntry]:
        """Decrypt and return entries for a single specific service only."""
        self._require_master(master_password)
        services = self._load_index()
        if service_id not in services:
            raise ServiceNotFoundError(f"Service '{service_id}' not found.")
        return self._read_service_entries(services[service_id], master_password)

    def delete_entry(self, master_password: str, service_id: str, entry_id: str) -> bool:
        """Delete a specific credential entry; removes the service vault file if empty."""
        self._require_master(master_password)
        services = self._load_index()
        if service_id not in services:
            raise ServiceNotFoundError(f"Service '{service_id}' not found.")
        meta = services[service_id]
        entries = self._read_service_entries(meta, master_password)
        new_entries = [e for e in entries if e.entry_id != entry_id]
        if len(new_entries) == len(entries):
            return False

        if not new_entries:
            vault_path = self._service_vault_path(meta)
            vault_path.unlink(missing_ok=True)
            del services[service_id]
        else:
            self._write_service_entries(meta, new_entries, master_password)
            meta.entry_summaries = [
                {"entry_id": e.entry_id, "username": e.username, "label": e.label}
                for e in new_entries
            ]
            meta.updated_at = utc_now_iso()
            services[service_id] = meta

        self._save_index(services)
        return True

    def delete_service(self, master_password: str, service_id: str) -> bool:
        """Delete an entire isolated service vault file."""
        self._require_master(master_password)
        services = self._load_index()
        if service_id not in services:
            return False
        meta = services.pop(service_id)
        self._service_vault_path(meta).unlink(missing_ok=True)
        self._save_index(services)
        return True

    def update_credential(
        self,
        master_password: str,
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
        """Update an existing credential inside its isolated service vault."""
        self._require_master(master_password)
        services = self._load_index()
        if service_id not in services:
            raise ServiceNotFoundError(f"Service '{service_id}' not found.")

        meta = services[service_id]
        entries = self._read_service_entries(meta, master_password)
        target: Optional[CredentialEntry] = None
        for entry in entries:
            if entry.entry_id == entry_id:
                target = entry
                break
        if target is None:
            raise VaultError(f"Entry '{entry_id}' not found in service '{meta.name}'.")

        if username is not None:
            if not username.strip():
                raise VaultError("Username cannot be empty.")
            target.username = username.strip()
        if password is not None:
            if not password:
                raise VaultError("Password cannot be empty.")
            target.password = password
        if label is not None:
            target.label = label.strip()
        if notes is not None:
            target.notes = notes.strip()
        if url is not None:
            target.url = url.strip()
        target.updated_at = utc_now_iso()

        if domains is not None:
            norm_domains = sorted({normalize_domain(d) for d in domains if normalize_domain(d)})
            if target.url:
                u_dom = normalize_domain(target.url)
                if u_dom and u_dom not in norm_domains:
                    norm_domains.append(u_dom)
                    norm_domains.sort()
            meta.domains = norm_domains

        self._write_service_entries(meta, entries, master_password)
        meta.entry_summaries = [
            {"entry_id": e.entry_id, "username": e.username, "label": e.label}
            for e in entries
        ]
        meta.updated_at = utc_now_iso()
        services[service_id] = meta
        self._save_index(services)
        return meta, target

    def change_master_password(self, old_master_password: str, new_master_password: str) -> int:
        """Atomically re-encrypt every isolated service vault with a new master password."""
        self._require_master(old_master_password)
        if len(new_master_password) < 8:
            raise VaultError("New master password must be at least 8 characters long.")
        if new_master_password == old_master_password:
            raise VaultError("New master password must be different from the current one.")

        services = self._load_index()
        # Step 1: Decrypt every service vault first to ensure full integrity before writing anything
        decrypted_all: list[tuple[ServiceMetadata, list[CredentialEntry]]] = []
        for meta in services.values():
            entries = self._read_service_entries(meta, old_master_password)
            decrypted_all.append((meta, entries))

        # Step 2: Re-encrypt all service vaults to staged files
        staged_files: list[tuple[Path, Path]] = []
        try:
            for meta, entries in decrypted_all:
                payload = json.dumps(
                    {"service_id": meta.service_id, "entries": [e.to_dict() for e in entries]},
                    separators=(",", ":"),
                ).encode("utf-8")
                blob = encrypt_service_blob(payload, new_master_password, meta.service_id)
                final_path = self._service_vault_path(meta)
                staged_path = final_path.with_suffix(".vgvault.rekey")
                _secure_write_json(staged_path, blob)
                staged_files.append((staged_path, final_path))

            # Step 3: Stage new master verifier
            new_verifier = create_master_verifier(new_master_password)
            staged_master = self.master_file.with_suffix(".json.rekey")
            _secure_write_json(staged_master, new_verifier)

            # Step 4: Atomically commit all staged files
            for staged_path, final_path in staged_files:
                os.replace(staged_path, final_path)
                os.chmod(final_path, 0o600)
            os.replace(staged_master, self.master_file)
            os.chmod(self.master_file, 0o600)
        except Exception:
            for staged_path, _ in staged_files:
                staged_path.unlink(missing_ok=True)
            self.master_file.with_suffix(".json.rekey").unlink(missing_ok=True)
            raise

        return len(decrypted_all)

    def export_encrypted_backup(self, master_password: str, output_path: Path) -> int:
        """Export all isolated service vaults into a single encrypted .vgbackup archive."""
        self._require_master(master_password)
        services = self._load_index()
        bundle_services: list[dict] = []
        total_entries = 0
        for meta in services.values():
            entries = self._read_service_entries(meta, master_password)
            total_entries += len(entries)
            bundle_services.append(
                {
                    "meta": meta.to_dict(),
                    "entries": [e.to_dict() for e in entries],
                }
            )

        plaintext = json.dumps(
            {
                "format": "vaultguard-backup",
                "version": 1,
                "exported_at": utc_now_iso(),
                "services": bundle_services,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        blob = encrypt_service_blob(plaintext, master_password, "__vaultguard_backup__")
        _secure_write_json(Path(output_path), blob)
        return total_entries

    def import_encrypted_backup(
        self,
        backup_path: Path,
        backup_master_password: str,
        current_master_password: Optional[str] = None,
    ) -> tuple[int, int]:
        """Decrypt and restore isolated service vaults from an encrypted .vgbackup archive."""
        path = Path(backup_path)
        if not path.is_file():
            raise VaultError(f"Backup file not found: {path}")

        try:
            blob = json.loads(path.read_text(encoding="utf-8"))
            raw = decrypt_service_blob(blob, backup_master_password, "__vaultguard_backup__")
            data = json.loads(raw.decode("utf-8"))
        except CryptoError as exc:
            raise AuthenticationError("Could not decrypt backup: wrong password or corrupted file.") from exc
        except Exception as exc:
            raise VaultError(f"Invalid backup file format: {exc}") from exc

        if data.get("format") != "vaultguard-backup":
            raise VaultError("File is not a valid VaultGuard encrypted backup.")

        if not self.is_initialized():
            target_master = current_master_password or backup_master_password
            self.initialize(target_master)
        else:
            target_master = current_master_password or backup_master_password
            self._require_master(target_master)

        restored_services = 0
        restored_entries = 0
        for svc_bundle in data.get("services", []):
            meta_dict = svc_bundle.get("meta", {})
            entries = svc_bundle.get("entries", [])
            service_name = meta_dict.get("name", "")
            category = meta_dict.get("category", "web")
            domains = meta_dict.get("domains", [])
            if not service_name:
                continue
            restored_services += 1
            for entry in entries:
                self.add_credential(
                    target_master,
                    service_name=service_name,
                    username=entry["username"],
                    password=entry["password"],
                    category=category,
                    domains=domains,
                    label=entry.get("label", ""),
                    notes=entry.get("notes", ""),
                    url=entry.get("url", ""),
                )
                restored_entries += 1

        return restored_services, restored_entries
