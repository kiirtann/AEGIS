"""Data models for VaultGuard services and credentials."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional
import uuid


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CredentialEntry:
    """A single credential stored inside its owning service's isolated vault."""

    username: str
    password: str
    entry_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    label: str = ""
    notes: str = ""
    url: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "CredentialEntry":
        return cls(
            entry_id=data.get("entry_id") or uuid.uuid4().hex[:12],
            username=data["username"],
            password=data["password"],
            label=data.get("label", ""),
            notes=data.get("notes", ""),
            url=data.get("url", ""),
            created_at=data.get("created_at") or utc_now_iso(),
            updated_at=data.get("updated_at") or utc_now_iso(),
        )


@dataclass
class ServiceMetadata:
    """Non-secret routing metadata for an isolated service vault."""

    service_id: str
    name: str
    vault_file: str
    category: str = "web"  # "web" or "app"
    domains: list[str] = field(default_factory=list)
    entry_summaries: list[dict] = field(default_factory=list)  # [{entry_id, username, label}]
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "ServiceMetadata":
        return cls(
            service_id=data["service_id"],
            name=data["name"],
            vault_file=data["vault_file"],
            category=data.get("category", "web"),
            domains=list(data.get("domains", [])),
            entry_summaries=list(data.get("entry_summaries", [])),
            created_at=data.get("created_at") or utc_now_iso(),
            updated_at=data.get("updated_at") or utc_now_iso(),
        )


@dataclass
class MaskedEntryView:
    """Locked view of a credential where the password is a random number of asterisks."""

    service_id: str
    service_name: str
    entry_id: str
    username: str
    label: str
    masked_password: str
    url: Optional[str] = None
