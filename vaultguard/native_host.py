"""Browser Native Messaging host for VaultGuard (Chrome/Brave & Firefox)."""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import Any, BinaryIO, Optional

from .crypto import PasswordPolicy, estimate_entropy_bits, generate_strong_password
from .session import RateLimitError, SessionLockedError, VaultSession
from .storage import AuthenticationError, VaultError, VaultStorage, normalize_domain

NATIVE_HOST_NAME = "com.vaultguard.native"
MAX_MESSAGE_BYTES = 1024 * 1024  # 1 MiB safety limit


def read_native_message(stream: BinaryIO) -> Optional[dict[str, Any]]:
    """Read a length-prefixed JSON message from stdin."""
    raw_len = stream.read(4)
    if not raw_len:
        return None
    if len(raw_len) < 4:
        raise ValueError("Truncated native message header.")
    msg_len = struct.unpack("=I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_MESSAGE_BYTES:
        raise ValueError(f"Invalid native message length: {msg_len}")
    payload = stream.read(msg_len)
    if len(payload) < msg_len:
        raise ValueError("Truncated native message body.")
    return json.loads(payload.decode("utf-8"))


def write_native_message(stream: BinaryIO, message: dict[str, Any]) -> None:
    """Write a length-prefixed JSON message to stdout."""
    encoded = json.dumps(message, separators=(",", ":")).encode("utf-8")
    stream.write(struct.pack("=I", len(encoded)))
    stream.write(encoded)
    stream.flush()


class NativeHostHandler:
    """Dispatches browser extension requests against a local VaultSession."""

    def __init__(self, session: VaultSession) -> None:
        self.session = session

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        action = request.get("action", "")
        try:
            data = self._dispatch(action, request)
            return {"id": req_id, "ok": True, "data": data}
        except SessionLockedError as exc:
            return {"id": req_id, "ok": False, "error": str(exc), "code": "LOCKED"}
        except RateLimitError as exc:
            return {"id": req_id, "ok": False, "error": str(exc), "code": "RATE_LIMITED"}
        except AuthenticationError as exc:
            return {"id": req_id, "ok": False, "error": str(exc), "code": "AUTH_FAILED"}
        except VaultError as exc:
            return {"id": req_id, "ok": False, "error": str(exc), "code": "VAULT_ERROR"}
        except Exception as exc:
            return {"id": req_id, "ok": False, "error": str(exc), "code": "INTERNAL_ERROR"}

    def _dispatch(self, action: str, req: dict[str, Any]) -> dict[str, Any]:
        if action == "status":
            return {
                "initialized": self.session.is_initialized(),
                "unlocked": self.session.is_unlocked(),
                "remaining_seconds": self.session.remaining_seconds(),
            }

        if action == "unlock":
            master = str(req.get("master_password", ""))
            self.session.unlock(master)
            return {
                "unlocked": True,
                "remaining_seconds": self.session.remaining_seconds(),
            }

        if action == "lock":
            self.session.lock()
            return {"unlocked": False, "remaining_seconds": 0}

        if action == "generate_password":
            cfg = self.session.config
            policy = PasswordPolicy(
                length=int(req.get("length", cfg.default_password_length)),
                use_upper=bool(req.get("use_upper", cfg.gen_use_upper)),
                use_lower=bool(req.get("use_lower", cfg.gen_use_lower)),
                use_digits=bool(req.get("use_digits", cfg.gen_use_digits)),
                use_symbols=bool(req.get("use_symbols", cfg.gen_use_symbols)),
                exclude_ambiguous=bool(req.get("exclude_ambiguous", cfg.gen_exclude_ambiguous)),
            )
            pw = generate_strong_password(policy)
            return {"password": pw, "entropy_bits": estimate_entropy_bits(pw)}

        if action == "list_for_domain":
            url = str(req.get("url", ""))
            domain = normalize_domain(url)
            if not self.session.is_initialized():
                return {"domain": domain, "unlocked": False, "entries": []}
            services = self.session.find_services_for_domain(domain)
            items = []
            for svc in services:
                for view in self.session.get_masked_views(service_id=svc.service_id):
                    items.append(
                        {
                            "service_id": view.service_id,
                            "service_name": view.service_name,
                            "entry_id": view.entry_id,
                            "username": view.username,
                            "label": view.label,
                            "masked_password": view.masked_password,
                        }
                    )
            return {
                "domain": domain,
                "unlocked": self.session.is_unlocked(),
                "remaining_seconds": self.session.remaining_seconds(),
                "entries": items,
            }

        if action == "get_credentials":
            service_id = req.get("service_id")
            entry_id = req.get("entry_id")
            url = str(req.get("url", ""))
            targets = []
            if service_id:
                svc = self.session.find_service(str(service_id))
                if svc:
                    targets = [svc]
            elif url:
                targets = self.session.find_services_for_domain(url)

            results = []
            for svc in targets:
                for entry in self.session.get_service_entries(svc.service_id):
                    if entry_id and entry.entry_id != entry_id:
                        continue
                    results.append(
                        {
                            "service_id": svc.service_id,
                            "service_name": svc.name,
                            "entry_id": entry.entry_id,
                            "username": entry.username,
                            "password": entry.password,
                            "label": entry.label,
                        }
                    )
            return {
                "remaining_seconds": self.session.remaining_seconds(),
                "credentials": results,
            }

        if action == "check_login_exists":
            url = str(req.get("url", ""))
            username = str(req.get("username", "")).strip()
            domain = normalize_domain(url)
            if not self.session.is_initialized() or not domain:
                return {
                    "initialized": self.session.is_initialized(),
                    "unlocked": False,
                    "domain": domain,
                    "exists": False,
                    "service_name": None,
                }
            services = self.session.find_services_for_domain(domain)
            exists = False
            matched_service_name = services[0].name if services else None
            for svc in services:
                for summary in svc.entry_summaries:
                    if summary.get("username", "").strip().lower() == username.lower():
                        exists = True
                        matched_service_name = svc.name
                        break
                if exists:
                    break
            return {
                "initialized": True,
                "unlocked": self.session.is_unlocked(),
                "can_save_locked": self.session.storage.has_sealed_public_key(),
                "remaining_seconds": self.session.remaining_seconds(),
                "domain": domain,
                "exists": exists,
                "service_name": matched_service_name,
            }

        if action == "add_credential":
            if not self.session.is_unlocked() and req.get("master_password"):
                self.session.unlock(str(req["master_password"]))
            url = str(req.get("url", ""))
            domain = normalize_domain(url)
            service_name = str(req.get("service_name") or domain).strip()
            username = str(req.get("username", "")).strip()
            password = str(req.get("password", ""))
            label = str(req.get("label", "")).strip()

            if self.session.is_unlocked():
                meta, entry = self.session.add_credential(
                    service_name=service_name,
                    username=username,
                    password=password,
                    category="web",
                    domains=[domain] if domain else [],
                    label=label,
                    url=url,
                )
            else:
                meta, entry = self.session.add_credential_sealed(
                    service_name=service_name,
                    username=username,
                    password=password,
                    category="web",
                    domains=[domain] if domain else [],
                    label=label,
                    url=url,
                )
            return {
                "service_id": meta.service_id,
                "service_name": meta.name,
                "vault_file": meta.vault_file,
                "entry_id": entry.entry_id,
                "unlocked": self.session.is_unlocked(),
                "sealed": not self.session.is_unlocked(),
                "remaining_seconds": self.session.remaining_seconds(),
            }

        raise VaultError(f"Unknown action: '{action}'")


def run_native_host(data_dir: Optional[Path] = None) -> int:
    """Main stdin/stdout loop for browser Native Messaging."""
    session = VaultSession(storage=VaultStorage(data_dir=data_dir))
    handler = NativeHostHandler(session)
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer

    while True:
        try:
            msg = read_native_message(stdin)
            if msg is None:
                break
            resp = handler.handle(msg)
            write_native_message(stdout, resp)
        except Exception as exc:
            write_native_message(stdout, {"ok": False, "error": str(exc), "code": "PROTOCOL_ERROR"})
            break

    session.lock()
    return 0


if __name__ == "__main__":
    sys.exit(run_native_host())
