"""Persistent non-secret configuration for AEGIS."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from .crypto import PasswordPolicy
from .storage import default_data_dir


@dataclass
class VaultConfig:
    """User-configurable runtime and security preferences stored in config.json."""

    auto_lock_seconds: int = 120
    clipboard_clear_seconds: int = 20
    clear_clipboard_on_lock: bool = True
    default_password_length: int = 22
    gen_use_upper: bool = True
    gen_use_lower: bool = True
    gen_use_digits: bool = True
    gen_use_symbols: bool = True
    gen_exclude_ambiguous: bool = False
    mask_min_asterisks: int = 8
    mask_max_asterisks: int = 20
    max_failed_attempts: int = 3

    def password_policy(self, length_override: Optional[int] = None) -> PasswordPolicy:
        return PasswordPolicy(
            length=length_override if length_override is not None else self.default_password_length,
            use_upper=self.gen_use_upper,
            use_lower=self.gen_use_lower,
            use_digits=self.gen_use_digits,
            use_symbols=self.gen_use_symbols,
            exclude_ambiguous=self.gen_exclude_ambiguous,
        )

    @classmethod
    def load(cls, data_dir: Optional[Path] = None) -> "VaultConfig":
        base = Path(data_dir) if data_dir else default_data_dir()
        path = base / "config.json"
        if not path.is_file():
            return cls()
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            mask_min = max(4, min(24, int(raw.get("mask_min_asterisks", 8))))
            mask_max = max(mask_min, min(32, int(raw.get("mask_max_asterisks", 20))))
            return cls(
                auto_lock_seconds=max(10, min(3600, int(raw.get("auto_lock_seconds", 120)))),
                clipboard_clear_seconds=max(5, min(300, int(raw.get("clipboard_clear_seconds", 20)))),
                clear_clipboard_on_lock=bool(raw.get("clear_clipboard_on_lock", True)),
                default_password_length=max(12, min(64, int(raw.get("default_password_length", 22)))),
                gen_use_upper=bool(raw.get("gen_use_upper", True)),
                gen_use_lower=bool(raw.get("gen_use_lower", True)),
                gen_use_digits=bool(raw.get("gen_use_digits", True)),
                gen_use_symbols=bool(raw.get("gen_use_symbols", True)),
                gen_exclude_ambiguous=bool(raw.get("gen_exclude_ambiguous", False)),
                mask_min_asterisks=mask_min,
                mask_max_asterisks=mask_max,
                max_failed_attempts=max(2, min(10, int(raw.get("max_failed_attempts", 3)))),
            )
        except Exception:
            return cls()

    def save(self, data_dir: Optional[Path] = None) -> Path:
        base = Path(data_dir) if data_dir else default_data_dir()
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = base / "config.json"
        tmp = path.with_suffix(".json.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(asdict(self), fh, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        return path
