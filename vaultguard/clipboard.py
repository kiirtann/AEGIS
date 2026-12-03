"""Linux clipboard helper with automatic and on-lock secret clearing."""

from __future__ import annotations

import shutil
import subprocess
import threading
from typing import Optional

_clip_lock = threading.Lock()
_last_copied_secret: Optional[str] = None
_last_copied_tool: Optional[str] = None
_active_timer: Optional[threading.Timer] = None


def _detect_clipboard_tool() -> Optional[str]:
    for tool in ("wl-copy", "xclip", "xsel"):
        if shutil.which(tool):
            return tool
    return None


def _write_clipboard(tool: str, text: str) -> None:
    if tool == "wl-copy":
        cmd = ["wl-copy"]
    elif tool == "xclip":
        cmd = ["xclip", "-selection", "clipboard"]
    else:
        cmd = ["xsel", "--clipboard", "--input"]
    subprocess.run(cmd, input=text.encode("utf-8"), check=True)


def _read_clipboard(tool: str) -> str:
    try:
        if tool == "wl-copy" and shutil.which("wl-paste"):
            res = subprocess.run(["wl-paste", "--no-newline"], capture_output=True, check=True)
        elif tool == "xclip":
            res = subprocess.run(["xclip", "-selection", "clipboard", "-o"], capture_output=True, check=True)
        else:
            res = subprocess.run(["xsel", "--clipboard", "--output"], capture_output=True, check=True)
        return res.stdout.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def clear_copied_secret_now() -> None:
    """Immediately clear the clipboard if it still contains the last secret VaultGuard copied."""
    global _last_copied_secret, _last_copied_tool, _active_timer
    with _clip_lock:
        if _active_timer is not None:
            _active_timer.cancel()
            _active_timer = None
        secret = _last_copied_secret
        tool = _last_copied_tool
        _last_copied_secret = None
        _last_copied_tool = None

    if secret and tool:
        try:
            if _read_clipboard(tool) == secret:
                _write_clipboard(tool, "")
        except Exception:
            pass


def copy_secret_to_clipboard(secret: str, clear_after_seconds: int = 20) -> bool:
    """Copy a secret to the Linux clipboard and schedule automatic clearing."""
    global _last_copied_secret, _last_copied_tool, _active_timer
    tool = _detect_clipboard_tool()
    if not tool:
        return False
    try:
        _write_clipboard(tool, secret)
    except Exception:
        return False

    with _clip_lock:
        if _active_timer is not None:
            _active_timer.cancel()
            _active_timer = None
        _last_copied_secret = secret
        _last_copied_tool = tool
        if clear_after_seconds > 0:
            timer = threading.Timer(clear_after_seconds, clear_copied_secret_now)
            timer.daemon = True
            timer.start()
            _active_timer = timer

    return True
