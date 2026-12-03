#!/usr/bin/env python3
"""Install VaultGuard Native Messaging manifests for Chrome, Chromium, Brave, and Firefox on Linux."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

HOST_NAME = "com.vaultguard.native"
FIREFOX_EXTENSION_ID = "vaultguard@local.linux"


def build_wrapper_script(project_root: Path, wrapper_path: Path) -> None:
    wrapper_path.parent.mkdir(parents=True, exist_ok=True)
    python_exec = sys.executable
    script = (
        "#!/usr/bin/env bash\n"
        f'export PYTHONPATH="{project_root}:${{PYTHONPATH:-}}"\n'
        f'exec "{python_exec}" -m vaultguard.native_host\n'
    )
    wrapper_path.write_text(script, encoding="utf-8")
    os.chmod(wrapper_path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


def install_manifests(chrome_extension_id: str | None) -> None:
    project_root = Path(__file__).resolve().parent.parent
    wrapper_path = Path.home() / ".local" / "share" / "vaultguard" / "vaultguard-native-host.sh"
    build_wrapper_script(project_root, wrapper_path)
    print(f"Created native host launcher: {wrapper_path}")

    # Firefox manifest
    firefox_dirs = [Path.home() / ".mozilla" / "native-messaging-hosts"]
    firefox_manifest = {
        "name": HOST_NAME,
        "description": "VaultGuard Local Linux Password Manager Native Host",
        "path": str(wrapper_path),
        "type": "stdio",
        "allowed_extensions": [FIREFOX_EXTENSION_ID],
    }
    for d in firefox_dirs:
        d.mkdir(parents=True, exist_ok=True)
        out = d / f"{HOST_NAME}.json"
        out.write_text(json.dumps(firefox_manifest, indent=2), encoding="utf-8")
        print(f"Installed Firefox manifest: {out}")

    # Chromium-based browsers (Chrome, Chromium, Brave)
    if chrome_extension_id:
        chromium_dirs = [
            Path.home() / ".config" / "google-chrome" / "NativeMessagingHosts",
            Path.home() / ".config" / "chromium" / "NativeMessagingHosts",
            Path.home() / ".config" / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
        ]
        chromium_manifest = {
            "name": HOST_NAME,
            "description": "VaultGuard Local Linux Password Manager Native Host",
            "path": str(wrapper_path),
            "type": "stdio",
            "allowed_origins": [f"chrome-extension://{chrome_extension_id}/"],
        }
        for d in chromium_dirs:
            d.mkdir(parents=True, exist_ok=True)
            out = d / f"{HOST_NAME}.json"
            out.write_text(json.dumps(chromium_manifest, indent=2), encoding="utf-8")
            print(f"Installed Chromium manifest: {out}")
    else:
        print(
            "\nNote: To enable Chrome/Chromium/Brave, load extension/ as an unpacked extension,\n"
            "copy its Extension ID, and re-run:\n"
            "  python3 scripts/install_native_host.py --chrome-extension-id <EXTENSION_ID>"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Install VaultGuard browser native messaging manifests.")
    parser.add_argument(
        "--chrome-extension-id",
        default=None,
        help="Unpacked Chrome/Chromium/Brave extension ID (32-character lowercase ID)",
    )
    args = parser.parse_args()
    install_manifests(args.chrome_extension_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
