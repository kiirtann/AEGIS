#!/usr/bin/env python3
"""Install or uninstall VaultGuard CLI command and Linux desktop launcher (.desktop)."""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
from pathlib import Path


def install_linux_app(home_dir: Path | None = None) -> dict[str, Path]:
    home = Path(home_dir) if home_dir else Path.home()
    project_root = Path(__file__).resolve().parent.parent

    bin_dir = home / ".local" / "bin"
    apps_dir = home / ".local" / "share" / "applications"
    icons_dir = home / ".local" / "share" / "icons" / "hicolor" / "128x128" / "apps"

    bin_dir.mkdir(parents=True, exist_ok=True)
    apps_dir.mkdir(parents=True, exist_ok=True)
    icons_dir.mkdir(parents=True, exist_ok=True)

    # 1. CLI & GUI launcher executable in ~/.local/bin/aegis
    launcher_path = bin_dir / "aegis"
    python_exec = sys.executable
    launcher_script = (
        "#!/usr/bin/env bash\n"
        f'export PYTHONPATH="{project_root}:${{PYTHONPATH:-}}"\n'
        f'exec "{python_exec}" -m vaultguard "$@"\n'
    )
    launcher_path.write_text(launcher_script, encoding="utf-8")
    os.chmod(
        launcher_path,
        stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH,
    )

    # 2. Application icon
    src_icon = project_root / "extension" / "icons" / "icon128.png"
    dst_icon = icons_dir / "aegis.png"
    if src_icon.is_file():
        shutil.copy2(src_icon, dst_icon)

    # 3. XDG .desktop entry
    desktop_path = apps_dir / "aegis.desktop"
    desktop_content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=AEGIS\n"
        "GenericName=Password Manager\n"
        "Comment=AEGIS — Guardian of your Digital Identity\n"
        f'Exec="{launcher_path}" gui\n'
        f"Icon={dst_icon if dst_icon.is_file() else 'dialog-password'}\n"
        "Terminal=false\n"
        "Categories=Utility;Security;\n"
        "Keywords=aegis;password;vault;security;credentials;\n"
    )
    desktop_path.write_text(desktop_content, encoding="utf-8")
    os.chmod(desktop_path, 0o644)

    return {
        "launcher": launcher_path,
        "icon": dst_icon,
        "desktop": desktop_path,
    }


def uninstall_linux_app(home_dir: Path | None = None) -> list[Path]:
    home = Path(home_dir) if home_dir else Path.home()
    targets = [
        home / ".local" / "bin" / "aegis",
        home / ".local" / "share" / "applications" / "aegis.desktop",
        home / ".local" / "share" / "icons" / "hicolor" / "128x128" / "apps" / "aegis.png",
    ]
    removed: list[Path] = []
    for path in targets:
        if path.exists():
            path.unlink()
            removed.append(path)
    return removed


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Install or uninstall the VaultGuard Linux command and desktop menu entry."
    )
    parser.add_argument("--uninstall", action="store_true", help="Remove installed launcher files")
    parser.add_argument("--home", type=Path, default=None, help="Override target home directory")
    args = parser.parse_args()

    if args.uninstall:
        removed = uninstall_linux_app(args.home)
        if removed:
            for p in removed:
                print(f"Removed: {p}")
        else:
            print("Nothing to remove.")
        return 0

    installed = install_linux_app(args.home)
    print(f"Installed CLI command:   {installed['launcher']}")
    print(f"Installed desktop entry: {installed['desktop']}")
    if installed["icon"].is_file():
        print(f"Installed app icon:      {installed['icon']}")
    print("\nMake sure ~/.local/bin is in your PATH so you can run `aegis` from anywhere.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
