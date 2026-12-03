"""Command-line interface for VaultGuard."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path
from typing import Optional

from .clipboard import copy_secret_to_clipboard
from .config import VaultConfig
from .crypto import (
    PasswordPolicy,
    estimate_entropy_bits,
    generate_strong_password,
    random_asterisk_mask,
)
from .storage import AuthenticationError, VaultError, VaultNotInitializedError, VaultStorage


def _prompt_master(prompt: str = "Master password: ", confirm: bool = False) -> str:
    pw = getpass.getpass(prompt)
    if confirm:
        pw2 = getpass.getpass("Confirm master password: ")
        if pw != pw2:
            raise VaultError("Master passwords do not match.")
    return pw


def cmd_init(storage: VaultStorage, _args: argparse.Namespace) -> int:
    if storage.is_initialized():
        print(f"VaultGuard is already initialized at {storage.data_dir}")
        return 0
    master = _prompt_master(confirm=True)
    storage.initialize(master)
    print(f"Initialized VaultGuard at {storage.data_dir}")
    return 0


def cmd_generate(storage: VaultStorage, args: argparse.Namespace) -> int:
    cfg = VaultConfig.load(storage.data_dir)
    length = args.length or cfg.default_password_length
    policy = PasswordPolicy(
        length=length,
        use_upper=not args.no_upper,
        use_lower=not args.no_lower,
        use_digits=not args.no_digits,
        use_symbols=not args.no_symbols,
        exclude_ambiguous=args.no_ambiguous,
    )
    pw = generate_strong_password(policy)
    bits = estimate_entropy_bits(pw)
    print(pw)
    print(f"Length: {len(pw)} | Estimated entropy: {bits} bits", file=sys.stderr)
    if args.copy:
        if copy_secret_to_clipboard(pw, clear_after_seconds=cfg.clipboard_clear_seconds):
            print(f"Copied to clipboard (auto-clears in {cfg.clipboard_clear_seconds}s).", file=sys.stderr)
        else:
            print("Clipboard tool not found (install xclip, xsel, or wl-copy).", file=sys.stderr)
    return 0


def cmd_add(storage: VaultStorage, args: argparse.Namespace) -> int:
    cfg = VaultConfig.load(storage.data_dir)
    master = _prompt_master()
    if args.generate:
        password = generate_strong_password(PasswordPolicy(length=args.length or cfg.default_password_length))
        print(f"Generated strong password ({len(password)} chars, {estimate_entropy_bits(password)} bits).")
    else:
        password = getpass.getpass(f"Password for {args.service} ({args.username}): ")

    domains = args.domain or []
    meta, entry = storage.add_credential(
        master,
        service_name=args.service,
        username=args.username,
        password=password,
        category=args.category,
        domains=domains,
        label=args.label or "",
        notes=args.notes or "",
        url=args.url or "",
    )
    print(
        f"Saved credential '{entry.username}' in isolated vault '{meta.vault_file}' "
        f"(service_id={meta.service_id}, entry_id={entry.entry_id})."
    )
    if args.copy:
        if copy_secret_to_clipboard(password, clear_after_seconds=cfg.clipboard_clear_seconds):
            print(f"Password copied to clipboard (auto-clears in {cfg.clipboard_clear_seconds}s).")
    return 0


def cmd_edit(storage: VaultStorage, args: argparse.Namespace) -> int:
    cfg = VaultConfig.load(storage.data_dir)
    svc = storage.find_service(args.service)
    if not svc:
        print(f"No service matching '{args.service}'.", file=sys.stderr)
        return 1

    master = _prompt_master()
    entries = storage.get_service_entries(master, svc.service_id)
    target = None
    if args.entry_id:
        target = next((e for e in entries if e.entry_id == args.entry_id), None)
    elif len(entries) == 1:
        target = entries[0]
    else:
        print("Multiple entries exist for this service; specify --entry-id.", file=sys.stderr)
        return 1

    if target is None:
        print("Matching credential entry not found.", file=sys.stderr)
        return 1

    new_password: Optional[str] = None
    if args.generate:
        new_password = generate_strong_password(PasswordPolicy(length=args.length or cfg.default_password_length))
        print(f"Generated new strong password ({len(new_password)} chars, {estimate_entropy_bits(new_password)} bits).")
    elif args.change_password:
        new_password = getpass.getpass(f"New password for {svc.name} ({args.username or target.username}): ")

    meta, updated = storage.update_credential(
        master,
        svc.service_id,
        target.entry_id,
        username=args.username,
        password=new_password,
        label=args.label,
        notes=args.notes,
        domains=args.domain,
    )
    print(f"Updated entry '{updated.entry_id}' in isolated vault '{meta.vault_file}'.")
    if args.copy and new_password:
        if copy_secret_to_clipboard(new_password, clear_after_seconds=cfg.clipboard_clear_seconds):
            print(f"New password copied to clipboard (auto-clears in {cfg.clipboard_clear_seconds}s).")
    return 0


def cmd_list(storage: VaultStorage, args: argparse.Namespace) -> int:
    views = storage.get_masked_views()
    if args.service:
        svc = storage.find_service(args.service)
        if not svc:
            print(f"No service matching '{args.service}'.")
            return 1
        views = storage.get_masked_views(service_id=svc.service_id)

    if not views:
        print("No stored passwords yet.")
        return 0

    print(f"{'SERVICE':<22} {'USERNAME':<24} {'PASSWORD (LOCKED)':<22} {'ENTRY ID'}")
    print("-" * 82)
    for v in views:
        print(f"{v.service_name:<22} {v.username:<24} {v.masked_password:<22} {v.entry_id}")
    return 0


def cmd_get(storage: VaultStorage, args: argparse.Namespace) -> int:
    cfg = VaultConfig.load(storage.data_dir)
    svc = storage.find_service(args.service)
    if not svc:
        print(f"No service matching '{args.service}'.", file=sys.stderr)
        return 1

    if not args.reveal and not args.copy:
        views = storage.get_masked_views(service_id=svc.service_id)
        for v in views:
            print(f"{v.service_name} | {v.username} | {v.masked_password}")
        print("(Pass --reveal or --copy and enter master password to access plaintext.)")
        return 0

    master = _prompt_master()
    entries = storage.get_service_entries(master, svc.service_id)
    if args.username:
        entries = [e for e in entries if e.username == args.username]
    if not entries:
        print("No matching credential entry found.", file=sys.stderr)
        return 1

    for entry in entries:
        shown = entry.password if args.reveal else random_asterisk_mask()
        print(f"{svc.name} | {entry.username} | {shown}")
        if args.copy:
            if copy_secret_to_clipboard(entry.password, clear_after_seconds=cfg.clipboard_clear_seconds):
                print(f"Copied to clipboard (auto-clears in {cfg.clipboard_clear_seconds}s).")
            else:
                print("Clipboard tool not available.", file=sys.stderr)
            break
    return 0


def cmd_delete(storage: VaultStorage, args: argparse.Namespace) -> int:
    svc = storage.find_service(args.service)
    if not svc:
        print(f"No service matching '{args.service}'.", file=sys.stderr)
        return 1
    master = _prompt_master()
    if args.entry_id:
        ok = storage.delete_entry(master, svc.service_id, args.entry_id)
        print("Entry deleted." if ok else "Entry ID not found.")
        return 0 if ok else 1
    ok = storage.delete_service(master, svc.service_id)
    print(f"Deleted isolated vault for '{svc.name}'." if ok else "Service not found.")
    return 0 if ok else 1


def cmd_change_master(storage: VaultStorage, _args: argparse.Namespace) -> int:
    old_master = _prompt_master("Current master password: ")
    new_master = _prompt_master("New master password: ", confirm=True)
    rekeyed = storage.change_master_password(old_master, new_master)
    print(f"Master password changed successfully. Re-encrypted {rekeyed} isolated service vault(s).")
    return 0


def cmd_backup(storage: VaultStorage, args: argparse.Namespace) -> int:
    master = _prompt_master()
    count = storage.export_encrypted_backup(master, Path(args.output))
    print(f"Exported {count} credential(s) into encrypted backup: {args.output}")
    return 0


def cmd_restore(storage: VaultStorage, args: argparse.Namespace) -> int:
    backup_pw = _prompt_master("Backup master password: ")
    current_pw: Optional[str] = None
    if storage.is_initialized():
        use_same = input("Is your current VaultGuard master password the same as the backup? [Y/n]: ").strip().lower()
        if use_same in ("n", "no"):
            current_pw = _prompt_master("Current VaultGuard master password: ")
    svcs, entries = storage.import_encrypted_backup(Path(args.backup), backup_pw, current_pw)
    print(f"Restored {entries} credential(s) across {svcs} isolated service vault(s).")
    return 0


def cmd_config(storage: VaultStorage, args: argparse.Namespace) -> int:
    cfg = VaultConfig.load(storage.data_dir)
    changed = False
    if args.timeout is not None:
        cfg.auto_lock_seconds = max(10, min(3600, args.timeout))
        changed = True
    if args.clipboard_clear is not None:
        cfg.clipboard_clear_seconds = max(5, min(300, args.clipboard_clear))
        changed = True
    if args.password_length is not None:
        cfg.default_password_length = max(12, min(64, args.password_length))
        changed = True
    if changed:
        cfg.save(storage.data_dir)
        print("Configuration updated.")
    print(
        f"auto_lock_seconds={cfg.auto_lock_seconds}\n"
        f"clipboard_clear_seconds={cfg.clipboard_clear_seconds}\n"
        f"default_password_length={cfg.default_password_length}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultguard",
        description="VaultGuard - Local Linux Password Manager with Per-Service Vaults",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Custom VaultGuard data directory (default: ~/.local/share/vaultguard)",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("init", help="Initialize VaultGuard with a master password")

    p_gen = sub.add_parser("generate", help="Generate a strong random password")
    p_gen.add_argument("-l", "--length", type=int, default=None)
    p_gen.add_argument("--no-upper", action="store_true")
    p_gen.add_argument("--no-lower", action="store_true")
    p_gen.add_argument("--no-digits", action="store_true")
    p_gen.add_argument("--no-symbols", action="store_true")
    p_gen.add_argument("--no-ambiguous", action="store_true")
    p_gen.add_argument("-c", "--copy", action="store_true")

    p_add = sub.add_parser("add", help="Store a password in a service-isolated vault")
    p_add.add_argument("-s", "--service", required=True, help="Service or application name")
    p_add.add_argument("-u", "--username", required=True, help="Username or email")
    p_add.add_argument("-d", "--domain", action="append", help="Associated web domain (repeatable)")
    p_add.add_argument("--category", choices=["web", "app"], default="web")
    p_add.add_argument("--label", default="")
    p_add.add_argument("--notes", default="")
    p_add.add_argument("--url", default="")
    p_add.add_argument("-g", "--generate", action="store_true", help="Auto-generate a strong password")
    p_add.add_argument("-l", "--length", type=int, default=None)
    p_add.add_argument("-c", "--copy", action="store_true")

    p_edit = sub.add_parser("edit", help="Edit an existing credential in its isolated vault")
    p_edit.add_argument("service", help="Service name, domain, or ID")
    p_edit.add_argument("--entry-id", default=None, help="Entry ID to edit")
    p_edit.add_argument("-u", "--username", default=None)
    p_edit.add_argument("--change-password", action="store_true", help="Prompt for a new password")
    p_edit.add_argument("-g", "--generate", action="store_true", help="Generate a new strong password")
    p_edit.add_argument("-l", "--length", type=int, default=None)
    p_edit.add_argument("--label", default=None)
    p_edit.add_argument("--notes", default=None)
    p_edit.add_argument("-d", "--domain", action="append", default=None)
    p_edit.add_argument("-c", "--copy", action="store_true")

    p_list = sub.add_parser("list", help="List stored services (masked with random asterisks)")
    p_list.add_argument("-s", "--service", default=None)

    p_get = sub.add_parser("get", help="Retrieve credential for a service")
    p_get.add_argument("service", help="Service name, domain, or ID")
    p_get.add_argument("-u", "--username", default=None)
    p_get.add_argument("-r", "--reveal", action="store_true", help="Print plaintext password")
    p_get.add_argument("-c", "--copy", action="store_true", help="Copy password to clipboard")

    p_del = sub.add_parser("delete", help="Delete a credential or entire service vault")
    p_del.add_argument("service", help="Service name, domain, or ID")
    p_del.add_argument("--entry-id", default=None, help="Delete a single entry ID instead of the whole service")

    sub.add_parser("change-master", help="Change master password and re-encrypt all isolated vaults")

    p_bak = sub.add_parser("backup", help="Export all isolated vaults to an encrypted .vgbackup file")
    p_bak.add_argument("output", help="Output backup file path (e.g., vaultguard.vgbackup)")

    p_res = sub.add_parser("restore", help="Restore isolated vaults from an encrypted .vgbackup file")
    p_res.add_argument("backup", help="Path to encrypted .vgbackup file")

    p_cfg = sub.add_parser("config", help="View or update VaultGuard security settings")
    p_cfg.add_argument("--timeout", type=int, default=None, help="Auto-lock timeout in seconds (10-3600)")
    p_cfg.add_argument("--clipboard-clear", type=int, default=None, help="Clipboard auto-clear seconds (5-300)")
    p_cfg.add_argument("--password-length", type=int, default=None, help="Default generated password length (12-64)")

    sub.add_parser("gui", help="Launch the VaultGuard Linux Desktop GUI")
    p_nh = sub.add_parser("native-host", help="Run the browser Native Messaging host (internal)")
    p_nh.add_argument("browser_args", nargs="*", help=argparse.SUPPRESS)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    storage = VaultStorage(data_dir=args.data_dir)

    if args.command is None or args.command == "gui":
        from .gui import launch_gui
        return launch_gui(data_dir=args.data_dir)

    if args.command == "native-host":
        from .native_host import run_native_host
        return run_native_host(data_dir=args.data_dir)

    handlers = {
        "init": cmd_init,
        "generate": cmd_generate,
        "add": cmd_add,
        "edit": cmd_edit,
        "list": cmd_list,
        "get": cmd_get,
        "delete": cmd_delete,
        "change-master": cmd_change_master,
        "backup": cmd_backup,
        "restore": cmd_restore,
        "config": cmd_config,
    }
    try:
        return handlers[args.command](storage, args)
    except (AuthenticationError, VaultNotInitializedError, VaultError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130
