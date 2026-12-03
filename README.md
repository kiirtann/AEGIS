# AEGIS — Guardian of your Digital Identity

A local Linux password manager with per-service isolated encrypted vaults, a PySide6 desktop GUI, a CLI, and a Manifest V3 browser extension connected via Native Messaging.

## Features

- **Per-Service Isolation**: Each service or application is stored in its own encrypted `.aegisvault` file (`0600` permissions) under `~/.local/share/aegis/vaults/` with a unique salt, nonce, and service-bound AAD.
- **Cryptography**: `scrypt` (`N=32768, r=8, p=1`) key derivation + `AES-256-GCM` authenticated encryption, plus `X25519 + HKDF-SHA256 + AES-256-GCM` sealed boxes for saving new browser logins while locked without storing plaintext.
- **Master Password & Masking**: Viewing, copying, autofilling, editing, or deleting stored passwords requires unlocking with the master password. While locked, passwords render as a random number of `*` characters.
- **Session & Clipboard Security**: Configurable idle auto-lock timeout, failed-attempt exponential backoff, and clipboard auto-clear on timer or lock/exit.
- **Backup & Key Rotation**: Atomic master-password rotation across all isolated vaults and encrypted `.aegisbackup` export/restore.
- **Browser Extension**: Inline password-field suggestion icon (with Password + Confirm Password sync), auto-detection of new logins/registrations, matched-site badge count, and live sync with the desktop app.

## Installation (Linux)

### Desktop Launcher & CLI Command
```bash
python3 scripts/install_linux_app.py
```
Installs `~/.local/bin/aegis` and `~/.local/share/applications/aegis.desktop`. Run with `--uninstall` to remove.

### Browser Extension (Brave / Chrome / Chromium)
1. Open `brave://extensions` (or `chrome://extensions`), enable **Developer mode**, click **Load unpacked**, and select `extension/`.
2. Register the Native Messaging host with the extension ID:
   ```bash
   python3 scripts/install_native_host.py --chrome-extension-id <EXTENSION_ID>
   ```
3. Reload the extension in the browser.

### Browser Extension (Firefox)
1. Run `python3 scripts/install_native_host.py`.
2. Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → select `extension/manifest.json`.

## Usage

```bash
# Desktop GUI
aegis

# CLI
aegis init
aegis generate -l 22 --copy
aegis add -s GitHub -u user@example.com -d github.com --generate
aegis list
aegis get GitHub --copy
aegis edit GitHub --generate --copy
aegis change-master
aegis backup ~/aegis-backup.aegisbackup
aegis restore ~/aegis-backup.aegisbackup
aegis config --timeout 120 --clipboard-clear 20 --password-length 22
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```
