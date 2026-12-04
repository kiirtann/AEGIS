# AEGIS — Guardian of your Digital Identity

[![CI](https://github.com/kiirtann/AEGIS/actions/workflows/ci.yml/badge.svg)](https://github.com/kiirtann/AEGIS/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](https://www.python.org/)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-222222.svg)](https://www.kernel.org/)
[![Browser: Manifest V3](https://img.shields.io/badge/extension-Manifest%20V3-2563eb.svg)](extension/manifest.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-238636.svg)](LICENSE)

**AEGIS** is a local-first Linux password manager built around **per-service cryptographic vault isolation**. It combines a native PySide6 desktop GUI, a full-featured CLI, and a Manifest V3 browser extension (Brave, Chrome, Chromium, Firefox) connected over Browser Native Messaging — storing zero credentials in browser storage or the cloud.

![AEGIS Desktop Interface](docs/aegis-desktop.png)

---

## Architecture

```mermaid
flowchart LR
    subgraph Browser["Web Browser (Brave / Chrome / Firefox)"]
        CS["Content Script<br/>(Closed Shadow DOM UI)"]
        POP["Extension Popup"]
        BG["Background Worker"]
        CS <--> BG
        POP <--> BG
    end

    subgraph Linux["Local Linux Machine"]
        NH["Native Messaging Host<br/>(com.aegis.native · stdio IPC)"]
        GUI["PySide6 Desktop GUI"]
        CLI["CLI (aegis)"]
        CORE["Session & Crypto Engine<br/>(scrypt · AES-256-GCM · X25519)"]
        VAULTS[("Isolated Service Vaults<br/>~/.local/share/aegis/vaults/*.aegisvault")]

        BG <--> NH
        NH --> CORE
        GUI --> CORE
        CLI --> CORE
        CORE <--> VAULTS
    end
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full threat model, on-disk cryptographic formats, X25519 sealed-box design, and Native Messaging protocol specification.

---

## Key Features

- **Per-Service Isolated Vaults**: Each website or desktop application lives in its own encrypted `.aegisvault` file (`0600` permissions) under `~/.local/share/aegis/vaults/`, encrypted with a unique salt, unique nonce, and `service_id`-bound AAD to prevent cross-service tampering or vault substitution.
- **Strong Cryptography**: Memory-hard `scrypt` (`N=32768, r=8, p=1`) key derivation + `AES-256-GCM` authenticated encryption with atomic `fsync` + `os.replace` writes.
- **Passwordless Browser Saving (`X25519` Sealed Boxes)**: New credentials captured in the browser while AEGIS is locked are encrypted directly with the vault's `X25519` public key (`X25519 + HKDF-SHA256 + AES-256-GCM`). Viewing, copying, autofilling, editing, or deleting always requires the master password to decrypt the private key.
- **Random-Length Asterisk Masking**: While locked, passwords are never decrypted and render as a random count of `*` characters (configurable range, default `8–20`), concealing true password length.
- **Session & Clipboard Hardening**: Configurable idle auto-lock timeout, exponential backoff rate limiting on consecutive failed unlocks, and automatic Linux clipboard clearing (`wl-copy`, `xclip`, or `xsel`) on timer, lock, or exit.
- **Atomic Re-Keying & Encrypted Backups**: Change the master password across every isolated vault atomically, and export/restore all vaults via a single AES-256-GCM encrypted `.aegisbackup` archive.
- **Smart Browser Integration**: Inline shield icon inside password fields for strong password generation (coordinating Password + Confirm Password fields), automatic new-login detection across redirects, closed Shadow DOM overlays, matched-site badge counter, and live desktop GUI sync.

---

## Quick Start (Linux)

### 1. Prerequisites
- **Python 3.10+**
- **Linux clipboard utility** (for one-click copy + auto-clear): `xclip` or `xsel` (X11), or `wl-clipboard` (Wayland)

```bash
# Debian / Ubuntu / Parrot
sudo apt update && sudo apt install -y python3 python3-pip xclip

# Fedora
sudo dnf install -y python3 python3-pip xclip

# Arch Linux
sudo pacman -S python python-pip xclip
```

### 2. Clone & Install Dependencies
```bash
git clone https://github.com/kiirtann/AEGIS.git
cd AEGIS

# Optional: use a virtual environment
python3 -m venv .venv
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Launch AEGIS
```bash
python3 -m aegis gui
```
On first launch, AEGIS prompts you to create a master password and initializes `~/.local/share/aegis/`.

### 4. Optional: Install System Command & Desktop Menu Launcher
```bash
python3 scripts/install_linux_app.py
```
This installs `~/.local/bin/aegis` (make sure `~/.local/bin` is in your `PATH`), the app icon, and `~/.local/share/applications/aegis.desktop` so **AEGIS** appears in your application launcher. To remove:
```bash
python3 scripts/install_linux_app.py --uninstall
```

---

## Browser Extension Setup

### Brave / Chrome / Chromium
1. Open `brave://extensions` (or `chrome://extensions`).
2. Enable **Developer mode** (top-right), click **Load unpacked**, and select the `extension/` folder.
3. Copy the 32-character **Extension ID** from the AEGIS card.
4. Register the Native Messaging host:
   ```bash
   python3 scripts/install_native_host.py --chrome-extension-id <EXTENSION_ID>
   ```
5. Click **Reload (`↻`)** on the AEGIS card in `brave://extensions`.

### Firefox
1. Register the Firefox Native Messaging manifest:
   ```bash
   python3 scripts/install_native_host.py
   ```
2. Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → select `extension/manifest.json`.

---

## CLI Reference

```bash
# Initialize vault
aegis init

# Generate a strong random password and copy to clipboard (auto-clears)
aegis generate -l 24 --copy

# Store a credential in its own isolated service vault
aegis add -s GitHub -u user@example.com -d github.com --generate

# List stored services (shows random-length asterisks without unlocking)
aegis list

# Retrieve / copy a stored password (requires master password)
aegis get GitHub --copy
aegis get GitHub --reveal

# Rotate password or edit an existing credential
aegis edit GitHub --generate --copy

# Atomically rotate master password across all isolated vaults
aegis change-master

# Encrypted backup & restore
aegis backup ~/aegis-backup.aegisbackup
aegis restore ~/aegis-backup.aegisbackup

# View or update security settings
aegis config --timeout 120 --clipboard-clear 20 --password-length 22
```

*(If you did not install the `aegis` launcher, replace `aegis` with `python3 -m aegis`.)*

---

## Project Structure

```text
AEGIS/
├── aegis/
│   ├── crypto.py          # scrypt KDF, AES-256-GCM, X25519 sealed boxes, CSPRNG generator, asterisk masking
│   ├── storage.py         # Per-service isolated .aegisvault storage, atomic re-key, encrypted backups
│   ├── session.py         # Idle auto-lock timer, failed-attempt rate limiting, clipboard-on-lock hygiene
│   ├── config.py          # Persistent security preferences (config.json)
│   ├── clipboard.py       # Linux clipboard integration (wl-copy / xclip / xsel) with auto-clear
│   ├── models.py          # Service metadata, credential entries, and locked masked views
│   ├── gui.py             # PySide6 desktop GUI with live vault sync and security settings
│   ├── cli.py             # Command-line interface
│   └── native_host.py     # Browser Native Messaging stdio IPC host (com.aegis.native)
├── extension/
│   ├── manifest.json      # Cross-browser Manifest V3 manifest
│   ├── background.js      # Persistent native port, matched-site badge, in-memory capture queue
│   ├── content.js         # Autofill, inline shield icon, confirm-password sync, Shadow DOM save banner
│   ├── popup.html/css/js  # Extension toolbar popup
│   └── icons/             # Extension & app PNG icons
├── scripts/
│   ├── install_linux_app.py    # Installs ~/.local/bin/aegis and XDG .desktop launcher
│   └── install_native_host.py  # Registers Native Messaging manifests for Brave/Chrome/Chromium/Firefox
├── docs/
│   ├── ARCHITECTURE.md    # Cryptographic formats, IPC protocol, and threat model
│   └── aegis-desktop.png  # Desktop application screenshot
├── tests/
│   └── test_aegis.py      # End-to-end unit test suite
├── .github/workflows/ci.yml
├── pyproject.toml
├── requirements.txt
└── LICENSE
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Licensed under the [MIT License](LICENSE).
