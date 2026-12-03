# AEGIS — Guardian of your Digital Identity

AEGIS is a local Linux password manager featuring **per-service isolated encrypted vaults**, a **strong CSPRNG password generator**, **random-length asterisk masking** when locked, **X25519 public-key passwordless saving**, **failed-login rate limiting**, **encrypted backups**, **atomic master-password rotation**, a **1Password-inspired PySide6 desktop GUI**, a **CLI**, and a **cross-browser Manifest V3 extension** (Chrome, Brave, Chromium, Firefox) connected via **Native Messaging**.

## Security Architecture

- **Per-Service Isolation**: Every application or website has its own separate encrypted vault file under `~/.local/share/vaultguard/vaults/<service_id>.vgvault` (`0600` permissions). Each file uses a unique random salt, unique AES-256-GCM nonce, and binds its ciphertext to its `service_id` via Additional Authenticated Data (AAD).
- **Strong Encryption**: `scrypt` memory-hard KDF (`N=32768, r=8, p=1`) + `AES-256-GCM` authenticated encryption.
- **Passwordless Saving via X25519 Sealed Boxes**: Saving a new login from the browser extension while locked encrypts the credential using AEGIS's **X25519 public key** (`X25519 + HKDF-SHA256 + AES-256-GCM`) — zero plaintext hits disk, and **viewing, copying, autofilling, editing, or deleting** still strictly requires your Master Password to decrypt the X25519 private key.
- **Master Password & Random-Asterisk Masking**: Without unlocking with the master password, no secrets are decrypted and every stored password displays as a **random number of asterisks** (configurable range, default 8–20 `*`), hiding even the password's real length.
- **Hardened Session**: Configurable auto-lock timeout (default 120s), exponential backoff rate limiting after consecutive failed unlock attempts, and immediate clipboard clearing on Lock or app exit.
- **Atomic Master Password Change & Encrypted Backups**: Re-encrypt all isolated vaults atomically with a new master password, or export/restore everything via a single AES-256-GCM encrypted `.vgbackup` archive.
- **Zero Browser Storage**: The browser extension stores no passwords; it communicates locally over Native Messaging and syncs live with the desktop GUI.

## Quick Start (Linux)

### 1. Install the `aegis` Command & Desktop Menu Launcher
```bash
python3 scripts/install_linux_app.py
```
This installs `~/.local/bin/aegis` and adds **AEGIS** to your Linux application menu. (Use `--uninstall` to remove.)

### 2. Launch the Desktop GUI
```bash
aegis
# or directly without installing:
python3 -m vaultguard gui
```

### 3. CLI Usage
```bash
# Initialize master password
aegis init

# Generate a strong 24-character password and copy to clipboard
aegis generate -l 24 --copy

# Store a credential in its own isolated service vault (auto-generated password)
aegis add -s GitHub -u alice@example.com -d github.com --generate

# List stored services (shows random number of asterisks without unlocking)
aegis list

# Retrieve / copy a password (requires master password)
aegis get GitHub --copy
aegis get GitHub --reveal

# Edit an existing credential (rotate password, update username/label/domains)
aegis edit GitHub --generate --copy

# Change master password (atomically re-encrypts every isolated service vault)
aegis change-master

# Encrypted backup & restore
aegis backup ~/aegis-backup.vgbackup
aegis restore ~/aegis-backup.vgbackup

# View or change security settings
aegis config --timeout 120 --clipboard-clear 20 --password-length 24
```

## Browser Extension Setup (Brave / Chrome / Chromium / Firefox)

- **Inline AEGIS Shield Icon**: Appears inside empty password fields on registration/sign-up pages and new websites; click to generate a strong password and fill both **Password** and **Confirm Password** in sync.
- **Auto-Detect & One-Click Save**: Detects new logins/registrations (surviving redirects) and offers a floating closed-Shadow-DOM **Save to AEGIS** banner with no Master Password required to save.
- **Matched-Site Badge**: Shows the number of saved accounts for the active domain right on the toolbar icon.

### Brave / Chrome / Chromium
1. Open `brave://extensions` (or `chrome://extensions`), enable **Developer mode**, click **Load unpacked**, and select the `extension/` folder.
2. Copy the 32-character **Extension ID**.
3. Register the Native Messaging host:
   ```bash
   python3 scripts/install_native_host.py --chrome-extension-id <YOUR_EXTENSION_ID>
   ```
4. Reload the extension once in `brave://extensions`.

### Firefox
1. Run:
   ```bash
   python3 scripts/install_native_host.py
   ```
2. Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → select `extension/manifest.json`.

## Running Tests
```bash
python3 -m unittest discover -s tests -v
```
