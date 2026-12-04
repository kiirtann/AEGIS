# AEGIS Architecture & Security Design

This document describes the cryptographic design, storage isolation model, IPC protocol, and threat model behind **AEGIS**.

---

## 1. System Overview

AEGIS keeps all secrets strictly local on Linux under `~/.local/share/aegis/` (`0700` directory, `0600` files). Three user interfaces operate against the same isolated storage layer:

1. **Linux Desktop GUI (`aegis/gui.py`)**: PySide6 desktop application with category navigation, per-service account grouping, random-length asterisk masking when locked, live disk sync, and security settings.
2. **CLI (`aegis/cli.py`)**: Scriptable terminal interface for initialization, credential CRUD, generation, master-password rotation, and encrypted backup/restore.
3. **Browser Extension (`extension/`) + Native Messaging Host (`aegis/native_host.py`)**: Cross-browser Manifest V3 extension (Brave, Chrome, Chromium, Firefox) that stores **zero** secrets in browser storage and communicates over length-prefixed JSON stdio IPC (`com.aegis.native`).

---

## 2. Per-Service Isolated Storage Model

Instead of storing every password in one monolithic ciphertext blob, AEGIS isolates each service or application in its own encrypted file:

```text
~/.local/share/aegis/                  # 0700
├── master.json                        # 0600  salted scrypt verifier + X25519 keypair
├── index.json                         # 0600  non-secret routing metadata (domains, usernames, labels)
├── config.json                        # 0600  user security preferences
├── aegis-native-host.sh               # 0755  Native Messaging launcher
└── vaults/                            # 0700
    ├── github_<hash8>.aegisvault      # 0600  unique salt, nonce, service-bound AAD
    ├── gmail_<hash8>.aegisvault       # 0600  unique salt, nonce, service-bound AAD
    └── slack_<hash8>.aegisvault       # 0600  unique salt, nonce, service-bound AAD
```

- **Atomic Writes**: Every file write uses `os.open(..., 0o600)` to a sibling `.tmp` file, `fsync()`, and `os.replace()` to avoid partial writes or transient world-readable permissions.
- **Selective Decryption**: Retrieving or autofilling credentials for `github.com` only reads and decrypts `github_<hash8>.aegisvault`. Other services remain untouched on disk.
- **Anti-Transplant Binding (AAD)**: Every ciphertext binds its owning `service_id` as AES-GCM Additional Authenticated Data (`aegis:v1:service:<service_id>` or `aegis:v1:sealed:<service_id>`). Moving or tampering with a vault file across services fails authentication immediately.

---

## 3. Cryptographic Primitives

### Master Password Verification (`master.json`)
- **KDF**: `scrypt` (`N = 32768`, `r = 8`, `p = 1`, 16-byte random salt, 32-byte derived key).
- **Verifier**: `SHA-256("aegis-master-verify:" || derived_key)`, checked with `hmac.compare_digest` (constant-time). The master password is never stored on disk.

### Per-Service Vault Encryption (`.aegisvault`)
- **Key Derivation**: Fresh 16-byte random salt per save → 256-bit `scrypt` key.
- **AEAD Cipher**: `AES-256-GCM` with a fresh 96-bit random nonce and `AAD = "aegis:v1:service:<service_id>"`.

### Passwordless Locked Saving (X25519 Sealed Boxes)
To allow the browser extension to save newly registered accounts **without** prompting for the master password — while guaranteeing zero plaintext ever hits disk — AEGIS provisions an **X25519** keypair in `master.json`:
- `sealed_public_key`: Raw 32-byte X25519 public key (base64).
- `sealed_private_key`: Raw 32-byte X25519 private key encrypted with the master password (`AES-256-GCM`, `AAD = "aegis:v1:service:__aegis_sealed_private_key__"`).

When saving while locked (`add_credential_sealed`):
1. Generate an ephemeral X25519 keypair.
2. Perform ECDH (`ephemeral_priv.exchange(recipient_pub)`).
3. Derive a 256-bit symmetric key via `HKDF-SHA256(salt=ephemeral_pub, info="aegis:v1:sealed:<service_id>")`.
4. Encrypt the JSON entry with `AES-256-GCM` and append to `sealed_entries` inside the service's `.aegisvault` file.

Reading, copying, autofilling, editing, or deleting any entry always requires unlocking with the master password to decrypt `sealed_private_key` and authenticate the ciphertext.

### Atomic Master Password Rotation
`change_master_password(old, new)` decrypts every isolated vault first to verify full integrity, stages all re-encrypted `.aegisvault.rekey` files (fresh salts, nonces, and new `master.json.rekey`), and atomically replaces them in sequence, rolling back staged files on any error.

### Encrypted Backups (`.aegisbackup`)
`export_encrypted_backup` bundles all services and entries into a single `AES-256-GCM` encrypted archive (`AAD = "aegis:v1:service:__aegis_backup__"`, `0600` permissions) that can be restored into a fresh or existing AEGIS installation.

---

## 4. Session Security & Masking

- **Idle Auto-Lock**: `VaultSession` tracks monotonic activity time and wipes the in-memory master password after the configured timeout (default `120s`).
- **Brute-Force Rate Limiting**: After `max_failed_attempts` consecutive wrong master passwords (default `3`), `VaultSession.unlock()` enforces exponential cooldowns (`2s, 4s, 8s, ...`, capped at `60s`), raising `RateLimitError`.
- **Random-Length Asterisk Masking**: Locked views generate a fresh random count of `*` characters (`secrets.randbelow` within configurable bounds, default `8–20`) so even true password length is concealed.
- **Clipboard Hygiene**: Copied secrets schedule automatic clearing (`wl-copy`, `xclip`, or `xsel`) after the configured delay (default `20s`) and are cleared immediately upon locking or closing AEGIS if the clipboard still holds the secret.

---

## 5. Browser Native Messaging Protocol (`com.aegis.native`)

Messages use Chrome/Firefox standard Native Messaging framing: a 4-byte native-endian unsigned length prefix (`struct.pack("=I", len)`) followed by UTF-8 JSON (capped at 1 MiB).

| Action | Requires Unlock | Description |
| :--- | :---: | :--- |
| `status` | No | Returns `{initialized, unlocked, remaining_seconds}` |
| `unlock` | Master PW | Verifies master password and starts idle session |
| `lock` | No | Clears in-memory session and copied clipboard |
| `generate_password` | No | Generates CSPRNG password using configured policy |
| `list_for_domain` | No | Returns domain-matched entries with random-length asterisks |
| `check_login_exists` | No | Checks whether `(domain, username)` is already saved |
| `get_credentials` | **Yes** | Decrypts only matching service vault(s) for autofill/copy/reveal |
| `add_credential` | No* | Saves unlocked normally, or sealed via X25519 public key when locked |

\* Requires prior vault initialization (with X25519 keypair in `master.json`).

Content script UI overlays (inline shield icon, password suggestion popover, and floating Save banner) are mounted inside **closed Shadow DOM** roots so host page CSS/JS cannot style-break or read them. Pending login captures live strictly in `background.js` memory (60s TTL, cleared on dismiss/save/tab close) and are never persisted to `chrome.storage` or `localStorage`.

---

## 6. Threat Model

**In Scope:**
- Offline disk theft / backup exposure (all credentials encrypted at rest with memory-hard KDF + AEAD).
- Cross-service tampering or vault substitution (per-service files + service-bound AAD).
- Shoulder surfing & password-length leakage when locked (random-length asterisk masking).
- Lingering clipboard exposure (timed auto-clear + immediate clear on lock/exit).
- Malicious website scripts inspecting extension popups/banners (closed Shadow DOM + zero browser storage).
- Local brute-force guessing against an active session (exponential backoff rate limiting).

**Out of Scope:**
- Compromised OS / root-level malware or keyloggers running under the same user account while unlocked.
- Hardware side-channel attacks or cold-boot RAM extraction while a session is actively unlocked.
