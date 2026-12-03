"""Cryptographic primitives, password generator, and random-length asterisk masking."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import os
import secrets
import string
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# scrypt parameters (RFC 7914 recommended interactive/strong settings)
SCRYPT_N = 2**15  # 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024  # 64 MiB
KEY_LEN = 32  # 256-bit AES key
SALT_LEN = 16
NONCE_LEN = 12

AMBIGUOUS_CHARS = set("Il1O0|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"


class CryptoError(Exception):
    """Raised when encryption, decryption, or authentication fails."""


def derive_key(
    master_password: str,
    salt: bytes,
    *,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> bytes:
    """Derive a 256-bit key from the master password and salt using scrypt."""
    if not master_password:
        raise CryptoError("Master password cannot be empty.")
    return hashlib.scrypt(
        master_password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=SCRYPT_MAXMEM,
        dklen=KEY_LEN,
    )


def create_master_verifier(master_password: str) -> dict:
    """Create a salted scrypt verifier record + X25519 sealed-box keypair for locked saving."""
    salt = os.urandom(SALT_LEN)
    derived = derive_key(master_password, salt)
    # Store a second-round hash of the derived key as the verifier
    verifier = hashlib.sha256(b"vaultguard-master-verify:" + derived).digest()
    keypair = create_sealed_keypair(master_password)
    return {
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt": base64.b64encode(salt).decode("ascii"),
        "verifier": base64.b64encode(verifier).decode("ascii"),
        **keypair,
    }


def create_sealed_keypair(master_password: str) -> dict:
    """Create an X25519 keypair: plaintext public key for locked writes, encrypted private key for reads."""
    priv = X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    enc_priv = encrypt_service_blob(priv_bytes, master_password, "__aegis_sealed_private_key__")
    return {
        "sealed_public_key": base64.b64encode(pub_bytes).decode("ascii"),
        "sealed_private_key": enc_priv,
    }


def decrypt_sealed_private_key(record: dict, master_password: str) -> X25519PrivateKey:
    """Decrypt the vault's X25519 private key using the master password."""
    enc_priv = record.get("sealed_private_key")
    if not enc_priv:
        raise CryptoError("Sealed private key missing from master record.")
    raw_priv = decrypt_service_blob(enc_priv, master_password, "__aegis_sealed_private_key__")
    return X25519PrivateKey.from_private_bytes(raw_priv)


def seal_service_entry(plaintext: bytes, public_key_b64: str, service_id: str) -> dict:
    """Encrypt an entry using ONLY the public key (X25519 + HKDF-SHA256 + AES-256-GCM)."""
    try:
        recipient_pub = X25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        ephemeral_priv = X25519PrivateKey.generate()
        ephemeral_pub_bytes = ephemeral_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        shared_secret = ephemeral_priv.exchange(recipient_pub)
        aad = f"vaultguard:v1:sealed:{service_id}".encode("utf-8")
        sym_key = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=ephemeral_pub_bytes,
            info=aad,
        ).derive(shared_secret)
        nonce = os.urandom(NONCE_LEN)
        ciphertext = AESGCM(sym_key).encrypt(nonce, plaintext, aad)
        return {
            "scheme": "X25519-HKDF-AES256GCM",
            "service_id": service_id,
            "ephemeral_pub": base64.b64encode(ephemeral_pub_bytes).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
    except Exception as exc:
        raise CryptoError(f"Failed to seal entry: {exc}") from exc


def unseal_service_entry(
    sealed_blob: dict,
    private_key: X25519PrivateKey,
    expected_service_id: str,
) -> bytes:
    """Decrypt a public-key sealed entry using the master-protected X25519 private key."""
    if sealed_blob.get("service_id") != expected_service_id:
        raise CryptoError("Sealed entry service ID mismatch.")
    try:
        ephemeral_pub_bytes = base64.b64decode(sealed_blob["ephemeral_pub"])
        ephemeral_pub = X25519PublicKey.from_public_bytes(ephemeral_pub_bytes)
        shared_secret = private_key.exchange(ephemeral_pub)
        aad = f"vaultguard:v1:sealed:{expected_service_id}".encode("utf-8")
        sym_key = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_LEN,
            salt=ephemeral_pub_bytes,
            info=aad,
        ).derive(shared_secret)
        nonce = base64.b64decode(sealed_blob["nonce"])
        ciphertext = base64.b64decode(sealed_blob["ciphertext"])
        return AESGCM(sym_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("Failed to authenticate sealed entry.") from exc
    except Exception as exc:
        raise CryptoError(f"Unable to unseal entry: {exc}") from exc


def verify_master_password(master_password: str, record: dict) -> bool:
    """Constant-time verification of a master password against its verifier record."""
    try:
        salt = base64.b64decode(record["salt"])
        expected = base64.b64decode(record["verifier"])
        derived = derive_key(
            master_password,
            salt,
            n=int(record.get("n", SCRYPT_N)),
            r=int(record.get("r", SCRYPT_R)),
            p=int(record.get("p", SCRYPT_P)),
        )
        candidate = hashlib.sha256(b"vaultguard-master-verify:" + derived).digest()
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


def encrypt_service_blob(
    plaintext: bytes,
    master_password: str,
    service_id: str,
) -> dict:
    """Encrypt a per-service payload using a unique salt, nonce, and service-bound AAD."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(master_password, salt)
    aad = f"vaultguard:v1:service:{service_id}".encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {
        "version": 1,
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "cipher": "AES-256-GCM",
        "service_id": service_id,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def decrypt_service_blob(
    blob: dict,
    master_password: str,
    expected_service_id: str,
) -> bytes:
    """Decrypt and authenticate a per-service vault blob."""
    if blob.get("service_id") != expected_service_id:
        raise CryptoError("Service ID mismatch: vault file does not belong to this service.")
    try:
        salt = base64.b64decode(blob["salt"])
        nonce = base64.b64decode(blob["nonce"])
        ciphertext = base64.b64decode(blob["ciphertext"])
        key = derive_key(
            master_password,
            salt,
            n=int(blob.get("n", SCRYPT_N)),
            r=int(blob.get("r", SCRYPT_R)),
            p=int(blob.get("p", SCRYPT_P)),
        )
        aad = f"vaultguard:v1:service:{expected_service_id}".encode("utf-8")
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("Decryption failed: invalid master password or tampered vault.") from exc
    except Exception as exc:
        raise CryptoError(f"Unable to decrypt service vault: {exc}") from exc


def random_asterisk_mask(min_len: int = 8, max_len: int = 20) -> str:
    """Return a random number of asterisks so the true password length is never leaked."""
    if min_len < 1 or max_len < min_len:
        raise ValueError("Invalid asterisk mask range.")
    count = min_len + secrets.randbelow(max_len - min_len + 1)
    return "*" * count


@dataclass
class PasswordPolicy:
    length: int = 22
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = False


def generate_strong_password(policy: Optional[PasswordPolicy] = None) -> str:
    """Generate a cryptographically strong, complex, random password."""
    cfg = policy or PasswordPolicy()
    if cfg.length < 8 or cfg.length > 128:
        raise ValueError("Password length must be between 8 and 128 characters.")

    pools: list[str] = []
    if cfg.use_upper:
        pools.append(string.ascii_uppercase)
    if cfg.use_lower:
        pools.append(string.ascii_lowercase)
    if cfg.use_digits:
        pools.append(string.digits)
    if cfg.use_symbols:
        pools.append(SYMBOLS)

    if not pools:
        raise ValueError("At least one character class must be enabled.")

    if cfg.exclude_ambiguous:
        pools = ["".join(ch for ch in pool if ch not in AMBIGUOUS_CHARS) for pool in pools]
        pools = [p for p in pools if p]

    if cfg.length < len(pools):
        raise ValueError("Password length is shorter than the number of selected character classes.")

    combined = "".join(pools)
    # Guarantee at least one character from each enabled class
    chars = [secrets.choice(pool) for pool in pools]
    chars.extend(secrets.choice(combined) for _ in range(cfg.length - len(chars)))

    # Fisher-Yates shuffle using CSPRNG
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def estimate_entropy_bits(password: str) -> float:
    """Estimate Shannon-style pool entropy in bits for display feedback."""
    if not password:
        return 0.0
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += len(SYMBOLS)
    if pool == 0:
        return 0.0
    return round(len(password) * math.log2(pool), 1)
