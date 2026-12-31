"""
Cryptographic logic for Key Exchange Visualizer.
Uses Python match-case to select between 'symmetric' and 'dh' (Diffie-Hellman) modes.
All message encryption/decryption uses real AES-256-GCM from the `cryptography` library.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import secrets
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# Common primes in [5, 10007] for educational random generation
DEMO_PRIMES = [
    23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
    173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241,
]

HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")

DEFAULT_DH = {
    "p": 23,
    "g": 5,
    "a": 6,
    "b": 15,
    "message": "Meet at library 4pm",
}

DEFAULT_SYMMETRIC = {
    "master_key": "7A9F2C8E4B1D6053A8E2F91C4D7B0635",
    "session_key": "3E1B94D0F2A7C65819E4B0D7A3F6C28E",
    "message": "Meet at library 4pm",
}


class FieldValidationError(ValueError):
    """Validation error tied to a specific input field."""

    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field


def is_prime(n: int) -> bool:
    """Return True if integer n is a prime number."""
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def derive_aes_key(value: str | int) -> bytes:
    """Derive a 32-byte (256-bit) AES key from any secret value using SHA-256."""
    return hashlib.sha256(str(value).encode("utf-8")).digest()


def _format_hex_bytes(data: bytes, limit: int = 16) -> str:
    """Format raw bytes as readable space-separated hex (e.g., 0x4F 0x67 ...)."""
    chunk = data[:limit]
    text = " ".join(f"0x{b:02X}" for b in chunk)
    if len(data) > limit:
        text += " ..."
    return text


def aes_gcm_encrypt(key_bytes: bytes, plaintext: str) -> dict[str, str]:
    """Encrypt plaintext with AES-256-GCM using a random 12-byte nonce."""
    nonce = os.urandom(12)
    aesgcm = AESGCM(key_bytes)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return {
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "ciphertext_hex": _format_hex_bytes(ciphertext),
        "nonce_hex": _format_hex_bytes(nonce),
    }


def aes_gcm_decrypt(key_bytes: bytes, nonce_b64: str, ciphertext_b64: str) -> str:
    """Decrypt an AES-256-GCM ciphertext back to UTF-8 plaintext."""
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    aesgcm = AESGCM(key_bytes)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")


def generate_random_params(mode: str) -> dict[str, Any]:
    """Generate valid random educational parameters for the selected mode."""
    match mode.lower():
        case "dh" | "diffie-hellman":
            p = secrets.choice(DEMO_PRIMES)
            g = secrets.randbelow(min(p - 3, 12)) + 2
            a = secrets.randbelow(p - 2) + 1
            b = secrets.randbelow(p - 2) + 1
            return {"mode": "Diffie-Hellman", "p": p, "g": g, "a": a, "b": b}
        case "symmetric":
            # Exactly 32 hex characters (16 random bytes each)
            master_key = secrets.token_hex(16).upper()
            session_key = secrets.token_hex(16).upper()
            return {"mode": "Symmetric", "master_key": master_key, "session_key": session_key}
        case _:
            raise ValueError(f"Unsupported mode: {mode}")


def run_exchange(mode: str, params: dict[str, Any]) -> dict[str, Any]:
    """
    Execute a full key exchange and message encryption/decryption simulation.
    Uses Python match-case to dispatch between 'symmetric' and 'dh'.
    """
    message = str(params.get("message", "")).strip()
    if not message:
        message = "Meet at library 4pm"

    match mode.lower():
        case "symmetric":
            master_key_str = str(params.get("master_key", "")).strip().upper()
            session_key_str = str(params.get("session_key", "")).strip().upper()

            if not HEX32_RE.match(master_key_str):
                raise FieldValidationError(
                    "master_key",
                    f"Master key must be exactly 32 hex characters (0-9, A-F). Got {len(master_key_str)}.",
                )
            if not HEX32_RE.match(session_key_str):
                raise FieldValidationError(
                    "session_key",
                    f"Session key must be exactly 32 hex characters (0-9, A-F). Got {len(session_key_str)}.",
                )

            # Derive 256-bit AES key from the pre-shared master key
            master_aes_key = derive_aes_key(master_key_str)

            # Alice encrypts the session key with the master key
            enc_session = aes_gcm_encrypt(master_aes_key, session_key_str)

            # Bob decrypts the session key using his copy of the master key
            bob_session_key_str = aes_gcm_decrypt(
                master_aes_key,
                enc_session["nonce_b64"],
                enc_session["ciphertext_b64"],
            )

            # Both derive the AES-256 session key via SHA-256
            alice_msg_key = derive_aes_key(session_key_str)
            bob_msg_key = derive_aes_key(bob_session_key_str)

            # Alice encrypts the user's message; Bob decrypts it
            enc_msg = aes_gcm_encrypt(alice_msg_key, message)
            decrypted_msg = aes_gcm_decrypt(
                bob_msg_key,
                enc_msg["nonce_b64"],
                enc_msg["ciphertext_b64"],
            )

            keys_match = session_key_str == bob_session_key_str

            return {
                "mode": "Symmetric",
                "master_key": master_key_str,
                "alice_session_key": session_key_str,
                "bob_session_key": bob_session_key_str,
                "keys_match": keys_match,
                "encrypted_session_key_hex": enc_session["ciphertext_hex"],
                "encrypted_session_key_b64": enc_session["ciphertext_b64"],
                "session_nonce_hex": enc_session["nonce_hex"],
                "aes_key_hex": alice_msg_key.hex()[:16].upper() + "...",
                "message": message,
                "ciphertext_hex": enc_msg["ciphertext_hex"],
                "ciphertext_b64": enc_msg["ciphertext_b64"],
                "msg_nonce_hex": enc_msg["nonce_hex"],
                "decrypted_message": decrypted_msg,
                "public_values": f"E(K_master) = {enc_session['ciphertext_hex'][:24]}",
                "private_shared_demo": (
                    f"[DEMO ONLY] Master={master_key_str[:12]}..., Session={session_key_str[:12]}..., "
                    f"SHA256={alice_msg_key.hex()[:12]}..."
                ),
            }

        case "dh" | "diffie-hellman":
            def _parse_int(key: str) -> int:
                raw = params.get(key)
                try:
                    return int(str(raw).strip())
                except (TypeError, ValueError) as exc:
                    raise FieldValidationError(key, f"{key} must be a whole integer.") from exc

            p = _parse_int("p")
            if p < 5 or p > 10007 or not is_prime(p):
                raise FieldValidationError(
                    "p",
                    f"p must be a prime number between 5 and 10007 (got {p}).",
                )

            g = _parse_int("g")
            if g < 2 or g > p - 2:
                raise FieldValidationError(
                    "g",
                    f"g must be between 2 and {p - 2} (got {g}).",
                )

            a = _parse_int("a")
            if a < 1 or a > p - 2:
                raise FieldValidationError(
                    "a",
                    f"a must be between 1 and {p - 2} (got {a}).",
                )

            b = _parse_int("b")
            if b < 1 or b > p - 2:
                raise FieldValidationError(
                    "b",
                    f"b must be between 1 and {p - 2} (got {b}).",
                )

            # Compute public values A = g^a mod p and B = g^b mod p
            A = pow(g, a, p)
            B = pow(g, b, p)

            # Compute shared secrets sA = B^a mod p and sB = A^b mod p
            s_alice = pow(B, a, p)
            s_bob = pow(A, b, p)

            # Derive 256-bit AES keys using SHA-256
            alice_aes_key = derive_aes_key(s_alice)
            bob_aes_key = derive_aes_key(s_bob)

            # Alice encrypts the user's message; Bob decrypts it
            enc_msg = aes_gcm_encrypt(alice_aes_key, message)
            decrypted_msg = aes_gcm_decrypt(
                bob_aes_key,
                enc_msg["nonce_b64"],
                enc_msg["ciphertext_b64"],
            )

            keys_match = (s_alice == s_bob) and (alice_aes_key == bob_aes_key)

            return {
                "mode": "Diffie-Hellman",
                "p": p,
                "g": g,
                "a": a,
                "b": b,
                "A": A,
                "B": B,
                "alice_secret": s_alice,
                "bob_secret": s_bob,
                "keys_match": keys_match,
                "aes_key_hex": alice_aes_key.hex()[:16].upper() + "...",
                "message": message,
                "ciphertext_hex": enc_msg["ciphertext_hex"],
                "ciphertext_b64": enc_msg["ciphertext_b64"],
                "msg_nonce_hex": enc_msg["nonce_hex"],
                "decrypted_message": decrypted_msg,
                "public_values": f"p={p}, g={g}, A={A}, B={B}",
                "private_shared_demo": (
                    f"[DEMO ONLY] a={a}, b={b}, s={s_alice}, "
                    f"SHA256={alice_aes_key.hex()[:12]}..."
                ),
            }

        case _:
            raise ValueError(f"Unsupported mode: {mode}")
