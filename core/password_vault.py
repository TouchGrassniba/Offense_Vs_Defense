"""
password_vault.py — sisi PERTAHANAN.

Meniru inti kriptografi proyek `password-manager` di repo:

  master password --(Argon2id)--> kunci 32 byte --(AES-256-GCM)--> ciphertext

Dua gagasan penting:
  1. Argon2id sengaja LAMBAT dan butuh banyak memori (memory-hard). Setiap
     tebakan harus membayar ongkos yang sama. Bandingkan "detik per derivasi"
     di sini dengan "tebakan per detik" di panel cracker — selisihnya raksasa.
  2. AES-GCM adalah AEAD: ia menjaga kerahasiaan DAN integritas. Kalau
     ciphertext atau nonce diubah satu byte saja, dekripsi gagal total.

Catatan: kita TIDAK membedakan "password salah" dari "data dirusak" —
keduanya memunculkan error yang sama, supaya penyerang tidak dapat petunjuk.
"""

from __future__ import annotations

import base64
import json
import os
import time

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Parameter Argon2id — sama dengan default proyek repo.
ARGON2_TIME_COST = 3        # jumlah iterasi
ARGON2_MEMORY_KIB = 65536   # 64 MiB
ARGON2_PARALLELISM = 4      # jumlah lane
KEY_LENGTH = 32             # 256-bit untuk AES-256
SALT_LENGTH = 16
NONCE_LENGTH = 12           # 96-bit, ukuran nonce yang disarankan untuk GCM


class VaultError(Exception):
    """Dekripsi gagal: password salah ATAU data dirusak (tak dibedakan)."""


def _derive_key(master: str, salt: bytes) -> tuple[bytes, float]:
    """Turunkan kunci 32 byte dari master password. Kembalikan (kunci, durasi)."""
    start = time.perf_counter()
    key = hash_secret_raw(
        secret=master.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=KEY_LENGTH,
        type=Type.ID,
    )
    return key, time.perf_counter() - start


def encrypt(master: str, plaintext: str) -> dict:
    """Enkripsi satu rahasia. Kembalikan blob + statistik untuk ditampilkan."""
    salt = os.urandom(SALT_LENGTH)      # salt baru tiap kali
    nonce = os.urandom(NONCE_LENGTH)    # nonce baru tiap kali — WAJIB unik di GCM
    key, kdf_seconds = _derive_key(master, salt)

    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)

    # Bungkus semua yang perlu untuk dekripsi (salt + nonce + ciphertext)
    # jadi satu string Base64, seperti satu "baris vault".
    blob = base64.b64encode(salt + nonce + ciphertext).decode("ascii")

    return {
        "blob": blob,
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "ciphertext_hex": ciphertext.hex(),
        "kdf_seconds": round(kdf_seconds, 4),
        "kdf_rate": round(1.0 / kdf_seconds, 2) if kdf_seconds > 0 else 0,
        "params": {
            "kdf": "Argon2id",
            "time_cost": ARGON2_TIME_COST,
            "memory_mib": ARGON2_MEMORY_KIB // 1024,
            "parallelism": ARGON2_PARALLELISM,
            "cipher": "AES-256-GCM",
        },
    }


def decrypt(master: str, blob: str) -> dict:
    """Dekripsi blob Base64. Angkat VaultError kalau gagal (apa pun sebabnya)."""
    try:
        raw = base64.b64decode(blob.strip(), validate=True)
    except Exception as exc:  # noqa: BLE001 - sengaja seragam
        raise VaultError("Blob tidak valid.") from exc

    if len(raw) < SALT_LENGTH + NONCE_LENGTH + 16:
        raise VaultError("Blob terlalu pendek untuk berisi data yang sah.")

    salt = raw[:SALT_LENGTH]
    nonce = raw[SALT_LENGTH:SALT_LENGTH + NONCE_LENGTH]
    ciphertext = raw[SALT_LENGTH + NONCE_LENGTH:]
    key, _ = _derive_key(master, salt)

    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception as exc:  # InvalidTag dsb. — jangan bocorkan bedanya
        raise VaultError(
            "Dekripsi gagal: master password salah ATAU data telah diubah. "
            "(Keduanya sengaja tidak dibedakan.)"
        ) from exc

    return {"plaintext": plaintext.decode("utf-8", errors="replace")}
