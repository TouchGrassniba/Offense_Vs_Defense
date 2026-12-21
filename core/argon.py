"""
argon.py — sisi PERTAHANAN dengan Argon2id.

Dua hal:
  1. make(value)         -> Argon2id atas sebuah string.
                            value = password  -> Argon2id langsung.
                            value = sebuah hash -> pembungkusan (bungkus hash).
                            Operasinya sama: Argon2id atas string yang diberi.
  2. bruteforce(hash, …) -> serang hash Argon2id dengan brute force.

Saat menyerang, cracker TIDAK diberi tahu konstruksinya. Ia OTOMATIS mencoba
beberapa kemungkinan untuk setiap tebakan: apakah hash ini Argon2id langsung
dari password, atau membungkus MD5/SHA-1/SHA-256/SHA-512 dari password. Yang
cocok dilaporkan.

Karena setiap tebakan menjalankan Argon2id (lambat + boros memori), brute force
praktis tak akan selesai. Maka serangan DIBATASI waktu, lalu kecepatannya
diekstrapolasi ke seluruh ruang kunci.
"""

from __future__ import annotations

import hashlib
import itertools
import time

from argon2 import PasswordHasher

from core.hash_cracker import CHARSETS, BRUTEFORCE_MAX_LENGTH, human_time, keyspace_upto

# Parameter Argon2id — sama dengan proyek password-manager (64 MiB, t=3, p=4).
PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)

# Batas waktu serangan (detik). HANYA untuk Argon2id; justru lambatnya yang
# ingin ditunjukkan, jadi kita ukur kecepatan lalu ekstrapolasi.
ARGON_BUDGET = 6.0

# Konstruksi yang dicoba otomatis untuk tiap tebakan.
_CONSTRUCTIONS = [
    ("langsung", lambda w: w),
    ("bungkus SHA-256", lambda w: hashlib.sha256(w.encode("utf-8")).hexdigest()),
    ("bungkus SHA-1", lambda w: hashlib.sha1(w.encode("utf-8")).hexdigest()),
    ("bungkus MD5", lambda w: hashlib.md5(w.encode("utf-8")).hexdigest()),
    ("bungkus SHA-512", lambda w: hashlib.sha512(w.encode("utf-8")).hexdigest()),
]


def make(value: str) -> str:
    """Argon2id atas sebuah string (password untuk 'langsung', atau sebuah hash
    untuk 'bungkus hash'). Operasinya identik — hanya isinya yang berbeda."""
    return PH.hash(value)


def _try_word(argon_hash: str, word: str) -> str | None:
    """Coba sebuah kata lewat tiap konstruksi. Kembalikan nama yang cocok, atau None."""
    for name, transform in _CONSTRUCTIONS:
        try:
            PH.verify(argon_hash, transform(word))
            return name
        except Exception:
            continue
    return None


def bruteforce(argon_hash: str, charset_name: str = "lower", max_length: int = 4) -> dict:
    """Brute force hash Argon2id, otomatis mencoba langsung vs pembungkusan.
    Dibatasi waktu ARGON_BUDGET."""
    charset = CHARSETS.get(charset_name, CHARSETS["lower"])
    max_length = min(max_length, BRUTEFORCE_MAX_LENGTH)

    start = time.perf_counter()
    attempts = 0
    found = None
    matched = None
    stopped = False
    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            if time.perf_counter() - start > ARGON_BUDGET:
                stopped = True
                break
            attempts += 1
            matched = _try_word(argon_hash, "".join(combo))
            if matched:
                found = "".join(combo)
                break
        if found or stopped:
            break

    elapsed = time.perf_counter() - start
    rate = attempts / elapsed if elapsed > 0 else 0
    keyspace = keyspace_upto(len(charset), max_length)
    est = keyspace / rate if rate > 0 else 0
    return {
        "found": found is not None,
        "plaintext": found,
        "attempts": attempts,
        "elapsed": round(elapsed, 4),
        "rate": rate,
        "algorithm": f"Argon2id ({matched})" if matched else "Argon2id",
        "charset_size": len(charset),
        "max_length": max_length,
        "keyspace": keyspace,
        "est_exhaust": human_time(est) if est else "-",
        "slow": True,
        "stopped": stopped,
        "budget": ARGON_BUDGET,
        "mode": "bruteforce",
    }


def dictionary(argon_hash: str, words: list[str]) -> dict:
    """Serangan kamus terhadap hash Argon2id, otomatis mencoba langsung vs
    pembungkusan. Dibatasi waktu ARGON_BUDGET karena tiap kata sangat mahal."""
    start = time.perf_counter()
    attempts = 0
    found = None
    matched = None
    stopped = False
    for word in words:
        if time.perf_counter() - start > ARGON_BUDGET:
            stopped = True
            break
        attempts += 1
        matched = _try_word(argon_hash, word)
        if matched:
            found = word
            break

    elapsed = time.perf_counter() - start
    rate = attempts / elapsed if elapsed > 0 else 0
    total = len(words)
    est = total / rate if rate > 0 else 0
    return {
        "found": found is not None,
        "plaintext": found,
        "attempts": attempts,
        "elapsed": round(elapsed, 4),
        "rate": rate,
        "algorithm": f"Argon2id ({matched})" if matched else "Argon2id",
        "total": total,
        "est_exhaust": human_time(est) if est else "-",
        "slow": True,
        "stopped": stopped,
        "budget": ARGON_BUDGET,
        "mode": "dictionary",
    }
