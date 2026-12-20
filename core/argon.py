"""
argon.py — sisi PERTAHANAN dengan Argon2id.

Dua hal:
  1. make(password)      -> simpan password sebagai hash Argon2id ($argon2id$...)
  2. bruteforce(hash, …) -> serang hash Argon2id dengan brute force

Inilah inti demo: brute force yang di hash cepat secepat kilat, di Argon2id
jadi merangkak. Setiap tebakan harus menjalankan Argon2id (lambat + boros
memori), jadi serangan brute force praktis tak akan selesai ("hampir anti
crack"). Karena itu brute force Argon2id DIBATASI waktu — kalau tidak, satu
permintaan web bisa berjalan bertahun-tahun. Hasil melaporkan kecepatan nyata
lalu mengekstrapolasi berapa lama untuk menjebol seluruh ruang kunci.

Argon2id dipakai LANGSUNG pada password (cara yang benar, sama seperti proyek
password-manager di repo acuan), bukan membungkus hash lama.
"""

from __future__ import annotations

import hashlib
import itertools
import time

from argon2 import PasswordHasher

from core.hash_cracker import CHARSETS, BRUTEFORCE_MAX_LENGTH, human_time, keyspace_upto

# Parameter Argon2id — sama dengan proyek password-manager (64 MiB, t=3, p=4).
PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)

# Batas waktu serangan (detik). HANYA untuk Argon2id, supaya web tidak macet
# bertahun-tahun; justru lambatnya inilah yang mau ditunjukkan.
ARGON_BUDGET = 6.0


def _inner(password: str, inner_algo: str | None) -> str:
    """Isi yang masuk ke Argon2id. Tanpa inner_algo: password apa adanya (langsung).
    Dengan inner_algo ('md5'/'sha256'): hash cepat lebih dulu (pembungkusan)."""
    if inner_algo:
        return hashlib.new(inner_algo, password.encode("utf-8")).hexdigest()
    return password


def _label(inner_algo: str | None) -> str:
    return f"Argon2id (bungkus {inner_algo.upper()})" if inner_algo else "Argon2id (langsung)"


def make(password: str, inner_algo: str | None = None) -> str:
    """Simpan password sebagai Argon2id. inner_algo='md5'/'sha256' untuk membungkus
    hash cepat lebih dulu: Argon2id(inner(password))."""
    return PH.hash(_inner(password, inner_algo))


def bruteforce(argon_hash: str, charset_name: str = "lower", max_length: int = 4,
               inner_algo: str | None = None) -> dict:
    """Brute force sebuah hash Argon2id, dibatasi waktu ARGON_BUDGET.
    inner_algo harus cocok dengan cara hash itu dibuat (langsung vs bungkus)."""
    charset = CHARSETS.get(charset_name, CHARSETS["lower"])
    max_length = min(max_length, BRUTEFORCE_MAX_LENGTH)

    start = time.perf_counter()
    attempts = 0
    found = None
    stopped = False
    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            if time.perf_counter() - start > ARGON_BUDGET:
                stopped = True
                break
            attempts += 1
            word = "".join(combo)
            try:
                PH.verify(argon_hash, _inner(word, inner_algo))
                found = word
                break
            except Exception:
                continue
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
        "algorithm": _label(inner_algo),
        "charset_size": len(charset),
        "max_length": max_length,
        "keyspace": keyspace,
        "est_exhaust": human_time(est) if est else "-",
        "slow": True,
        "stopped": stopped,
        "budget": ARGON_BUDGET,
    }
