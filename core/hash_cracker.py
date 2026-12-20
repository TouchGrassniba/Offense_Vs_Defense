"""
hash_cracker.py — sisi SERANGAN.

Memecah hash cepat (MD5/SHA-1/SHA-256/SHA-512) dengan dua cara, meniru
proyek `hash-cracker` (C++) di repo:

  - Serangan kamus (dictionary): coba setiap kata dari wordlist.
  - Serangan brute force: coba semua kombinasi karakter sampai panjang tertentu.

Mendukung salt dengan posisi prepend/append, persis seperti versi C++.

Pesan utamanya: MD5 dan SHA sangat CEPAT dihitung, jadi penyerang bisa
mencoba jutaan tebakan per detik. Itulah sebabnya hash cepat salah
dipakai untuk kata sandi. Bandingkan angka "tebakan/detik" di sini
dengan kecepatan Argon2id di panel password manager.
"""

from __future__ import annotations

import hashlib
import itertools
import string
import time

# Algoritma yang didukung, dipetakan ke konstruktor hashlib.
ALGORITHMS = {
    "MD5": hashlib.md5,
    "SHA-1": hashlib.sha1,
    "SHA-256": hashlib.sha256,
    "SHA-512": hashlib.sha512,
}

# Deteksi algoritma dari panjang hex (cracker hanya butuh yang cepat).
_LENGTH_TO_ALGO = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}

# Kumpulan karakter untuk brute force.
CHARSETS = {
    "lower": string.ascii_lowercase,
    "alpha": string.ascii_letters,
    "alnum": string.ascii_letters + string.digits,
    "digits": string.digits,
}

# Batas aman supaya permintaan web tidak menggantung selamanya.
BRUTEFORCE_TIME_LIMIT = 5.0   # detik
BRUTEFORCE_MAX_LENGTH = 5     # karakter


def detect_algorithm(target: str) -> str | None:
    """Tebak algoritma dari panjang hash. None kalau tidak dikenali."""
    return _LENGTH_TO_ALGO.get(len(target.strip()))


def _apply_salt(word: str, salt: str, position: str) -> str:
    if not salt:
        return word
    return salt + word if position == "prepend" else word + salt


def _hash(word: str, algo: str) -> str:
    return ALGORITHMS[algo](word.encode("utf-8")).hexdigest()


def dictionary_attack(target: str, algo: str, words: list[str],
                      salt: str = "", position: str = "prepend") -> dict:
    """Coba setiap kata dari daftar. Kembalikan hasil + statistik."""
    target = target.strip().lower()
    start = time.perf_counter()
    attempts = 0
    for word in words:
        attempts += 1
        candidate = _apply_salt(word, salt, position)
        if _hash(candidate, algo) == target:
            elapsed = time.perf_counter() - start
            return _result(True, word, attempts, elapsed, "kamus")
    elapsed = time.perf_counter() - start
    return _result(False, None, attempts, elapsed, "kamus")


def bruteforce_attack(target: str, algo: str, charset_name: str = "lower",
                      max_length: int = 4, salt: str = "", position: str = "prepend") -> dict:
    """Coba semua kombinasi sampai max_length, dibatasi waktu & panjang."""
    target = target.strip().lower()
    charset = CHARSETS.get(charset_name, CHARSETS["lower"])
    max_length = min(max_length, BRUTEFORCE_MAX_LENGTH)

    start = time.perf_counter()
    attempts = 0
    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            attempts += 1
            # Cek batas waktu setiap 50.000 percobaan (hemat ongkos time()).
            if attempts % 50_000 == 0 and time.perf_counter() - start > BRUTEFORCE_TIME_LIMIT:
                elapsed = time.perf_counter() - start
                res = _result(False, None, attempts, elapsed, "brute force")
                res["stopped"] = f"Dihentikan di batas {BRUTEFORCE_TIME_LIMIT}s."
                return res
            word = "".join(combo)
            candidate = _apply_salt(word, salt, position)
            if _hash(candidate, algo) == target:
                elapsed = time.perf_counter() - start
                return _result(True, word, attempts, elapsed, "brute force")
    elapsed = time.perf_counter() - start
    return _result(False, None, attempts, elapsed, "brute force")


def _result(found: bool, plaintext: str | None, attempts: int,
            elapsed: float, method: str) -> dict:
    rate = attempts / elapsed if elapsed > 0 else 0
    return {
        "found": found,
        "plaintext": plaintext,
        "attempts": attempts,
        "elapsed": round(elapsed, 4),
        "rate": int(rate),
        "method": method,
    }
