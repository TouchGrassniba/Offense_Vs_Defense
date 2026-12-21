"""
hash_cracker.py — sisi SERANGAN untuk hash cepat (MD5/SHA).

Fokus demo: serangan BRUTE FORCE, yaitu mencoba semua kombinasi karakter
sampai panjang tertentu. Tidak ada wordlist. Brute force di sini TANPA batas
waktu — hanya dibatasi panjang maksimal. Target yang tidak ketemu pada panjang
pendek bisa berjalan sangat lama; hentikan server (Ctrl+C) bila perlu.

Modul ini juga menyediakan penghitung ruang kunci (keyspace) dan pemformat
waktu yang dipakai bersama oleh modul argon.
"""

from __future__ import annotations

import hashlib
import itertools
import string
import time

# Algoritma hash cepat yang didukung, dipetakan ke konstruktor hashlib.
ALGORITHMS = {
    "MD5": hashlib.md5,
    "SHA-1": hashlib.sha1,
    "SHA-256": hashlib.sha256,
    "SHA-512": hashlib.sha512,
}

# Deteksi algoritma dari panjang hash heksadesimal.
_LENGTH_TO_ALGO = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}

# Kumpulan karakter untuk brute force.
CHARSETS = {
    "lower": string.ascii_lowercase,            # a-z (26)
    "alpha": string.ascii_letters,              # a-zA-Z (52)
    "digits": string.digits,                    # 0-9 (10)
    "alnum": string.ascii_letters + string.digits,  # a-zA-Z0-9 (62)
}

BRUTEFORCE_MAX_LENGTH = 10   # batas panjang
BRUTEFORCE_BUDGET = 20.0     # detik; berhenti otomatis lalu laporkan estimasi


def detect_algorithm(target: str) -> str | None:
    """Tebak algoritma hash cepat dari panjang hash. None jika tak dikenali."""
    return _LENGTH_TO_ALGO.get(len(target.strip()))


def keyspace_upto(charset_size: int, max_length: int) -> int:
    """Jumlah semua kombinasi dengan panjang 1..max_length."""
    return sum(charset_size ** n for n in range(1, max_length + 1))


def human_time(seconds: float) -> str:
    """Ubah detik jadi satuan yang mudah dibaca."""
    if seconds < 1:
        return f"{seconds * 1000:.0f} milidetik"
    for unit, div in (("tahun", 31_536_000), ("hari", 86_400),
                      ("jam", 3_600), ("menit", 60)):
        if seconds >= div:
            return f"{seconds / div:,.1f} {unit}"
    return f"{seconds:.1f} detik"


def bruteforce(target: str, algo: str, charset_name: str = "lower",
               max_length: int = 4) -> dict:
    """Brute force sebuah hash cepat. Berhenti otomatis di BRUTEFORCE_BUDGET detik,
    lalu melaporkan estimasi waktu untuk menghabiskan seluruh ruang kunci."""
    target = target.strip().lower()
    charset = CHARSETS.get(charset_name, CHARSETS["lower"])
    max_length = min(max_length, BRUTEFORCE_MAX_LENGTH)
    hasher = ALGORITHMS[algo]

    start = time.perf_counter()
    attempts = 0
    stopped = False
    for length in range(1, max_length + 1):
        for combo in itertools.product(charset, repeat=length):
            # Cek batas waktu tiap 100.000 percobaan (hemat ongkos time()).
            if attempts % 100_000 == 0 and time.perf_counter() - start > BRUTEFORCE_BUDGET:
                stopped = True
                break
            attempts += 1
            word = "".join(combo)
            if hasher(word.encode("utf-8")).hexdigest() == target:
                return _result(True, word, attempts, time.perf_counter() - start,
                               algo, charset, max_length)
        if stopped:
            break
    return _result(False, None, attempts, time.perf_counter() - start,
                   algo, charset, max_length, stopped)


def _result(found, plaintext, attempts, elapsed, algo, charset, max_length, stopped=False):
    rate = attempts / elapsed if elapsed > 0 else 0
    keyspace = keyspace_upto(len(charset), max_length)
    est = keyspace / rate if rate > 0 else 0
    return {
        "found": found,
        "plaintext": plaintext,
        "attempts": attempts,
        "elapsed": round(elapsed, 4),
        "rate": rate,
        "algorithm": algo,
        "charset_size": len(charset),
        "max_length": max_length,
        "keyspace": keyspace,
        "est_exhaust": human_time(est) if est else "-",
        "slow": False,
        "stopped": stopped,
        "budget": BRUTEFORCE_BUDGET,
        "mode": "bruteforce",
    }


def dictionary(target: str, algo: str, words: list[str]) -> dict:
    """Serangan kamus: coba tiap kata dari wordlist. Hash cepat, jadi cepat."""
    target = target.strip().lower()
    hasher = ALGORITHMS[algo]
    start = time.perf_counter()
    attempts = 0
    found = None
    for word in words:
        attempts += 1
        if hasher(word.encode("utf-8")).hexdigest() == target:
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
        "algorithm": algo,
        "total": total,
        "est_exhaust": human_time(est) if est else "-",
        "slow": False,
        "stopped": False,
        "mode": "dictionary",
    }
