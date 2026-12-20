"""
compare.py — menyatukan ketiga fungsi jadi satu percobaan.

Ambil SATU password, simpan dengan tiga metode, lalu serang ketiganya
dengan serangan kamus yang sama:

  1. fast     — hash cepat (MD5 atau SHA-256). Sasaran empuk cracker.
  2. argon2id — Argon2id sebagai password hash ($argon2id$...). Lambat diserang.
  3. wrapped  — Argon2id(fast(password)), yaitu cara "membungkus" hash lama
                yang terlanjur ada agar ikut terlindungi KDF lambat.

Hasilnya dibandingkan: berapa percobaan, berapa lama, berapa tebakan/detik.
Serangan ke metode lambat dibatasi waktu supaya permintaan web tidak macet.
"""

from __future__ import annotations

import hashlib
import time

from argon2 import PasswordHasher

# Parameter Argon2id disamakan dengan password_vault (64 MiB, t=3, p=4).
PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16)

# Batas waktu serangan ke metode lambat (detik) agar web tidak menggantung.
SLOW_BUDGET = 4.0

# Ukuran wordlist besar (rockyou) untuk ekstrapolasi kasar.
ROCKYOU_SIZE = 14_344_391


def _fast_hex(text: str, algo: str) -> str:
    return hashlib.new(algo, text.encode("utf-8")).hexdigest()


def build_forms(password: str, fast_algo: str) -> dict:
    """Simpan satu password dalam tiga bentuk berbeda."""
    fast = _fast_hex(password, fast_algo)
    return {
        "fast": fast,                 # mis. sha256(password)
        "argon2id": PH.hash(password),  # $argon2id$...
        "wrapped": PH.hash(fast),     # Argon2id(sha256(password))
        "fast_algo": fast_algo,
    }


def _result(found, plaintext, attempts, elapsed, stopped=False):
    rate = attempts / elapsed if elapsed > 0 else 0
    return {
        "found": found,
        "plaintext": plaintext,
        "attempts": attempts,
        "elapsed": round(elapsed, 4),
        "rate": rate,
        "per_guess": elapsed / attempts if attempts else 0,
        "stopped": stopped,
    }


def _attack_fast(target: str, algo: str, words: list[str]) -> dict:
    start = time.perf_counter()
    for i, w in enumerate(words, 1):
        if _fast_hex(w, algo) == target:
            return _result(True, w, i, time.perf_counter() - start)
    return _result(False, None, len(words), time.perf_counter() - start)


def _attack_argon(hash_str: str, words: list[str], fast_algo: str | None = None) -> dict:
    """Serang Argon2id. Jika fast_algo diisi, ini metode 'wrapped':
    tiap kata di-hash dulu dengan fast_algo sebelum diverifikasi."""
    start = time.perf_counter()
    attempts = 0
    for w in words:
        attempts += 1
        if time.perf_counter() - start > SLOW_BUDGET:
            return _result(False, None, attempts, time.perf_counter() - start, stopped=True)
        candidate = _fast_hex(w, fast_algo) if fast_algo else w
        try:
            PH.verify(hash_str, candidate)
            return _result(True, w, attempts, time.perf_counter() - start)
        except Exception:
            continue
    return _result(False, None, attempts, time.perf_counter() - start)


def _human_time(seconds: float) -> str:
    for unit, div in (("tahun", 31_536_000), ("hari", 86_400), ("jam", 3_600), ("menit", 60)):
        if seconds >= div:
            return f"{seconds / div:,.1f} {unit}"
    return f"{seconds:.2f} detik"


def run(password: str, words: list[str], fast_algo: str = "sha256") -> dict:
    """Bangun tiga bentuk, serang semuanya, kembalikan perbandingan lengkap."""
    forms = build_forms(password, fast_algo)

    attacks = {
        "fast": _attack_fast(forms["fast"], fast_algo, words),
        "argon2id": _attack_argon(forms["argon2id"], words),
        "wrapped": _attack_argon(forms["wrapped"], words, fast_algo=fast_algo),
    }

    # Ekstrapolasi kasar: berapa lama kalau harus coba sebanyak rockyou.
    extrapolation = {}
    for key, res in attacks.items():
        per = res["per_guess"]
        extrapolation[key] = _human_time(per * ROCKYOU_SIZE) if per else "-"

    return {
        "forms": {
            "fast": forms["fast"],
            "argon2id": forms["argon2id"],
            "wrapped": forms["wrapped"],
        },
        "fast_algo": fast_algo,
        "attacks": attacks,
        "extrapolation": extrapolation,
        "rockyou_size": ROCKYOU_SIZE,
        "budget": SLOW_BUDGET,
    }


def wrap(hash_str: str) -> str:
    """Bungkus sebuah hash (atau teks apa pun) dengan Argon2id → '$argon2id$...'.
    Inilah cara melindungi hash lama yang terlanjur ada."""
    return PH.hash(hash_str)


def attack_argon_hash(hash_str: str, words: list[str], inner_algo: str | None = None) -> dict:
    """Serang hash Argon2id dengan serangan kamus (dibatasi waktu).
    inner_algo diisi ('md5'/'sha256') jika hash membungkus hash cepat,
    yaitu Argon2id(inner_algo(password))."""
    return _attack_argon(hash_str, words, fast_algo=inner_algo)
