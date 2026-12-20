"""
hash_identifier.py — mengenali kemungkinan jenis sebuah hash.

Dua cara, seperti proyek `hash-identifier` di repo:
  1. Awalan (prefix) khusus, mis. "$2b$" untuk bcrypt, "$argon2id$" untuk Argon2.
  2. Panjang string heksadesimal, mis. 32 = MD5, 64 = SHA-256.

Panjang tidak bisa membedakan dua algoritma yang hasilnya sama panjang
(MD5 dan NTLM sama-sama 32 hex), jadi kita kembalikan daftar kandidat,
bukan satu jawaban pasti.
"""

from __future__ import annotations

import re

# Pemetaan awalan -> nama algoritma. Awalan jauh lebih dapat dipercaya
# daripada panjang, karena dirancang memang untuk menandai formatnya.
PREFIX_SIGNATURES: list[tuple[str, str]] = [
    ("$argon2id$", "Argon2id"),
    ("$argon2i$", "Argon2i"),
    ("$argon2d$", "Argon2d"),
    ("$2a$", "bcrypt"),
    ("$2b$", "bcrypt"),
    ("$2y$", "bcrypt"),
    ("$6$", "sha512crypt"),
    ("$5$", "sha256crypt"),
    ("$1$", "md5crypt"),
]

# Pemetaan panjang hex -> daftar kandidat algoritma yang menghasilkannya.
HEX_LENGTH_SIGNATURES: dict[int, list[str]] = {
    32: ["MD5", "NTLM", "MD4"],
    40: ["SHA-1"],
    56: ["SHA-224"],
    64: ["SHA-256", "SHA3-256"],
    96: ["SHA-384"],
    128: ["SHA-512", "SHA3-512"],
}

# Algoritma yang benar-benar bisa dipecahkan oleh modul hash_cracker.
CRACKABLE = {"MD5", "SHA-1", "SHA-256", "SHA-512"}

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _identify(raw: str) -> dict:
    """Kembalikan hasil identifikasi untuk satu string hash.

    Struktur hasil:
      {
        "input": str,
        "candidates": [ {"name": str, "basis": str, "crackable": bool}, ... ],
        "note": str | None,
      }
    """
    value = raw.strip()

    if not value:
        return {"input": raw, "candidates": [], "note": "Input kosong."}

    # 1) Cek awalan lebih dulu — kalau cocok, kita cukup yakin.
    for prefix, name in PREFIX_SIGNATURES:
        if value.startswith(prefix):
            crackable = name in CRACKABLE
            note = None
            if name.startswith("Argon2") or name == "bcrypt":
                note = (
                    f"{name} adalah hash kata sandi yang sengaja dibuat lambat "
                    "(memakai salt + work factor). Tidak dirancang untuk dipecahkan "
                    "dengan daftar kata biasa, dan modul cracker di sini tidak menanganinya."
                )
            return {
                "input": value,
                "candidates": [{"name": name, "basis": f"awalan '{prefix}'", "crackable": crackable}],
                "note": note,
            }

    # 2) Kalau bukan hex murni, berarti bukan hash hex mentah.
    if not _HEX_RE.match(value):
        return {
            "input": value,
            "candidates": [],
            "note": "Bukan heksadesimal murni dan tidak cocok awalan apa pun. "
            "Mungkin ini bukan hash, atau sudah di-encode (mis. Base64).",
        }

    # 3) Cocokkan berdasarkan panjang hex.
    length = len(value)
    names = HEX_LENGTH_SIGNATURES.get(length)
    if not names:
        return {
            "input": value,
            "candidates": [],
            "note": f"Panjang {length} karakter hex tidak cocok dengan algoritma umum.",
        }

    candidates = [{"name": n, "basis": f"{length} karakter hex", "crackable": n in CRACKABLE} for n in names]
    note = None
    if length == 32:
        note = ("Panjang 32 hex ambigu: MD5 dan NTLM identik panjangnya. "
                "Cracker di sini mengasumsikan MD5.")
    return {"input": value, "candidates": candidates, "note": note}


def identify(raw: str) -> dict:
    """Pembungkus publik: tambahkan 'verdict' (algoritma utama) dan 'crackable'
    agar panel Identifier bisa menyebut tegas ini algoritma apa."""
    res = _identify(raw)
    res["crackable"] = any(c["crackable"] for c in res["candidates"])
    res["verdict"] = res["candidates"][0]["name"] if res["candidates"] else None
    return res
