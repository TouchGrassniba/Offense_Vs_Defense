"""
app.py — server web lokal untuk demo "Offense vs Defense".

Alur empat bagian:
  1. Buat Hash        — password jadi hash cepat (MD5/SHA)
  2. Hash Cracker     — brute force sebuah hash (tempel manual)
  3. Hash Identifier  — kenali jenis sebuah hash
  4. Simpan dengan Argon2id — password jadi hash Argon2id (pertahanan)

Jalankan:  python app.py   lalu buka http://127.0.0.1:5000

Server hanya mendengarkan di 127.0.0.1 (localhost), tidak terbuka ke jaringan.
Ini alat belajar, bukan untuk dipasang di internet.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from core import argon, hash_cracker, hash_identifier

app = Flask(__name__)

# Muat wordlist sekali saat start. Nama front-end -> nama file.
_WORDLIST_FILES = {
    "10k": "10k-most-common.txt",
    "john": "john-the-ripper.txt",
    "mixed": "mixed_it.txt",
}
_WORDLISTS_DIR = Path(__file__).parent / "wordlists"
WORDLISTS: dict[str, list[str]] = {}
for _key, _fname in _WORDLIST_FILES.items():
    _path = _WORDLISTS_DIR / _fname
    if _path.exists():
        WORDLISTS[_key] = [w.strip() for w in
                           _path.read_text(encoding="utf-8", errors="ignore").splitlines()
                           if w.strip()]
    else:
        WORDLISTS[_key] = []

# algoritma hash cepat yang boleh dibuat (nama front-end -> nama hashlib)
_FAST_ALGOS = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}
_HASHLIB = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha512": "sha512"}


@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/make_hash")
def api_make_hash():
    """Bagian 1: buat hash cepat dari sebuah password."""
    data = request.get_json(silent=True) or {}
    password = (data.get("password") or "").strip()
    algo = data.get("algo", "sha256")
    if not password:
        return jsonify({"error": "Password tidak boleh kosong."}), 400
    if algo not in _HASHLIB:
        algo = "sha256"
    digest = hashlib.new(_HASHLIB[algo], password.encode("utf-8")).hexdigest()
    return jsonify({"hash": digest, "algorithm": _FAST_ALGOS[algo]})


@app.post("/api/crack")
def api_crack():
    """Bagian 2: serang sebuah hash lewat brute force atau serangan kamus.
    Deteksi otomatis hash cepat vs Argon2id."""
    data = request.get_json(silent=True) or {}
    target = (data.get("hash") or "").strip()
    mode = data.get("mode", "bruteforce")
    charset = data.get("charset", "lower")
    try:
        max_length = int(data.get("max_length", 4))
    except (TypeError, ValueError):
        max_length = 4

    if not target:
        return jsonify({"error": "Tempel sebuah hash dulu."}), 400

    is_argon = target.startswith("$argon2")
    algo = None if is_argon else hash_cracker.detect_algorithm(target)
    if not is_argon and algo is None:
        return jsonify({"error": "Panjang hash tidak cocok dengan MD5/SHA-1/SHA-256/SHA-512, "
                                 "dan ini bukan hash Argon2id."}), 400

    # Serangan kamus (wordlist).
    if mode == "dictionary":
        words = WORDLISTS.get(data.get("wordlist", "10k"), [])
        if not words:
            return jsonify({"error": "Wordlist tidak ditemukan atau kosong."}), 400
        if is_argon:
            return jsonify(argon.dictionary(target, words))
        return jsonify(hash_cracker.dictionary(target, algo, words))

    # Brute force (default). Cracker otomatis kenali konstruksi Argon2id.
    if is_argon:
        return jsonify(argon.bruteforce(target, charset, max_length))
    return jsonify(hash_cracker.bruteforce(target, algo, charset, max_length))


@app.post("/api/identify")
def api_identify():
    """Bagian 3: kenali jenis sebuah hash."""
    data = request.get_json(silent=True) or {}
    return jsonify(hash_identifier.identify(data.get("hash", "")))


@app.post("/api/argon")
def api_argon():
    """Bagian 4: Argon2id atas sebuah nilai (password untuk 'langsung', atau
    sebuah hash untuk 'bungkus hash')."""
    data = request.get_json(silent=True) or {}
    value = (data.get("value") or "").strip()
    if not value:
        return jsonify({"error": "Isi dulu password atau hash yang mau dibungkus."}), 400
    return jsonify({"hash": argon.make(value)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
