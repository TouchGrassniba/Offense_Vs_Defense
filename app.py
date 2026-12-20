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

from flask import Flask, jsonify, render_template, request

from core import argon, hash_cracker, hash_identifier

app = Flask(__name__)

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
    """Bagian 2: brute force sebuah hash. Deteksi otomatis cepat vs Argon2id."""
    data = request.get_json(silent=True) or {}
    target = (data.get("hash") or "").strip()
    charset = data.get("charset", "lower")
    try:
        max_length = int(data.get("max_length", 4))
    except (TypeError, ValueError):
        max_length = 4

    if not target:
        return jsonify({"error": "Tempel sebuah hash dulu."}), 400

    # Hash Argon2id -> serangan lambat (dibatasi waktu).
    if target.startswith("$argon2"):
        inner = data.get("inner_algo") or None
        if inner not in (None, "md5", "sha256"):
            inner = None
        return jsonify(argon.bruteforce(target, charset, max_length, inner))

    # Hash cepat -> tebak algoritma dari panjang, lalu brute force.
    algo = hash_cracker.detect_algorithm(target)
    if algo is None:
        return jsonify({"error": "Panjang hash tidak cocok dengan MD5/SHA-1/SHA-256/SHA-512, "
                                 "dan ini bukan hash Argon2id."}), 400
    return jsonify(hash_cracker.bruteforce(target, algo, charset, max_length))


@app.post("/api/identify")
def api_identify():
    """Bagian 3: kenali jenis sebuah hash."""
    data = request.get_json(silent=True) or {}
    return jsonify(hash_identifier.identify(data.get("hash", "")))


@app.post("/api/argon")
def api_argon():
    """Bagian 4: simpan password sebagai hash Argon2id."""
    data = request.get_json(silent=True) or {}
    password = (data.get("password") or "").strip()
    if not password:
        return jsonify({"error": "Password tidak boleh kosong."}), 400
    inner = data.get("inner_algo") or None
    if inner not in (None, "md5", "sha256"):
        inner = None
    return jsonify({"hash": argon.make(password, inner)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
