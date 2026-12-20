"""
app.py — server web lokal yang menyatukan tiga panel:

  1. Hash Identifier  (mengenali jenis hash)
  2. Hash Cracker     (SERANGAN: memecah hash cepat)
  3. Password Vault   (PERTAHANAN: Argon2id + AES-256-GCM)

Jalankan:
    python app.py
Lalu buka http://127.0.0.1:5000 di browser.

Catatan keamanan: server ini sengaja hanya mendengarkan di 127.0.0.1
(localhost), jadi tidak terbuka ke jaringan. Ini alat belajar, bukan
untuk dipasang di internet.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from core import compare, hash_cracker, hash_identifier, password_vault

app = Flask(__name__)

# Muat wordlist sekali saat start, supaya tiap permintaan tidak baca ulang file.
WORDLIST_PATH = Path(__file__).parent / "wordlists" / "common.txt"
WORDLIST = [w.strip() for w in WORDLIST_PATH.read_text(encoding="utf-8").splitlines() if w.strip()]


@app.route("/")
def index():
    return render_template("index.html", wordlist_size=len(WORDLIST))


@app.post("/api/identify")
def api_identify():
    data = request.get_json(silent=True) or {}
    return jsonify(hash_identifier.identify(data.get("hash", "")))


@app.post("/api/make_hash")
def api_make_hash():
    """Langkah 1: buat hash cepat (MD5/SHA-256) dari sebuah password."""
    data = request.get_json(silent=True) or {}
    password = (data.get("password") or "").strip()
    algo = data.get("algo", "sha256")
    if not password:
        return jsonify({"error": "Password tidak boleh kosong."}), 400
    if algo not in ("md5", "sha256"):
        algo = "sha256"
    digest = hashlib.new(algo, password.encode("utf-8")).hexdigest()
    return jsonify({"hash": digest, "algo": algo})


@app.post("/api/wrap")
def api_wrap():
    """Langkah 3: bungkus sebuah hash dengan Argon2id → '$argon2id$...'."""
    data = request.get_json(silent=True) or {}
    h = (data.get("hash") or "").strip()
    if not h:
        return jsonify({"error": "Tidak ada hash untuk dibungkus."}), 400
    return jsonify({"wrapped": compare.wrap(h)})


@app.post("/api/crack")
def api_crack():
    data = request.get_json(silent=True) or {}
    target = (data.get("hash") or "").strip()
    salt = data.get("salt", "")
    position = data.get("salt_position", "prepend")

    # Jika target adalah hash Argon2id:
    if target.startswith("$argon2"):
        # Cracker biasa (fast-hash) tidak boleh menyerangnya — tolak dengan jelas.
        # Hanya langkah 4 yang mengirim allow_slow=True untuk serangan lambat.
        if not data.get("allow_slow"):
            return jsonify({
                "refused": True,
                "algorithm": "Argon2id",
                "message": "Ini hash Argon2id, bukan hash cepat (MD5/SHA). "
                           "Cracker biasa tidak bisa menyerangnya — justru itulah "
                           "tujuan Argon2id. Pakai langkah 4 untuk serangan Argon2id yang benar.",
            })
        inner = data.get("inner_algo") or None
        res = compare.attack_argon_hash(target, WORDLIST, inner)
        res["algorithm"] = "Argon2id" + (f" (membungkus {inner.upper()})" if inner else "")
        res["slow"] = True
        res["budget"] = compare.SLOW_BUDGET
        return jsonify(res)

    # Pilih algoritma: dari permintaan, atau tebak dari panjang hash.
    algo = data.get("algorithm") or hash_cracker.detect_algorithm(target)
    if algo not in hash_cracker.ALGORITHMS:
        return jsonify({"error": "Algoritma tidak dikenali dari panjang hash. "
                                 "Dukungan: MD5, SHA-1, SHA-256, SHA-512."}), 400

    mode = data.get("mode", "dictionary")
    if mode == "bruteforce":
        result = hash_cracker.bruteforce_attack(
            target, algo,
            charset_name=data.get("charset", "lower"),
            max_length=int(data.get("max_length", 4)),
            salt=salt, position=position,
        )
    else:
        result = hash_cracker.dictionary_attack(
            target, algo, WORDLIST, salt=salt, position=position,
        )

    result["algorithm"] = algo
    result["slow"] = False
    return jsonify(result)


@app.post("/api/vault/encrypt")
def api_vault_encrypt():
    data = request.get_json(silent=True) or {}
    master = data.get("master", "")
    secret = data.get("secret", "")
    if not master or not secret:
        return jsonify({"error": "Master password dan rahasia tidak boleh kosong."}), 400
    return jsonify(password_vault.encrypt(master, secret))


@app.post("/api/vault/decrypt")
def api_vault_decrypt():
    data = request.get_json(silent=True) or {}
    master = data.get("master", "")
    blob = data.get("blob", "")
    try:
        return jsonify(password_vault.decrypt(master, blob))
    except password_vault.VaultError as exc:
        return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    # host 127.0.0.1 = hanya bisa diakses dari komputer ini.
    app.run(host="127.0.0.1", port=5000, debug=True)
