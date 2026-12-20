# Offense vs Defense — Demo Kriptografi Kata Sandi

Web lokal satu halaman dengan tiga panel, untuk UAS Kriptografi. Menunjukkan
sisi **serangan** dan **pertahanan** dari penyimpanan kata sandi:

1. **Hash Identifier** — mengenali jenis hash dari awalan dan panjangnya.
2. **Hash Cracker** (serangan) — memecah MD5/SHA-1/SHA-256/SHA-512 dengan
   serangan kamus atau brute force. Mendukung salt (prepend/append).
3. **Password Vault** (pertahanan) — menurunkan kunci dengan **Argon2id**
   lalu mengenkripsi dengan **AES-256-GCM**, dan membuktikan integritasnya.
4. **Laboratorium** (gabungan) — mengambil satu password, menyimpannya dengan
   tiga metode (hash cepat, Argon2id, dan pembungkusan Argon2id(hash cepat)),
   lalu menyerang ketiganya dengan serangan kamus yang sama untuk dibandingkan.

Inti pelajarannya tampil di satu layar: cracker bisa mencoba **ratusan ribu
sampai jutaan tebakan per detik**, sedangkan Argon2id hanya memproses
**beberapa derivasi per detik**. Selisih itulah yang membuat hash cepat salah
untuk kata sandi, dan Argon2id benar.

Kode ini meniru tiga proyek di repo CarterPerez-dev/Cybersecurity-Projects
(`hash-identifier`, `hash-cracker`, `password-manager`), tetapi ditulis ulang
seluruhnya dalam Python agar bisa dijalankan langsung dari VS Code di Windows
tanpa WSL.

## Menjalankan di VS Code

1. Buka folder ini di VS Code (pasang ekstensi **Python** dari Microsoft).
2. Buka terminal (Terminal → New Terminal), lalu buat virtual environment:

   **Windows (PowerShell):**
   ```powershell
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   python app.py
   ```

   **Linux/Mac:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   python app.py
   ```

3. Buka browser ke **http://127.0.0.1:5000**.

Server hanya mendengarkan di `127.0.0.1` (localhost), jadi tidak terbuka ke
jaringan. Untuk berhenti: tekan `Ctrl + C` di terminal.

## Hash untuk dicoba

Semuanya ada di wordlist bawaan, jadi langsung terpecah:

| Hash | Jenis | Plaintext |
|------|-------|-----------|
| `5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8` | SHA-256 | password |
| `8621ffdbc5698829397d97767ac13db3` | MD5 | dragon |
| `ed9d3d832af899035363a69fd53cd3be8f71501c` | SHA-1 | shadow |

Untuk brute force, coba hash dari kata pendek seperti `abc` (SHA-1:
`a9993e364706816aba3e25717850c26c9cd0d89d`).

## Struktur

```
offense-vs-defense/
├── app.py                    # server Flask + 4 endpoint JSON
├── core/
│   ├── hash_identifier.py    # panel 1
│   ├── hash_cracker.py       # panel 2 (serangan)
│   ├── password_vault.py     # panel 3 (pertahanan)
│   └── compare.py            # panel 4 (perbandingan tiga metode)
├── templates/index.html      # tampilan tiga panel
├── static/style.css, app.js  # gaya + logika frontend
├── wordlists/common.txt      # daftar kata untuk serangan kamus
└── requirements.txt
```

## Alur demo yang disarankan (Panel 4)

Ketik satu password yang ada di wordlist, mis. `dragon`, lalu klik
"Bandingkan & Serang". Kamu akan melihat satu tabel: password yang sama
ditemukan di percobaan yang sama, tetapi hash cepat terpecah dalam sepersekian
detik sedangkan Argon2id dan versi bungkusnya ribuan kali lebih lambat.
Salin "bentuk tersimpan" di bawah tabel ke Panel 1 untuk melihat Identifier
menandai `$argon2id$...` sebagai "bukan hash cepat". Dengan begitu keempat
panel terhubung: kenali → serang → bandingkan → lindungi.

Poin "wrapped" = `Argon2id(SHA-256(password))` adalah cara dunia nyata
melindungi hash lama yang terlanjur ada: karena password asli tak bisa
dikembalikan dari hash, hash lama itu dibungkus lagi dengan KDF lambat.

## Ide untuk laporan

- Ukur dan bandingkan dua angka yang muncul di layar: tebakan/detik (cracker)
  vs derivasi/detik (vault). Jelaskan asalnya dari *work factor* Argon2id.
- Tunjukkan bahwa salt saja tidak memperlambat cracker (cracker ini mendukung
  salt), lalu jelaskan salt mencegah *rainbow table*, bukan memperlambat.
- Ubah satu karakter pada blob lalu coba dekripsi — AES-GCM akan menolaknya.
  Jelaskan konsep AEAD (kerahasiaan + integritas).
- Naikkan `ARGON2_MEMORY_KIB` di `core/password_vault.py`, amati waktu
  derivasi naik. Diskusikan trade-off keamanan vs pengalaman pengguna.

## Catatan

Alat ini untuk tujuan edukasi: memecah hash milikmu sendiri untuk memahami
kenapa KDF lambat diperlukan. Wordlist bawaan sengaja kecil.

Lisensi proyek asli di repo: AGPL-3.0.
