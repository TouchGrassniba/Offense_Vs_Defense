# Offense vs Defense — Brute Force vs Argon2id

Web lokal untuk UAS Kriptografi. Fokusnya satu: membuktikan bahwa hash cepat
(MD5/SHA) gampang dibobol, sedangkan password yang disimpan dengan **Argon2id**
hampir mustahil dibobol — padahal passwordnya sama.

Cracker punya dua mode serangan: **brute force** (mencoba semua kombinasi
karakter) dan **serangan kamus** (mencoba kata dari wordlist). Wordlist diambil
dari repo acuan: `10k-most-common.txt`, `john-the-ripper.txt`, `mixed_it.txt`.

## Alur (empat bagian, dari atas ke bawah)

1. **Buat Hash (cara lemah)** — password jadi hash cepat MD5/SHA-1/SHA-256/SHA-512.
2. **Hash Cracker** — tempel sebuah hash, pilih mode (brute force atau serangan
   kamus), lalu serang. Deteksi otomatis apakah hash cepat atau Argon2id.
3. **Hash Identifier** — tempel sebuah hash, dapat jawaban tegas: MD5 / SHA /
   Argon2id, dan apakah bisa diserang.
4. **Simpan dengan Argon2id (cara aman)** — password yang sama jadi hash
   Argon2id. Salin, tempel ke Cracker, dan bandingkan.

### Cara brute force menangani kedua jenis hash
- **Hash cepat:** tanpa batas waktu, hanya dibatasi panjang maksimal. Password
  pendek jebol seketika.
- **Hash Argon2id:** dibatasi beberapa detik (karena tiap tebakan menjalankan
  Argon2id yang lambat), lalu hasilnya **diekstrapolasi** — berapa lama untuk
  mencoba seluruh ruang kunci. Di sinilah terlihat "hampir anti crack".

## Menjalankan di VS Code

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Buka http://127.0.0.1:5000. Server hanya di localhost. Berhenti: `Ctrl + C`.

## Alur demo yang disarankan

1. Bagian 1: ketik `abcd`, pilih MD5, "Buat hash". Salin hashnya.
2. Bagian 2: tempel, kumpulan karakter `a-z`, panjang maks 4, "Brute force".
   → jebol seketika, jutaan tebakan/detik.
3. Bagian 4: ketik `abcd` lagi, "Buat hash Argon2id". Salin hashnya.
4. Bagian 2: tempel hash Argon2id tadi, panjang maks 4, "Brute force".
   → tidak ketemu dalam batas waktu, dan ekstrapolasinya menunjukkan perlu
   berjam-jam sampai bertahun-tahun untuk ruang kunci yang sama.

Pesan intinya: password sama, satu-satunya yang berubah adalah ongkos per
tebakan. Hash cepat murah ditebak; Argon2id mahal, jadi brute force tak praktis.

## Struktur

```
offense-vs-defense/
├── app.py                    # server Flask + 4 endpoint
├── core/
│   ├── hash_cracker.py       # brute force hash cepat + penghitung ruang kunci
│   ├── argon.py              # buat & brute force hash Argon2id
│   └── hash_identifier.py    # kenali jenis hash
├── templates/index.html
├── static/style.css, app.js
└── requirements.txt
```

## Catatan

- Argon2id dipakai langsung pada password (cara yang benar, sama seperti proyek
  `password-manager` di repo acuan), bukan membungkus hash lama.
- Alat ini untuk belajar: brute force hash milikmu sendiri untuk memahami
  kenapa fungsi lambat seperti Argon2id diperlukan.
