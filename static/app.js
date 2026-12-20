// Frontend sederhana: tiap panel memanggil endpoint JSON-nya sendiri.
// Tidak pakai framework — cukup fetch + sedikit penyusunan teks.

let lastBlob = ""; // menyimpan blob terakhir untuk tombol "Dekripsi balik"

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { ok: res.ok, data: await res.json() };
}

function fmt(n) { return n.toLocaleString("id-ID"); }

// ---------- Panel 1: Identifier ----------
async function identify() {
  const out = document.getElementById("id-out");
  out.textContent = "Memproses...";
  const { data } = await postJSON("/api/identify", { hash: document.getElementById("id-input").value });
  if (!data.candidates.length) {
    out.innerHTML = `<span class="bad">Tidak dikenali.</span>\n${data.note || ""}`;
    return;
  }
  let html = "Kandidat:\n";
  for (const c of data.candidates) {
    const mark = c.crackable ? '<span class="ok">dapat dipecahkan cracker</span>' : '<span class="k">(bukan hash cepat)</span>';
    html += `  • <b>${c.name}</b> — ${c.basis} ${mark}\n`;
  }
  if (data.note) html += `\n<span class="k">Catatan:</span> ${data.note}`;
  out.innerHTML = html;
}

// ---------- Panel 2: Cracker ----------
function toggleBrute() {
  const mode = document.getElementById("crack-mode").value;
  document.getElementById("brute-opts").style.display = mode === "bruteforce" ? "" : "none";
}

async function crack() {
  const out = document.getElementById("crack-out");
  out.textContent = "Menyerang...";
  const body = {
    hash: document.getElementById("crack-input").value,
    mode: document.getElementById("crack-mode").value,
    max_length: document.getElementById("crack-maxlen").value,
    salt: document.getElementById("crack-salt").value,
    salt_position: document.getElementById("crack-saltpos").value,
  };
  const { ok, data } = await postJSON("/api/crack", body);
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }

  let html = `<span class="k">Algoritma:</span> ${data.algorithm}  <span class="k">Metode:</span> ${data.method}\n`;
  html += `<span class="k">Percobaan:</span> ${fmt(data.attempts)}  <span class="k">Waktu:</span> ${data.elapsed}s\n`;
  html += `<span class="k">Kecepatan:</span> ~${fmt(data.rate)} tebakan/detik\n\n`;
  if (data.found) {
    html += `<span class="ok big">✔ DIPECAHKAN: ${data.plaintext}</span>`;
  } else {
    html += `<span class="bad">✘ Tidak ditemukan.</span>`;
    if (data.stopped) html += `\n<span class="k">${data.stopped}</span>`;
  }
  out.innerHTML = html;
}

// ---------- Panel 3: Vault ----------
async function vaultEncrypt() {
  const out = document.getElementById("v-out");
  document.getElementById("v-hint").textContent = "";
  out.textContent = "Menurunkan kunci dengan Argon2id...";
  const body = {
    master: document.getElementById("v-master").value,
    secret: document.getElementById("v-secret").value,
  };
  const { ok, data } = await postJSON("/api/vault/encrypt", body);
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }

  lastBlob = data.blob;
  let html = `<span class="k">KDF:</span> ${data.params.kdf} `;
  html += `(${data.params.memory_mib} MiB, t=${data.params.time_cost}, p=${data.params.parallelism})\n`;
  html += `<span class="k">Cipher:</span> ${data.params.cipher}\n\n`;
  html += `<span class="k">Waktu derivasi kunci:</span> <span class="ok">${data.kdf_seconds}s</span> `;
  html += `(~${data.kdf_rate} derivasi/detik)\n`;
  html += `<span class="k">salt:</span> ${data.salt_hex}\n`;
  html += `<span class="k">nonce:</span> ${data.nonce_hex}\n`;
  html += `<span class="k">blob (salt+nonce+ciphertext, Base64):</span>\n${data.blob}`;
  out.innerHTML = html;

  document.getElementById("v-hint").innerHTML =
    "Bandingkan ~" + data.kdf_rate + " derivasi/detik di sini dengan jutaan tebakan/detik di panel cracker. Itulah inti pertahanannya.";
}

// ---------- Panel 4: Laboratorium perbandingan ----------
function rateText(res) {
  if (res.rate >= 1000) return `~${fmt(Math.round(res.rate))} tebakan/detik`;
  return `~${res.rate.toFixed(2)} tebakan/detik`;
}
function verdict(res) {
  if (res.found) return `<span class="ok">✔ ${res.plaintext}</span>`;
  if (res.stopped) return `<span class="bad">✘ belum ketemu (batas waktu)</span>`;
  return `<span class="bad">✘ tidak ada di wordlist</span>`;
}

async function runCompare() {
  const out = document.getElementById("lab-out");
  out.textContent = "Membangun tiga bentuk & menyerang... (metode lambat perlu beberapa detik)";
  const body = {
    password: document.getElementById("lab-pass").value,
    fast_algo: document.getElementById("lab-algo").value,
  };
  const { ok, data } = await postJSON("/api/compare", body);
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }

  const fastName = data.fast_algo.toUpperCase();
  const rows = [
    [fastName + " (hash cepat)", data.attacks.fast, data.extrapolation.fast],
    ["Argon2id", data.attacks.argon2id, data.extrapolation.argon2id],
    ["Argon2id(" + fastName + ") — bungkus", data.attacks.wrapped, data.extrapolation.wrapped],
  ];

  let html = '<table class="cmp"><tr><th>Metode</th><th>Dipecahkan</th><th>Percobaan</th><th>Waktu</th><th>Kecepatan</th><th>Est. rockyou*</th></tr>';
  for (const [name, res, extra] of rows) {
    html += `<tr><td>${name}</td><td>${verdict(res)}</td><td>${fmt(res.attempts)}</td><td>${res.elapsed}s</td><td>${rateText(res)}</td><td>${extra}</td></tr>`;
  }
  html += "</table>";
  html += `<div class="note-sm">*perkiraan kasar waktu mencoba ${fmt(data.rockyou_size)} kata di 1 inti CPU. Metode lambat dibatasi ${data.budget}s per serangan.</div>`;

  // Tampilkan bentuk tersimpan supaya bisa ditempel ke Panel 1 (Identifier).
  html += '<div class="forms"><b>Bentuk tersimpan</b> (tempel ke Panel 1 untuk cek):\n';
  html += `<span class="k">${fastName}:</span> ${data.forms.fast}\n`;
  html += `<span class="k">Argon2id:</span> ${data.forms.argon2id}\n`;
  html += `<span class="k">Wrapped :</span> ${data.forms.wrapped}</div>`;
  out.innerHTML = html;
}

async function vaultDecrypt() {
  const hint = document.getElementById("v-hint");
  if (!lastBlob) { hint.innerHTML = '<span class="bad">Enkripsi dulu sesuatu.</span>'; return; }
  const body = { master: document.getElementById("v-master").value, blob: lastBlob };
  const { ok, data } = await postJSON("/api/vault/decrypt", body);
  if (ok) {
    hint.innerHTML = `<span style="color:var(--ok)">Dekripsi berhasil → "${data.plaintext}". GCM memverifikasi data tidak diubah.</span>`;
  } else {
    hint.innerHTML = `<span class="bad">${data.error}</span>`;
  }
}
