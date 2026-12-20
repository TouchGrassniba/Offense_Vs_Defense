// Logika frontend. Tiap bagian memanggil endpoint JSON-nya sendiri.
// Tidak ada pengujian otomatis: pengguna menempel hash sendiri ke Cracker.

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { ok: res.ok, data: await res.json() };
}
function fmt(n) { return Number(n).toLocaleString("id-ID"); }

function copyText(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    const old = btn.textContent;
    btn.textContent = "Tersalin";
    setTimeout(() => { btn.textContent = old; }, 1200);
  });
}
function hashLine(label, value) {
  // Baris hash + tombol salin.
  return `<div class="hashline"><span class="k">${label}</span>` +
         `<button class="copy" onclick="copyText('${value}', this)">Salin</button></div>` +
         `<div class="mono">${value}</div>`;
}

// ---------- Bagian 1: buat hash cepat ----------
async function makeHash() {
  const out = document.getElementById("mk-out");
  out.textContent = "Membuat hash...";
  const { ok, data } = await postJSON("/api/make_hash", {
    password: document.getElementById("mk-pass").value,
    algo: document.getElementById("mk-algo").value,
  });
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }
  out.innerHTML = hashLine(data.algorithm, data.hash);
}

// ---------- Bagian 2: brute force ----------
async function crack() {
  const out = document.getElementById("cr-out");
  out.textContent = "Menyerang...";
  const { ok, data } = await postJSON("/api/crack", {
    hash: document.getElementById("cr-hash").value,
    charset: document.getElementById("cr-charset").value,
    max_length: document.getElementById("cr-maxlen").value,
    inner_algo: document.getElementById("cr-argon").value,
  });
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }

  const rate = data.rate >= 1000
    ? `~${fmt(Math.round(data.rate))} tebakan/detik`
    : `~${Number(data.rate).toFixed(2)} tebakan/detik`;

  let h = `<span class="k">Algoritma:</span> ${data.algorithm}`;
  h += data.slow ? `  <span class="badge-slow">LAMBAT</span>\n` : `  <span class="badge-fast">CEPAT</span>\n`;
  h += `<span class="k">Percobaan:</span> ${fmt(data.attempts)}  `;
  h += `<span class="k">Waktu:</span> ${data.elapsed}s  <span class="k">Kecepatan:</span> ${rate}\n\n`;

  if (data.found) {
    h += `<span class="ok big">DIPECAHKAN: ${data.plaintext}</span>`;
  } else if (data.stopped) {
    h += `<span class="bad">BELUM KETEMU — dihentikan di batas ${data.budget}s.</span>\n`;
    h += `<span class="k">Dengan kecepatan ini, mencoba semua kombinasi sampai `;
    h += `panjang ${data.max_length} perlu sekitar</span> <span class="bad big">${data.est_exhaust}</span>.`;
  } else {
    h += `<span class="bad">TIDAK KETEMU dalam ruang pencarian ini.</span>\n`;
    h += `<span class="k">Menghabiskan seluruh ${fmt(data.keyspace)} kombinasi perlu ~${data.est_exhaust}.</span>`;
  }
  out.innerHTML = h;
}

// ---------- Bagian 3: identifier ----------
async function identify() {
  const out = document.getElementById("id-out");
  out.textContent = "Memproses...";
  const { data } = await postJSON("/api/identify", { hash: document.getElementById("id-hash").value });
  if (!data.verdict) {
    out.innerHTML = `<span class="bad">Tidak dikenali.</span>\n${data.note || ""}`;
    return;
  }
  const tag = data.crackable
    ? '<span class="bad">hash cepat — BISA diserang brute force</span>'
    : '<span class="ok">lambat/aman — brute force praktis mustahil</span>';
  let h = `<span class="verdict">${data.verdict}</span>\n${tag}\n`;
  if (data.candidates.length > 1) {
    h += `<span class="k">kemungkinan lain:</span> ${data.candidates.slice(1).map(c => c.name).join(", ")}\n`;
  }
  if (data.note) h += `\n<span class="k">Catatan:</span> ${data.note}`;
  out.innerHTML = h;
}

// ---------- Bagian 4: Argon2id ----------
async function makeArgon() {
  const out = document.getElementById("ar-out");
  const mode = document.getElementById("ar-mode").value;
  out.textContent = "Menghitung Argon2id (sengaja lambat, tunggu sebentar)...";
  const { ok, data } = await postJSON("/api/argon", {
    password: document.getElementById("ar-pass").value,
    inner_algo: mode,
  });
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }
  const label = mode === "" ? "Argon2id langsung"
    : (mode === "md5" ? "Argon2id (bungkus MD5)" : "Argon2id (bungkus SHA-256)");
  const pick = mode === "" ? "Argon2id langsung"
    : (mode === "md5" ? "Bungkus MD5" : "Bungkus SHA-256");
  out.innerHTML = hashLine(label, data.hash) +
    `<div class="k" style="margin-top:8px">Salin hash ini, tempel ke Cracker (Bagian 2), pilih jenis "${pick}" yang sama, lalu brute force.</div>`;
}
