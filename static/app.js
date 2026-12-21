// Logika frontend. Navigasi tab + tiap bagian memanggil endpoint JSON-nya.

function showTab(name) {
  document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
  document.getElementById("tab-" + name).classList.add("active");
  document.querySelector(`.tab[data-tab="${name}"]`).classList.add("active");
}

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
  return `<div class="hashline"><span class="k">${label}</span>` +
         `<button class="copy" onclick="copyText('${value}', this)">Salin</button></div>` +
         `<div class="mono">${value}</div>`;
}

// ---------- Buat Hash ----------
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

// ---------- Hash Cracker ----------
function toggleCrackMode() {
  const dict = document.getElementById("cr-mode").value === "dictionary";
  document.getElementById("cr-bf").style.display = dict ? "none" : "";
  document.getElementById("cr-dict").style.display = dict ? "" : "none";
  document.getElementById("cr-warn").textContent = dict
    ? "Serangan kamus mencoba kata dari wordlist. Password umum jebol seketika di hash cepat; di Argon2id tetap sangat lambat."
    : "Hash cepat: berhenti otomatis di 20 detik lalu memberi estimasi. Hash Argon2id: dibatasi beberapa detik lalu diekstrapolasi.";
}

async function crack() {
  const out = document.getElementById("cr-out");
  out.textContent = "Menyerang...";
  const mode = document.getElementById("cr-mode").value;
  const body = { hash: document.getElementById("cr-hash").value, mode };
  if (mode === "dictionary") {
    body.wordlist = document.getElementById("cr-wordlist").value;
  } else {
    body.charset = document.getElementById("cr-charset").value;
    body.max_length = document.getElementById("cr-maxlen").value;
  }
  const { ok, data } = await postJSON("/api/crack", body);
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }

  const rate = data.rate >= 1000
    ? `~${fmt(Math.round(data.rate))} tebakan/detik`
    : `~${Number(data.rate).toFixed(2)} tebakan/detik`;

  let h = `<span class="k">Terdeteksi:</span> ${data.algorithm}`;
  h += data.slow ? `  <span class="badge-slow">LAMBAT</span>\n` : `  <span class="badge-fast">CEPAT</span>\n`;
  h += `<span class="k">Metode:</span> ${data.mode === "dictionary" ? "kamus" : "brute force"}  `;
  h += `<span class="k">Percobaan:</span> ${fmt(data.attempts)}  `;
  h += `<span class="k">Waktu:</span> ${data.elapsed}s  <span class="k">Kecepatan:</span> ${rate}\n\n`;

  if (data.found) {
    h += `<span class="ok big">DIPECAHKAN: ${data.plaintext}</span>`;
  } else if (data.mode === "dictionary") {
    if (data.stopped) {
      h += `<span class="bad">BELUM KETEMU — dihentikan di batas ${data.budget}s.</span>\n`;
      h += `<span class="k">Dengan kecepatan ini, mencoba semua ${fmt(data.total)} kata perlu sekitar</span> <span class="bad big">${data.est_exhaust}</span>.`;
    } else {
      h += `<span class="bad">TIDAK ADA di wordlist ini (${fmt(data.total)} kata).</span>`;
    }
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

// ---------- Hash Identifier ----------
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

// ---------- Argon2id ----------
function argonModeChange() {
  const wrap = document.getElementById("ar-mode").value === "wrap";
  document.getElementById("ar-label").textContent = wrap ? "Hash (tempel dari tab Buat Hash)" : "Password";
  document.getElementById("ar-input").placeholder = wrap ? "tempel hash cepat di sini" : "password";
}
async function makeArgon() {
  const out = document.getElementById("ar-out");
  const wrap = document.getElementById("ar-mode").value === "wrap";
  out.textContent = "Menghitung Argon2id (sengaja lambat, tunggu sebentar)...";
  const { ok, data } = await postJSON("/api/argon", {
    value: document.getElementById("ar-input").value,
  });
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }
  const label = wrap ? "Argon2id (bungkus hash)" : "Argon2id (langsung)";
  out.innerHTML = hashLine(label, data.hash) +
    '<div class="k" style="margin-top:8px">Salin hash ini, buka tab Hash Cracker, tempel, lalu brute force. Cracker akan mengenali sendiri jenisnya.</div>';
}
