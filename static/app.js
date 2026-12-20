// Alur berurutan: output tiap langkah disimpan dan dipakai langkah berikutnya.

let lastHash = null;     // {hash, algo} dari langkah 1
let lastWrapped = null;  // {wrapped, inner_algo} dari langkah 3
let lastBlob = "";       // untuk bonus vault

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { ok: res.ok, data: await res.json() };
}
function fmt(n) { return Number(n).toLocaleString("id-ID"); }

// Tampilkan hasil serangan cracker (dipakai langkah 2 dan 4).
function renderCrack(data, ok) {
  if (!ok) return `<span class="bad">${data.error}</span>`;
  if (data.refused) {
    return `<span class="verdict">➜ ${data.algorithm}</span>\n<span class="bad">✘ ${data.message}</span>`;
  }
  const rate = data.rate >= 1000
    ? `~${fmt(Math.round(data.rate))}/detik`
    : `~${Number(data.rate).toFixed(2)}/detik`;
  let h = `<span class="k">Algoritma:</span> ${data.algorithm}\n`;
  h += `<span class="k">Percobaan:</span> ${fmt(data.attempts)}  <span class="k">Waktu:</span> ${data.elapsed}s  <span class="k">Kecepatan:</span> ${rate}\n\n`;
  if (data.found) {
    h += `<span class="ok big">✔ DIPECAHKAN: ${data.plaintext}</span>`;
  } else {
    h += `<span class="bad">✘ Tidak ditemukan.</span>`;
    if (data.stopped) h += `\n<span class="k">Dihentikan di batas ${data.budget || ""}s — terlalu lambat untuk diselesaikan.</span>`;
  }
  return h;
}

// ---------- Langkah 1: buat hash ----------
async function makeHash() {
  const pass = document.getElementById("p1-pass").value;
  const algo = document.getElementById("p1-algo").value;
  const out = document.getElementById("p1-out");
  out.textContent = "Membuat hash...";
  const { ok, data } = await postJSON("/api/make_hash", { password: pass, algo });
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }

  lastHash = { hash: data.hash, algo: data.algo };
  lastWrapped = null;
  const A = data.algo.toUpperCase();
  out.innerHTML = `<span class="k">${A}("${pass}") =</span>\n${data.hash}`;

  document.getElementById("p2-field").innerHTML = `<span class="k">Target (${A}):</span> ${data.hash}`;
  document.getElementById("p3-field").innerHTML = `<span class="k">Hash yang akan dibungkus:</span> ${data.hash}`;
  document.getElementById("p2-btn").disabled = false;
  document.getElementById("p3-btn").disabled = false;

  // reset langkah hilir
  document.getElementById("p2-out").textContent = "";
  document.getElementById("p3-out").textContent = "";
  document.getElementById("p4-field").textContent = "(bungkus dulu di langkah 3)";
  document.getElementById("p4-out").textContent = "";
  document.getElementById("p4-btn").disabled = true;
}

// ---------- Langkah 2: bobol hash cepat ----------
function toggleBruteP2() {
  const m = document.getElementById("p2-mode").value;
  document.getElementById("p2-brute").style.display = m === "bruteforce" ? "" : "none";
}
async function crackWeak() {
  if (!lastHash) return;
  const out = document.getElementById("p2-out");
  out.textContent = "Menyerang...";
  const mode = document.getElementById("p2-mode").value;
  const body = {
    hash: lastHash.hash,
    algorithm: lastHash.algo === "md5" ? "MD5" : "SHA-256",
    mode,
  };
  if (mode === "bruteforce") {
    body.charset = "lower";
    body.max_length = document.getElementById("p2-maxlen").value;
  }
  const { ok, data } = await postJSON("/api/crack", body);
  out.innerHTML = renderCrack(data, ok);
}

// ---------- Langkah 3: bungkus dengan Argon2id ----------
async function wrapHash() {
  if (!lastHash) return;
  const out = document.getElementById("p3-out");
  out.textContent = "Membungkus dengan Argon2id...";
  const { ok, data } = await postJSON("/api/wrap", { hash: lastHash.hash });
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }

  lastWrapped = { wrapped: data.wrapped, inner_algo: lastHash.algo };
  out.innerHTML = `<span class="k">Argon2id( ${lastHash.algo.toUpperCase()}-hash ) =</span>\n${data.wrapped}`;
  document.getElementById("p4-field").innerHTML = `<span class="k">Target (Argon2id):</span> ${data.wrapped}`;
  document.getElementById("p4-btn").disabled = false;
  document.getElementById("p4-out").textContent = "";
}

// ---------- Langkah 4: coba bobol hash terbungkus ----------
async function crackWrapped() {
  if (!lastWrapped) return;
  const out = document.getElementById("p4-out");
  out.textContent = "Menyerang lewat Argon2id (perlu beberapa detik)...";
  const { ok, data } = await postJSON("/api/crack", {
    hash: lastWrapped.wrapped,
    inner_algo: lastWrapped.inner_algo,
    allow_slow: true,
  });
  out.innerHTML = renderCrack(data, ok);
}

// ---------- Cracker manual (tempel hash sendiri) ----------
function toggleBruteMC() {
  const m = document.getElementById("mc-mode").value;
  const brute = m === "bruteforce";
  document.getElementById("mc-brute").style.display = brute ? "" : "none";
  document.getElementById("mc-warn").style.display = brute ? "" : "none";
}
async function crackManual() {
  const out = document.getElementById("mc-out");
  out.textContent = "Menyerang...";
  const mode = document.getElementById("mc-mode").value;
  const body = { hash: document.getElementById("mc-input").value, mode };
  if (mode === "bruteforce") {
    body.charset = "lower";
    body.max_length = document.getElementById("mc-maxlen").value;
  }
  const { ok, data } = await postJSON("/api/crack", body);
  out.innerHTML = renderCrack(data, ok);
}

// ---------- Identifier ----------
async function identify() {
  const out = document.getElementById("id-out");
  out.textContent = "Memproses...";
  const { data } = await postJSON("/api/identify", { hash: document.getElementById("id-input").value });
  if (!data.verdict) {
    out.innerHTML = `<span class="bad">Tidak dikenali.</span>\n${data.note || ""}`;
    return;
  }
  const tag = data.crackable
    ? '<span class="bad">hash cepat — BISA diserang cracker</span>'
    : '<span class="ok">lambat/aman — tidak bisa diserang cracker cepat</span>';
  let h = `<span class="verdict">➜ ${data.verdict}</span>\n${tag}\n`;
  if (data.candidates.length > 1) {
    h += `<span class="k">kemungkinan lain:</span> ${data.candidates.slice(1).map(c => c.name).join(", ")}\n`;
  }
  if (data.note) h += `\n<span class="k">Catatan:</span> ${data.note}`;
  out.innerHTML = h;
}

// ---------- Bonus: Vault AES-GCM ----------
async function vaultEncrypt() {
  const out = document.getElementById("v-out");
  document.getElementById("v-hint").textContent = "";
  out.textContent = "Menurunkan kunci dengan Argon2id...";
  const { ok, data } = await postJSON("/api/vault/encrypt", {
    master: document.getElementById("v-master").value,
    secret: document.getElementById("v-secret").value,
  });
  if (!ok) { out.innerHTML = `<span class="bad">${data.error}</span>`; return; }
  lastBlob = data.blob;
  let h = `<span class="k">${data.params.kdf} (${data.params.memory_mib} MiB, t=${data.params.time_cost}) + ${data.params.cipher}</span>\n`;
  h += `<span class="k">Waktu derivasi kunci:</span> <span class="ok">${data.kdf_seconds}s</span>\n`;
  h += `<span class="k">blob (salt+nonce+ciphertext, Base64):</span>\n${data.blob}`;
  out.innerHTML = h;
}
async function vaultDecrypt() {
  const hint = document.getElementById("v-hint");
  if (!lastBlob) { hint.innerHTML = '<span class="bad">Enkripsi dulu sesuatu.</span>'; return; }
  const { ok, data } = await postJSON("/api/vault/decrypt", {
    master: document.getElementById("v-master").value, blob: lastBlob,
  });
  hint.innerHTML = ok
    ? `<span style="color:var(--ok)">Dekripsi berhasil → "${data.plaintext}". GCM memverifikasi data tidak diubah.</span>`
    : `<span class="bad">${data.error}</span>`;
}
