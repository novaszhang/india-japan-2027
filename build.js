#!/usr/bin/env node
// Encrypts src/index.html into a password-protected index.html for GitHub Pages.
//
//   node build.js            asks for the password, writes index.html
//   node build.js out.html   writes somewhere else
//
// Set SITE_PASSWORD to skip the prompt.
// AES-256-GCM with a PBKDF2-SHA256 key. The salt is kept between builds so
// "remember me" on people's devices keeps working after you republish.

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { askPassword, ITERATIONS } = require("./crypt-common");

const SRC = path.join(__dirname, "src", "index.html");
const OUT = path.resolve(process.argv[2] || path.join(__dirname, "index.html"));

function existingSalt() {
  try {
    const m = fs.readFileSync(OUT, "utf8").match(/"salt":"([A-Za-z0-9+/=]+)"/);
    return m ? Buffer.from(m[1], "base64") : null;
  } catch { return null; }
}

function lockPage(payload) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Trip 2027</title>
<style>
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
    font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: #faf8f5; color: #1f2328; }
  form { background: #fff; border: 1px solid #e6e1da; border-radius: 12px; padding: 2rem;
    width: min(340px, 90vw); box-shadow: 0 4px 20px rgba(0,0,0,.05); }
  h1 { font-size: 1.3rem; margin: 0 0 1rem; }
  input[type=password] { width: 100%; box-sizing: border-box; font: inherit; padding: .6rem .75rem;
    border: 1px solid #d4cec6; border-radius: 8px; }
  label { display: flex; gap: .4rem; align-items: center; margin: .75rem 0 1rem; font-size: .9rem; color: #6a6f76; }
  button { width: 100%; font: inherit; font-weight: 600; padding: .6rem; border: 0; border-radius: 8px;
    background: #b8322a; color: #fff; cursor: pointer; }
  button:disabled { opacity: .6; }
  #err { color: #b8322a; font-size: .9rem; min-height: 1.3em; margin: .5rem 0 0; }
</style>
</head>
<body>
<form id="f">
  <h1>Enter password</h1>
  <input type="password" id="pw" autocomplete="current-password" autofocus required>
  <label><input type="checkbox" id="remember" checked> Remember on this device</label>
  <button id="go">Open</button>
  <p id="err"></p>
</form>
<script>
const P = ${JSON.stringify(payload)};
const STORE = "trip-site-key";
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const toB64 = u => btoa(String.fromCharCode(...u));

async function deriveRaw(pw) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: b64(P.salt), iterations: P.iter, hash: "SHA-256" }, base, 256));
}
async function decrypt(raw) {
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(P.iv) }, key, b64(P.ct));
  return new TextDecoder().decode(pt);
}
// Replace the lock page only after it has finished loading (otherwise the
// browser appends instead of replacing), and only once.
let shown = false;
async function show(html) {
  if (shown) return;
  shown = true;
  if (document.readyState === "loading") {
    await new Promise(r => document.addEventListener("DOMContentLoaded", r, { once: true }));
  }
  document.open(); document.write(html); document.close();
}
// Storage can be blocked (private browsing, strict settings): never let that break unlocking.
const store = {
  get() { try { return localStorage.getItem(STORE); } catch { return null; } },
  set(v) { try { localStorage.setItem(STORE, v); } catch {} },
  clear() { try { localStorage.removeItem(STORE); } catch {} },
};

(async () => {
  const saved = store.get();
  if (saved) {
    try { show(await decrypt(b64(saved))); return; }
    catch { store.clear(); }
  }
})();

document.getElementById("f").addEventListener("submit", async e => {
  e.preventDefault();
  const btn = document.getElementById("go"), err = document.getElementById("err");
  if (!window.crypto || !crypto.subtle) {
    err.textContent = "This page has to be opened over https to unlock.";
    return;
  }
  btn.disabled = true; err.textContent = "";
  let html, raw;
  try {
    raw = await deriveRaw(document.getElementById("pw").value);
    html = await decrypt(raw);
  } catch {
    html = null;
  }
  if (html !== null) {
    if (document.getElementById("remember").checked) store.set(toB64(raw));
    show(html);
  } else {
    err.textContent = "Wrong password.";
    btn.disabled = false;
  }
});
</script>
</body>
</html>
`;
}

(async () => {
  if (!fs.existsSync(SRC)) {
    console.error(`Missing ${SRC}. Run "node decrypt.js" to recover it from the published index.html.`);
    process.exit(1);
  }
  let pw = process.env.SITE_PASSWORD;
  if (!pw) {
    pw = await askPassword("Password: ");
    const again = await askPassword("Again:    ");
    if (pw !== again) { console.error("Passwords don't match."); process.exit(1); }
  }
  if (!pw) { console.error("Empty password."); process.exit(1); }

  const salt = existingSalt() || crypto.randomBytes(16);
  const key = crypto.pbkdf2Sync(pw, salt, ITERATIONS, 32, "sha256");
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(fs.readFileSync(SRC)), cipher.final(), cipher.getAuthTag()]);

  fs.writeFileSync(OUT, lockPage({
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    iter: ITERATIONS,
    ct: ct.toString("base64"),
  }));
  console.log(`Wrote ${path.relative(process.cwd(), OUT) || OUT}`);
})();
