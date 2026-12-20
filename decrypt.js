#!/usr/bin/env node
// Recovers the readable page from the published, encrypted index.html.
//
//   node decrypt.js                    index.html -> src/index.html
//   node decrypt.js in.html out.html
//
// Never overwrites an existing file: if the output exists, it writes
// a .recovered.html file next to it instead. Set SITE_PASSWORD to skip the prompt.

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { askPassword } = require("./crypt-common");

const IN = path.resolve(process.argv[2] || path.join(__dirname, "index.html"));
let OUT = path.resolve(process.argv[3] || path.join(__dirname, "src", "index.html"));

(async () => {
  const m = fs.readFileSync(IN, "utf8").match(/const P = (\{.*?\});/);
  if (!m) { console.error(`No encrypted payload found in ${IN}.`); process.exit(1); }
  const P = JSON.parse(m[1]);

  const pw = process.env.SITE_PASSWORD || await askPassword("Password: ");
  const key = crypto.pbkdf2Sync(pw, Buffer.from(P.salt, "base64"), P.iter, 32, "sha256");
  const data = Buffer.from(P.ct, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(P.iv, "base64"));
  decipher.setAuthTag(data.subarray(data.length - 16));

  let html;
  try {
    html = Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]);
  } catch {
    console.error("Wrong password.");
    process.exit(1);
  }

  if (fs.existsSync(OUT)) OUT = OUT.replace(/\.html$/, "") + ".recovered.html";
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, html);
  console.log(`Wrote ${path.relative(process.cwd(), OUT) || OUT}`);
})();
