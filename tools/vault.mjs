#!/usr/bin/env node
// Encrypts the private sources (src/) into vault.enc, or restores them.
// The password is read from the NUCTP_PW environment variable and is never written to disk.
//
//   NUCTP_PW='…' node tools/vault.mjs pack     # src/  -> vault.enc
//   NUCTP_PW='…' node tools/vault.mjs unpack   # vault.enc -> src/
//
// Key: PBKDF2-SHA256 (600,000 rounds) -> 64 bytes. Bytes 0-31 = AES-256-GCM key,
// bytes 32-63 = sign-in token sent to Google. The salt is fixed after the first pack,
// so answers encrypted earlier stay readable after every rebuild.
import { readFileSync, writeFileSync, readdirSync, statSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname, relative } from 'node:path';
import { webcrypto as crypto } from 'node:crypto';

const ROOT = join(dirname(new URL(import.meta.url).pathname), '..');
const SRC = join(ROOT, 'src'), VAULT = join(ROOT, 'vault.enc'), ITER = 600000;
const b64 = u => Buffer.from(u).toString('base64');
const ub64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const hex = u => Buffer.from(u).toString('hex');

async function derive(pw, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base, 512));
  const key = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { key, auth: hex(bits.slice(32)) };
}
const walk = d => readdirSync(d).flatMap(n => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });

const pw = process.env.NUCTP_PW;
if (!pw || pw.length < 8) { console.error('Set NUCTP_PW (at least 8 characters).'); process.exit(1); }
const cmd = process.argv[2];

if (cmd === 'pack') {
  const old = existsSync(VAULT) ? JSON.parse(readFileSync(VAULT, 'utf8')) : null;
  const salt = old ? ub64(old.salt) : crypto.getRandomValues(new Uint8Array(16));
  const { key, auth } = await derive(pw, salt);
  if (old) {   // refuse to re-key with a different password by mistake
    try { await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(old.iv) }, key, ub64(old.ct)); }
    catch { console.error('This password does not open the existing vault.enc. Delete vault.enc first to change the password.'); process.exit(1); }
  }
  // put the sign-in check (a hash of the token, not the password) into the Apps Script code
  const gs = join(SRC, 'apps-script', 'Code.gs');
  const authHash = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(auth))));
  writeFileSync(gs, readFileSync(gs, 'utf8').replace(/const AUTH_HASH = '[0-9a-f]*';/, `const AUTH_HASH = '${authHash}';`));
  const files = Object.fromEntries(walk(SRC).sort().map(p => [relative(SRC, p).split('\\').join('/'), readFileSync(p, 'utf8')]));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify({ files }))));
  writeFileSync(VAULT, JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) }));
  console.log(`Packed ${Object.keys(files).length} files into vault.enc (${(ct.length / 1024).toFixed(0)} KB).`);
} else if (cmd === 'unpack') {
  const v = JSON.parse(readFileSync(VAULT, 'utf8'));
  const { key } = await derive(pw, ub64(v.salt));
  let plain;
  try { plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub64(v.iv) }, key, ub64(v.ct)); }
  catch { console.error('Wrong password.'); process.exit(1); }
  const { files } = JSON.parse(new TextDecoder().decode(plain));
  for (const [rel, text] of Object.entries(files)) { const p = join(SRC, rel); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, text); }
  console.log(`Restored ${Object.keys(files).length} files into src/.`);
} else {
  console.error('Usage: NUCTP_PW=… node tools/vault.mjs pack|unpack'); process.exit(1);
}
