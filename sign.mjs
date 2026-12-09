// Reads hosts.txt (one https://domain per line, # = comment), writes the signed hosts.json.
// The private key stays in secret/ on this PC only (never pushed).
import { createPrivateKey, createPublicKey, sign, verify, randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));
const lines = readFileSync(join(dir, 'hosts.txt'), 'utf8').split(/\r?\n/);
const hosts = [];
for (let l of lines) {
  l = l.replace(/#.*/, '').trim().toLowerCase().replace(/\/+$/, '');
  if (!l) continue;
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(l.replace(/^https:\/\//, ''))) {
    console.error('هوست غلط: ' + l); process.exit(1);
  }
  if (!l.startsWith('https://')) l = 'https://' + l;
  if (!hosts.includes(l)) hosts.push(l);
}
if (!hosts.length) { console.error('القائمة فاضية — لازم هوست واحد على الأقل'); process.exit(1); }
if (hosts.length > 8) { console.error('الحد 8 هوستات'); process.exit(1); }

const ts = Math.floor(Date.now() / 1000);
const msg = 'majed-hosts\n' + ts + '\n' + hosts.join('\n');
const key = createPrivateKey(readFileSync(join(dir, 'secret', 'hosts-sign.pem')));
const sig = sign('sha256', Buffer.from(msg), key).toString('base64');
const pub = createPublicKey(key);
if (!verify('sha256', Buffer.from(msg), pub, Buffer.from(sig, 'base64'))) throw new Error('verify failed');

const signed = JSON.stringify({ v: 1, ts, hosts, sig }, null, 1) + '\n';
writeFileSync(join(dir, 'hosts.json'), signed);   // plaintext — read by app <= 1.4.4 (remove once all have updated)

// 1.4.5+: the SAME signed list, encrypted (AES-256-GCM) so the hosts are not readable in the repo.
// File = base64( iv[12] | ciphertext | tag[16] ). Key: secret/hosts-enc.key (never pushed), also inside the app.
const ek = Buffer.from(readFileSync(join(dir, 'secret', 'hosts-enc.key'), 'utf8').trim(), 'base64');
if (ek.length !== 32) throw new Error('bad hosts-enc.key');
const iv = randomBytes(12);
const c = createCipheriv('aes-256-gcm', ek, iv);
c.setAAD(Buffer.from('majed-h2'));
const ct = Buffer.concat([c.update(signed, 'utf8'), c.final()]);
const blob = Buffer.concat([iv, ct, c.getAuthTag()]);
// self-check: decrypt again before publishing
const d = createDecipheriv('aes-256-gcm', ek, blob.subarray(0, 12));
d.setAAD(Buffer.from('majed-h2'));
d.setAuthTag(blob.subarray(blob.length - 16));
if (Buffer.concat([d.update(blob.subarray(12, blob.length - 16)), d.final()]).toString('utf8') !== signed) throw new Error('h2 self-check failed');
writeFileSync(join(dir, 'h2.dat'), blob.toString('base64') + '\n');

console.log('تم التوقيع والتشفير:\n  ' + hosts.join('\n  '));
