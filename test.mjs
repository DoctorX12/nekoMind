import assert from 'node:assert/strict';
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { seal, open } from './bundle.mjs';

const lines = Array.from({ length: 11000 }, (_, i) =>
  `vless://00000000-0000-4000-8000-000000000000@node-${i}.invalid:443?security=tls`
);
const input = Buffer.from(lines.join('\n'));
const key = randomBytes(32);
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const start = performance.now();
const bundle = seal(input, key, privateKey);
const sealed = performance.now();
const restored = open(bundle, key, publicKey);
const opened = performance.now();
assert.deepEqual(restored, input);
assert.equal(bundle.includes(Buffer.from('vless://')), false);
assert.notDeepEqual(seal(input, key, privateKey), bundle);
assert.throws(() => open(bundle, randomBytes(32), publicKey));
const modified = Buffer.from(bundle);
modified[32] ^= 1;
assert.throws(() => open(modified, key, publicKey), /signature/);
await writeFile('starter-test.bundle', bundle);
console.log(`PASS: ${lines.length} entries, ${bundle.length} bytes, seal+sign ${(sealed-start).toFixed(1)} ms, verify+open ${(opened-sealed).toFixed(1)} ms`);
