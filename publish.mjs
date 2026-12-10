import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { seal, open } from './bundle.mjs';

const [input, output] = process.argv.slice(2);
const payload = readFileSync(input);
const key = Buffer.from(process.env.BUNDLE_AES, 'base64');
const encrypted = seal(payload, key, process.env.BUNDLE_SIGNING_PEM);
assert.deepEqual(open(encrypted, key, readFileSync(new URL('./verify.pem', import.meta.url))), payload);
writeFileSync(output, encrypted);
