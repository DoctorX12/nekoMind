import { createCipheriv, createDecipheriv, randomBytes, sign, verify } from 'node:crypto';

const header = Buffer.from('CB01');

export function seal(plaintext, key, signingKey) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const body = Buffer.concat([header, nonce, cipher.getAuthTag(), ciphertext]);
  return Buffer.concat([body, sign(null, body, signingKey)]);
}

export function open(bundle, key, verificationKey) {
  if (bundle.length < 96 || !bundle.subarray(0, 4).equals(header)) {
    throw new Error('Invalid bundle header');
  }
  const body = bundle.subarray(0, -64);
  if (!verify(null, body, verificationKey, bundle.subarray(-64))) {
    throw new Error('Invalid bundle signature');
  }
  const cipher = createDecipheriv('aes-256-gcm', key, body.subarray(4, 16));
  cipher.setAuthTag(body.subarray(16, 32));
  return Buffer.concat([cipher.update(body.subarray(32)), cipher.final()]);
}
