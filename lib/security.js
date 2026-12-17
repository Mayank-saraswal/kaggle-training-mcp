import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { put } from '@vercel/blob';

export class SafeError extends Error {}
export const sha = (value) => createHash('sha256').update(value).digest('base64url');
export function equal(a, b) {
  return (
    typeof a === 'string' &&
    typeof b === 'string' &&
    timingSafeEqual(Buffer.from(sha(a)), Buffer.from(sha(b)))
  );
}
export const random = () => randomBytes(32).toString('base64url');

// A durable create-only operation across cold starts. Never store the input itself.
export async function claim(purpose, value) {
  try {
    await put('guards/' + purpose + '/' + sha(value), '1', {
      access: 'private',
      addRandomSuffix: false,
      allowOverwrite: false,
      abortSignal: AbortSignal.timeout(7000),
    });
  } catch {
    throw new SafeError(
      'Already used or private replay storage unavailable. Check status before retrying.',
    );
  }
}

export function signer(key, issuer) {
  if (!key || key.length < 32) throw new SafeError('Owner login is not configured.');
  const tag = (data) =>
    createHmac('sha256', key)
      .update(issuer + '|' + data)
      .digest('base64url');
  return {
    sign(type, fields, ttl) {
      const data = Buffer.from(
        JSON.stringify({ ...fields, type, nonce: random(), exp: Date.now() + ttl * 1000 }),
      ).toString('base64url');
      return data + '.' + tag(data);
    },
    verify(type, token) {
      if (typeof token !== 'string' || token.length > 16000) return null;
      const [data, mac, ...extra] = token.split('.');
      if (extra.length || !equal(mac, tag(data))) return null;
      const payload = JSON.parse(Buffer.from(data, 'base64url').toString());
      return payload.type === type && payload.exp > Date.now() ? payload : null;
    },
  };
}
