/* Bytes, hex and hashes: the few helpers every other file uses. No state. */
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';

export function hexOf(bytes: Uint8Array | ArrayLike<number>): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += (bytes[i] & 255).toString(16).padStart(2, '0');
  return out;
}

export function bytesOf(hex: string): Uint8Array {
  const h = String(hex).toLowerCase();
  if (h.length % 2 || /[^0-9a-f]/.test(h)) throw new Error('not hex: ' + h.slice(0, 16));
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

export function isHex(s: unknown, bytes: number): s is string {
  return typeof s === 'string' && s.length === bytes * 2 && /^[0-9a-f]*$/.test(s);
}

export function concat(...parts: Array<Uint8Array | number[]>): Uint8Array {
  const n = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(n);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/* Text as one byte a character. Every text the card hashes is ASCII (JSON of hex and digits, labels). */
export function ascii(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 255;
  return out;
}

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

export function byteHex(n: number): string {
  return ((Number(n) & 255) >>> 0).toString(16).padStart(2, '0');
}

export function u32Hex(n: number): string {
  return (Number(n) >>> 0).toString(16).padStart(8, '0');
}

/* A big-endian u32 at byte offset `at` of a hex string. */
export function u32At(hex: string, at: number): number {
  return parseInt(hex.substr(at * 2, 8), 16);
}

/* Fresh random bytes from the platform (WebCrypto; on React Native, react-native-get-random-values or the SDK's own polyfill). */
export function randomBytes(n: number): Uint8Array {
  const c = (globalThis as { crypto?: { getRandomValues?: (a: Uint8Array) => Uint8Array } }).crypto;
  if (!c || typeof c.getRandomValues !== 'function') {
    throw new Error('No secure random source: install a crypto.getRandomValues polyfill (react-native-get-random-values).');
  }
  const out = new Uint8Array(n);
  c.getRandomValues(out);
  return out;
}
