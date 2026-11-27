/* The tap payload every wallet shares (payload version 2): the offer a receiver seals into M4, and its text form, a
 * BIP-321 link. Four calls: `parseOffer`, `buildOffer`, `offerToLink`, `linkToOffer`. The rules are PAYLOAD-SPEC.md's:
 * one strict JSON reader (RFC 8259 and nothing more, no key twice, at most four levels), the invoice's own grammar (the
 * amount from the human-readable part, the bech32 checksum; never the signature, which is the paying wallet's), and a
 * small CBOR reader and writer for the NUT-18 request. No dependency: every line is here. */

export type OfferErrorKind =
  | 'TooLong' | 'BadJson' | 'WrongVersion' | 'NothingToPay' | 'BadInvoice' | 'NoAmount' | 'BadRequest'
  | 'AmountsDisagree' | 'RequiredKeyUnknown';

export class OfferError extends Error {
  readonly kind: OfferErrorKind;
  /** for `WrongVersion`: the version as it was written */
  readonly v?: string;
  constructor(kind: OfferErrorKind, message: string, v?: string) {
    super(message);
    this.name = 'OfferError';
    this.kind = kind;
    if (v !== undefined) this.v = v;
  }
}

/** What a request asks: its id, amount (in the unit, after the mint's input fee), unit, mints, and whether it wants a lock. */
export interface Asked { id: string; amount: number; unit: string; mints: string[]; locked: boolean }

export interface Offer {
  /** the BOLT11 invoice, lower case */
  invoice?: string;
  /** what the invoice asks, in millisats, read by the grammar of PAYLOAD-SPEC.md section 3 */
  msat?: bigint;
  /** the NUT-18 request, `creqA` form, given back with its `=` padding however it was written */
  request?: string;
  /** what the request asks (absent for a NUT-26 request carried as text from a link) */
  asked?: Asked;
  /** the receiver reached its mint a moment ago; absent when not known */
  up?: boolean;
}

export interface OfferParts { invoice?: string; request?: string; up?: boolean }

/** The most an offer's text may be, in bytes of UTF-8: it is padded to 2,048 with its 4-byte length inside. */
export const OFFER_MOST = 2044;

const enc = new TextEncoder();
const bytesOf = (s: string) => enc.encode(s).length;

/* ---- the strict reader (PAYLOAD-SPEC.md section 3, rule 0) ---- */

/** A number as it was written: the reader keeps its text, so no platform's floating point decides a verdict. */
export class JsonNumber {
  readonly raw: string;
  constructor(raw: string) { this.raw = raw; }
}
export type JsonValue = string | boolean | null | JsonNumber | JsonValue[] | { [k: string]: JsonValue };

/** The most levels of objects and arrays, the outermost counted as one. */
export const JSON_DEPTH = 4;

/**
 * Read one JSON object by RFC 8259 and nothing more: no byte-order mark, no lone surrogate (written or escaped), no
 * comment, no text after the object, at most `JSON_DEPTH` levels, no key twice in one object. Anything else throws
 * `BadJson`. Numbers come back as their text (`JsonNumber`).
 */
export function readJson(input: string | Uint8Array, depth = JSON_DEPTH): { [k: string]: JsonValue } {
  let s: string;
  if (typeof input === 'string') s = input;
  else {
    try { s = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input); } catch { throw bad('the text is not UTF-8'); }
  }
  let i = 0;
  const ws = () => { while (i < s.length && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r')) i++; };
  const value = (level: number): JsonValue => {
    ws();
    const c = s[i];
    if (c === '{' || c === '[') {
      if (level > depth) throw bad('nested more than ' + depth + ' levels');
      i++;
      ws();
      if (c === '[') {
        const out: JsonValue[] = [];
        if (s[i] === ']') { i++; return out; }
        for (;;) {
          out.push(value(level + 1));
          ws();
          if (s[i] === ',') { i++; continue; }
          if (s[i] === ']') { i++; return out; }
          throw bad('an array is not closed');
        }
      }
      const out: { [k: string]: JsonValue } = Object.create(null);
      const seen = new Set<string>();
      if (s[i] === '}') { i++; return out; }
      for (;;) {
        ws();
        if (s[i] !== '"') throw bad('a key is not a string');
        const k = string();
        if (seen.has(k)) throw bad('the key ' + JSON.stringify(k) + ' is written twice');
        seen.add(k);
        ws();
        if (s[i] !== ':') throw bad('a key has no value');
        i++;
        out[k] = value(level + 1);
        ws();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === '}') { i++; return out; }
        throw bad('an object is not closed');
      }
    }
    if (c === '"') return string();
    if (s.startsWith('true', i)) { i += 4; return true; }
    if (s.startsWith('false', i)) { i += 5; return false; }
    if (s.startsWith('null', i)) { i += 4; return null; }
    const m = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(s.slice(i, i + 400));
    if (!m || !m[0] || m[0] === '-') throw bad('a value that is not JSON');
    i += m[0].length;
    return new JsonNumber(m[0]);
  };
  const string = (): string => {
    i++;
    let out = '';
    for (;;) {
      if (i >= s.length) throw bad('a string is not closed');
      const ch = s.charCodeAt(i);
      if (ch === 0x22) { i++; return out; }
      if (ch < 0x20) throw bad('a control character in a string');
      if (ch === 0x5c) {
        const e = s[i + 1];
        i += 2;
        const simple: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (e in simple) { out += simple[e]; continue; }
        if (e !== 'u') throw bad('an escape that is not JSON');
        const hi = hex4();
        if (hi >= 0xdc00 && hi <= 0xdfff) throw bad('a lone surrogate');
        if (hi >= 0xd800 && hi <= 0xdbff) {
          if (s[i] !== '\\' || s[i + 1] !== 'u') throw bad('a lone surrogate');
          i += 2;
          const lo = hex4();
          if (!(lo >= 0xdc00 && lo <= 0xdfff)) throw bad('a lone surrogate');
          out += String.fromCharCode(hi, lo);
          continue;
        }
        out += String.fromCharCode(hi);
        continue;
      }
      if (ch >= 0xd800 && ch <= 0xdbff) {
        const lo = s.charCodeAt(i + 1);
        if (!(lo >= 0xdc00 && lo <= 0xdfff)) throw bad('a lone surrogate');
        out += s[i] + s[i + 1];
        i += 2;
        continue;
      }
      if (ch >= 0xdc00 && ch <= 0xdfff) throw bad('a lone surrogate');
      out += s[i];
      i++;
    }
  };
  const hex4 = (): number => {
    const h = s.slice(i, i + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(h)) throw bad('a \\u escape without four hex digits');
    i += 4;
    return parseInt(h, 16);
  };
  if (s.charCodeAt(0) === 0xfeff) throw bad('a byte-order mark');
  ws();
  if (s[i] !== '{') throw bad('the text is not a JSON object');
  const out = value(1) as { [k: string]: JsonValue };
  ws();
  if (i !== s.length) throw bad('text after the object');
  return out;
}

const bad = (why: string) => new OfferError('BadJson', 'The offer is not strict JSON: ' + why + '.');

/* ---- the invoice's grammar (PAYLOAD-SPEC.md section 3) ---- */

const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const NETWORKS = new Set(['bc', 'tb', 'tbs', 'bcrt', 'sb']);
const MOST_MSAT = 2100000000000000000n;

function bech32Holds(hrp: string, data: string): boolean {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  const step = (v: number) => {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let k = 0; k < 5; k++) if ((top >>> k) & 1) chk ^= G[k];
  };
  for (let k = 0; k < hrp.length; k++) step(hrp.charCodeAt(k) >>> 5);
  step(0);
  for (let k = 0; k < hrp.length; k++) step(hrp.charCodeAt(k) & 31);
  for (const c of data) step(BECH32.indexOf(c));
  return chk === 1;
}

/**
 * The amount a BOLT11 invoice asks, in millisats, by the grammar every reader applies the same way: the human-readable
 * part is what comes before the last `1`; after `ln` the network's letters, then digits with no leading zero and one of
 * `m u n p` or nothing; a `p` amount ends in `0`; zero and anything over 21 million bitcoin are refused; the bech32
 * checksum must hold. Throws `BadInvoice`, or `NoAmount` for an invoice that names none.
 */
export function invoiceMsat(invoice: string): bigint {
  const t = invoice;
  const no = (why: string) => new OfferError('BadInvoice', 'The invoice cannot be read: ' + why + '.');
  if (bytesOf(t) < 20 || bytesOf(t) > 2048) throw no('it is not 20 to 2,048 bytes long');
  if (!/^[a-z0-9]+$/.test(t)) throw no('it is not all lower-case letters and digits');
  const sep = t.lastIndexOf('1');
  if (sep < 0) throw no('it has no separator');
  const hrp = t.slice(0, sep), data = t.slice(sep + 1);
  if (data.length < 7 || [...data].some((c) => BECH32.indexOf(c) < 0)) throw no('its data part is not bech32');
  const m = /^ln([a-z]+?)([0-9]*)([munp]?)$/.exec(hrp);
  if (!m) throw no('its prefix is not ln, a network and an amount');
  let net = m[1], digits = m[2], mult = m[3];
  // with no digits the multiplier letter is part of the network's letters (lnbcrt, lntbs)
  if (!digits && mult) { net += mult; mult = ''; }
  if (!NETWORKS.has(net)) throw no('it is for no network known');
  if (!bech32Holds(hrp, data)) throw no('its checksum does not hold');
  if (!digits) throw new OfferError('NoAmount', 'The invoice names no amount.');
  if (digits.startsWith('0')) throw no('its amount has a leading zero');
  const n = BigInt(digits);
  let msat: bigint;
  if (mult === 'p') {
    if (n % 10n !== 0n) throw no('its amount is not a whole millisat');
    msat = n / 10n;
  } else msat = n * ({ '': 100000000000n, m: 100000000n, u: 100000n, n: 100n } as Record<string, bigint>)[mult];
  if (msat <= 0n) throw no('its amount is zero');
  if (msat > MOST_MSAT) throw no('its amount is more than there is');
  return msat;
}

/* ---- the NUT-18 request: a small CBOR subset, read and written ---- */

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function base64urlDecode(body: string): Uint8Array | null {
  const bare = body.replace(/=+$/, '');
  const pad = body.length - bare.length;
  if (pad && (pad > 2 || body.length % 4 !== 0)) return null;
  if (bare.length % 4 === 1) return null;
  const out: number[] = [];
  let acc = 0, bits = 0;
  for (const c of bare) {
    const v = B64URL.indexOf(c);
    if (v < 0) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 255); }
  }
  // the bits left over must be zero, so a request has one spelling only
  if (bits && (acc & ((1 << bits) - 1)) !== 0) return null;
  return Uint8Array.from(out);
}

function base64urlEncode(b: Uint8Array): string {
  let out = '';
  for (let k = 0; k < b.length; k += 3) {
    const n = (b[k] << 16) | ((b[k + 1] ?? 0) << 8) | (b[k + 2] ?? 0);
    const left = b.length - k;
    out += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63] + (left > 1 ? B64URL[(n >> 6) & 63] : '=') + (left > 2 ? B64URL[n & 63] : '=');
  }
  return out;
}

type Cbor = number | string | boolean | null | Uint8Array | Cbor[] | Map<string, Cbor>;
const CBOR_DEPTH = 6;

/** Definite lengths only, text keys only, no tag, no float, no key twice, at most `CBOR_DEPTH` levels, every byte used. */
function readCbor(b: Uint8Array): Cbor {
  let i = 0;
  const no = () => new OfferError('BadRequest', 'The Cashu request is not the CBOR NUT-18 names.');
  const head = (): [number, number] => {
    if (i >= b.length) throw no();
    const first = b[i++], major = first >> 5, info = first & 31;
    if (info < 24) return [major, info];
    const size = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : 0;
    if (!size || i + size > b.length) throw no();
    let n = 0;
    for (let k = 0; k < size; k++) n = n * 256 + b[i++];
    if (!Number.isSafeInteger(n)) throw no();
    return [major, n];
  };
  const item = (depth: number): Cbor => {
    if (depth > CBOR_DEPTH) throw no();
    const [major, n] = head();
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: case 3: {
        if (i + n > b.length) throw no();
        const raw = b.slice(i, i + n);
        i += n;
        if (major === 2) return raw;
        try { return new TextDecoder('utf-8', { fatal: true }).decode(raw); } catch { throw no(); }
      }
      case 4: {
        const out: Cbor[] = [];
        for (let k = 0; k < n; k++) out.push(item(depth + 1));
        return out;
      }
      case 5: {
        const out = new Map<string, Cbor>();
        for (let k = 0; k < n; k++) {
          const key = item(depth + 1);
          if (typeof key !== 'string') throw no();
          if (out.has(key)) throw no();
          out.set(key, item(depth + 1));
        }
        return out;
      }
      case 7:
        if (n === 20) return false;
        if (n === 21) return true;
        if (n === 22 || n === 23) return null;
        throw no();
      default: throw no();
    }
  };
  const v = item(1);
  if (i !== b.length) throw no();
  return v;
}

function writeCbor(v: Cbor): number[] {
  const head = (major: number, n: number): number[] => {
    if (n < 24) return [(major << 5) | n];
    if (n < 0x100) return [(major << 5) | 24, n];
    if (n < 0x10000) return [(major << 5) | 25, n >> 8, n & 255];
    if (n < 0x100000000) return [(major << 5) | 26, (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
    const hi = Math.floor(n / 0x100000000), lo = n >>> 0;
    return [(major << 5) | 27, (hi >>> 24) & 255, (hi >>> 16) & 255, (hi >>> 8) & 255, hi & 255, (lo >>> 24) & 255, (lo >>> 16) & 255, (lo >>> 8) & 255, lo & 255];
  };
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') { const t = enc.encode(v); return head(3, t.length).concat(Array.from(t)); }
  if (typeof v === 'boolean') return [v ? 0xf5 : 0xf4];
  if (v === null) return [0xf6];
  if (v instanceof Uint8Array) return head(2, v.length).concat(Array.from(v));
  if (Array.isArray(v)) return v.reduce((out: number[], x) => out.concat(writeCbor(x)), head(4, v.length));
  const out = head(5, v.size);
  for (const [k, x] of v) out.push(...writeCbor(k), ...writeCbor(x));
  return out;
}

/** Read a `creqA` request (padded or not). Throws `BadRequest`. */
export function readRequest(req: string): Asked {
  const no = (why: string) => new OfferError('BadRequest', 'The Cashu request cannot be read: ' + why + '.');
  if (bytesOf(req) < 20 || bytesOf(req) > 4096) throw no('it is not 20 to 4,096 bytes long');
  if (!req.startsWith('creqA')) throw no('it does not begin creqA');
  const raw = base64urlDecode(req.slice(5));
  if (!raw) throw no('it is not URL-safe base64');
  const map = readCbor(raw);
  if (!(map instanceof Map)) throw no('it is not a map');
  const i = map.get('i'), a = map.get('a'), u = map.get('u'), m = map.get('m'), d = map.get('d');
  if (typeof i !== 'string' || !i) throw no('it has no id');
  if (typeof a !== 'number' || !Number.isSafeInteger(a) || a < 1) throw no('it has no amount');
  if (u !== 'sat' && u !== 'usd') throw no('its unit is not sat or usd');
  if (!Array.isArray(m) || !m.length || m.some((x) => typeof x !== 'string' || !x)) throw no('it names no mint');
  if (d !== undefined && typeof d !== 'string') throw no('its description is not text');
  // the other keys NUT-18 names, when present, are of the kind it gives them
  const s = map.get('s'), t = map.get('t'), lock = map.get('nut10');
  if (s !== undefined && typeof s !== 'boolean') throw no('its single-use mark is not true or false');
  if (t !== undefined && (!Array.isArray(t) || t.some((x) => !(x instanceof Map)))) throw no('its transports are not a list of transports');
  if (lock !== undefined && (!(lock instanceof Map) || typeof lock.get('k') !== 'string' || typeof lock.get('d') !== 'string')) throw no('its lock is not a lock');
  return { id: i, amount: a, unit: u, mints: m as string[], locked: map.has('nut10') };
}

/** Write a `creqA` request as cashu-ts writes it (keys t, i, a, u, m, d, s; `=` padding), no transport and no lock. */
export function writeRequest(r: { id: string; amount: number; unit: string; mints: string[]; description?: string }): string {
  const map = new Map<string, Cbor>([['t', []], ['i', r.id], ['a', r.amount], ['u', r.unit], ['m', r.mints]]);
  if (r.description) map.set('d', r.description);
  map.set('s', true);
  return 'creqA' + base64urlEncode(Uint8Array.from(writeCbor(map)));
}

const padded = (req: string) => { const bare = req.replace(/=+$/, ''); return bare + '='.repeat((4 - ((bare.length - 5) % 4)) % 4); };

/* ---- the four calls ---- */

/** Read an offer by the rules of PAYLOAD-SPEC.md section 3. Throws `OfferError`. */
export function parseOffer(text: string | Uint8Array): Offer {
  const size = typeof text === 'string' ? bytesOf(text) : text.length;
  if (size > OFFER_MOST) throw new OfferError('TooLong', 'The offer is longer than ' + OFFER_MOST + ' bytes.');
  const o = readJson(text);
  const v = o.v;
  if (!(v instanceof JsonNumber) || v.raw !== '2') {
    const said = v instanceof JsonNumber ? v.raw : v === undefined ? 'none' : JSON.stringify(v);
    throw new OfferError('WrongVersion', 'The offer is of payload version ' + said + '; this reads version 2. The other phone, or this one, needs an update.', said);
  }
  const out: Offer = {};
  if ('inv' in o) {
    if (typeof o.inv !== 'string') throw new OfferError('BadInvoice', 'The offer’s invoice is not text.');
    out.msat = invoiceMsat(o.inv);
    out.invoice = o.inv;
  }
  if ('req' in o) {
    if (typeof o.req !== 'string') throw new OfferError('BadRequest', 'The offer’s Cashu request is not text.');
    if (o.req.length > 5 && /^creqa$/i.test(o.req.slice(0, 5)) && !o.req.startsWith('creqA')) throw new OfferError('BadRequest', 'The Cashu request in a tap is written creqA.');
    out.asked = readRequest(o.req);
    out.request = padded(o.req);
  }
  if (!out.invoice && !out.request) throw new OfferError('NothingToPay', 'The offer holds neither an invoice nor a Cashu request.');
  agree(out);
  if (o.up === true || o.up === false) out.up = o.up;
  return out;
}

function agree(o: Offer): void {
  if (o.msat !== undefined && o.asked && o.asked.unit === 'sat' && o.msat !== BigInt(o.asked.amount) * 1000n) {
    throw new OfferError('AmountsDisagree', 'The two amounts in this offer do not agree.');
  }
}

/** Write an offer: `v` first, then `inv`, then `req` (padded), then `up`. Refuses anything `parseOffer` would refuse. */
export function buildOffer(parts: OfferParts): string {
  const o: Record<string, unknown> = { v: 2 };
  if (parts.invoice !== undefined) o.inv = parts.invoice;
  if (parts.request !== undefined) o.req = /^creqA/.test(parts.request) ? padded(parts.request) : parts.request;
  if (parts.up === true || parts.up === false) o.up = parts.up;
  const text = JSON.stringify(o);
  parseOffer(text);
  return text;
}

/** The BIP-321 text form: `bitcoin:?lightning=<inv>&creq=<req without its padding>`. */
export function offerToLink(offer: Offer): string {
  const q: string[] = [];
  if (offer.invoice) q.push('lightning=' + offer.invoice);
  if (offer.request) q.push('creq=' + offer.request.replace(/=+$/, ''));
  return 'bitcoin:?' + q.join('&');
}

/** And back (PAYLOAD-SPEC.md section 7). `v` is 2 and `up` absent; the request comes back padded. Throws `OfferError`. */
export function linkToOffer(link: string): Offer {
  const t = String(link);
  if (!/^bitcoin:/i.test(t)) throw new OfferError('NothingToPay', 'That is not a bitcoin: link.');
  const at = t.indexOf('?');
  const query = at < 0 ? '' : t.slice(at + 1);
  const pairs: Array<[string, string | null]> = [];
  for (const part of query ? query.split('&') : []) {
    if (!part) continue;
    const eq = part.indexOf('=');
    const key = asciiLower(eq < 0 ? part : part.slice(0, eq));
    pairs.push([key, unescape1(eq < 0 ? '' : part.slice(eq + 1))]);
  }
  for (const [k] of pairs) {
    if (k.startsWith('req-')) throw new OfferError('RequiredKeyUnknown', 'The link asks for something this wallet does not know (' + k + ').');
  }
  const out: Offer = {};
  const invs = pairs.filter(([k]) => k === 'lightning');
  if (invs.length) {
    let first: OfferError | null = null;
    for (const [, val] of invs) {
      try {
        // ASCII only, lower-cased by ASCII only: no other letter folds into an invoice's
        if (val === null || /[^\x00-\x7f]/.test(val)) throw new OfferError('BadInvoice', 'The invoice in the link is not written as a link writes it.');
        const inv = /[a-z]/.test(val) ? val : asciiLower(val);
        out.msat = invoiceMsat(inv);
        out.invoice = inv;
        break;
      } catch (e) { if (!first) first = e as OfferError; }
    }
    if (!out.invoice) throw first!;
  }
  const reqs = pairs.filter(([k]) => k === 'creq');
  if (reqs.length) {
    const val = reqs[0][1];
    if (val === null || /[+/]/.test(val)) throw new OfferError('BadRequest', 'The Cashu request in the link is not URL-safe base64.');
    if (/^creqb1/i.test(val)) {
      // a NUT-26 request is passed on as text, once it is 20 to 4,096 bech32 letters in one case, as bech32 asks.
      const oneCase = !/[A-Z]/.test(val) || !/[a-z]/.test(val);
      if (!oneCase || !/^creqb1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/i.test(val) || val.length < 20 || val.length > 4096) throw new OfferError('BadRequest', 'The link’s creqb1 request is not 20 to 4,096 bech32 letters in one case.');
      out.request = val;
    }
    else if (/^creqa/i.test(val)) {
      // read as written (with its padding or none, never a wrong one), and given back padded
      out.asked = readRequest('creqA' + val.slice(5));
      out.request = padded('creqA' + val.slice(5));
    } else throw new OfferError('BadRequest', 'The link’s creq is not a Cashu request.');
  }
  if (!out.invoice && !out.request) throw new OfferError('NothingToPay', 'The link holds neither an invoice nor a Cashu request.');
  const amounts = pairs.filter(([k]) => k === 'amount');
  if (out.invoice && amounts.length) {
    const a = amounts[0][1];
    const m = a === null ? null : /^([0-9]{1,8})(?:\.([0-9]{1,8}))?$/.exec(a);
    if (!m) throw new OfferError('AmountsDisagree', 'The link’s amount is not written as BIP-321 writes one.');
    const sats = BigInt(m[1]) * 100000000n + BigInt((m[2] || '').padEnd(8, '0') || '0');
    if (sats * 1000n !== out.msat) throw new OfferError('AmountsDisagree', 'The link’s amount is not the invoice’s.');
  }
  agree(out);
  return out;
}

/** A to Z lower-cased and nothing else changed. */
const asciiLower = (v: string) => v.replace(/[A-Z]/g, (c) => c.toLowerCase());

/** Percent-decode once, `%XX` only: a `+` stays a plus. Null for an escape that is not one. */
function unescape1(v: string): string | null {
  if (!/^(?:[^%]|%[0-9a-fA-F]{2})*$/.test(v)) return null;
  try { return decodeURIComponent(v); } catch { return null; }
}
