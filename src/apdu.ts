/* The card's commands and the layouts of its answers, protocol 3.0, byte for byte as the card repository's spec/APDU.md
 * (protocol 3.0) gives them; 3.1 (`03 01`) is the same wire, its waits and held taps shorter. Nothing here talks to a card or
 * a mint. */
import { pointFromHex } from '@cashu/cashu-ts';
import { ascii, byteHex, hexOf, isHex, sha256, u32At, u32Hex, bytesOf, concat } from './bytes.js';
import { CARD_AID } from './transport.js';
import { CardError } from './errors.js';

/** The protocol major this package speaks: every minor of it is taken, every other major refused (the card's D205). A
 * minor never changes what a reader sends or reads: 3.1 is 3.0's wire with shorter waits, and a minor this package does not
 * know yet is taken the same way (never refused, which would leave a holder's money on a card no reader takes). */
export const CARD_MAJOR = 3;
/** The minors of 3 this package was built against and tested with: 0 (3.0) and 1 (3.1). Informational: every minor is taken. */
export const CARD_MINORS_KNOWN: readonly number[] = [0, 1];
/** GET_INFO byte 8: 4, pieces with one signature a payment (NUT-11 SIG_ALL); 5 while the keyset table holds a keyset of the
 * other unit than the card's. */
export const CARD_FORMAT_ALL = 4;
export const CARD_FORMAT_UNITS = 5;
export const CARD_SLOTS = 128;
export const CARD_SLOT_BYTES = 82;
export const CARD_PIECE_BYTES = 81;
export const CARD_MINT_MAX = 77;
export const CARD_FACTORY_MINT = '-';
export const CARD_DAY = 86400;
/** Openings of the card's own change, in all (those still owed by earlier payments among them). */
export const CARD_OPENINGS = 8;
/** With the card's own change: at most this many pieces, and this many outputs with the change (else 6AA0, the card's D224). */
export const CHANGE_PIECES_MOST = 32;
export const CHANGE_OUTPUTS_MOST = 16;
/** The most SPEND_ALL_SIGN "not yet" answers a payment can have, and a few more: the longest wait of a 3.0 card is 1,022
 * answers (ten for the first limit's worth over its limit on one payment, four for each after); of a 3.1 card 508 (two a
 * limit's worth past the first, with no larger first step: 2 x 254). One bound for every minor, above both, so that no card of
 * major 3, a minor not known yet among them, is given up while it keeps its own rule: at about 0.47 to 0.75 s an asking, a
 * 3.1 card's longest wait is about 4 to 6.5 minutes of holding and a 3.0 card's about 8 to 13. A card that asks for more is
 * not keeping its rule; the library stops there, with nothing signed. The same as card-rust's SIGN_WAITS_MOST. */
export const SIGN_ANSWERS_MOST = 1_030;
/** The most VERIFY_PIN "keep holding" answers one PIN can have (a card with no owner makes a wrong PIN's next try wait, at
 * most 16,384 answers). The same as card-rust's PIN_WAITS_MOST. */
export const PIN_ANSWERS_MOST = 16_384 + 16;

/** The instructions, by name. `53` is REFRESH on 3.0 (an owner's command) and never sent here. */
export const INS = {
  info: '01', key: '10', balance: '11', auth: '15', card: '16', pieces: '17', getChange: '19', dleq: '1a', outbox: '1b',
  cert: '1c', begin: '22', outputs: '23', signAll: '24', again: '25', change: '26', loadChange: '27', load: '30',
  header: '36', tell: '37', keys: '38', verify: '40', nonce: '44',
} as const;

export const SELECT_APDU = '00a40400' + byteHex(CARD_AID.length / 2) + CARD_AID.toLowerCase() + '00';

/** B0 ins p1 p2 [Lc data] [Le]. */
export function command(ins: string, p1 = 0, data = '', le?: number, p2 = 0): string {
  return 'b0' + ins + byteHex(p1) + byteHex(p2) + (data ? byteHex(data.length / 2) + data : '') + (le === undefined ? '' : byteHex(le));
}

/** SELECT's answer: two bytes, the major then the minor. Null for anything else (the opener's 9000 with no data among them). */
export function parseVersion(data: string): { major: number; minor: number } | null {
  const h = String(data || '').toLowerCase();
  if (!isHex(h, 2)) return null;
  return { major: parseInt(h.substr(0, 2), 16), minor: parseInt(h.substr(2, 2), 16) };
}

/** What GET_INFO says. Fields a card says only to a reader with the PIN or the owner's grant read as zeros to anyone else:
 * those are `null` here when they are zeros, never a number to decide on. */
export interface CardInfo {
  version: string; major: number; minor: number;
  slots: number; unspent: number; spent: number; empty: number;
  /** byte 6, informational (FF on every 3.0 card) */
  capabilities: number;
  pin: 'none' | 'set' | 'blocked';
  pinSet: boolean;
  /** byte 9: tries left on a card with an owner; on a card with none the chip's counter, which says nothing (use `owner`) */
  tries: number;
  format: number;
  locked: boolean; hasRecord: boolean; owner: boolean;
  /** the day's limit, in the card's unit; 0 none */
  limit: number;
  /** the card's clock: the newest block header's time; 0 before any */
  now: number;
  /** hidden from a reader without the PIN or grant (zeros): null then */
  windowStart: number | null; spentToday: number | null;
  /** an opening of the card's own change is owed (GET_CHANGE) */
  changeDue: boolean;
  /** the limit on one payment: said only to the holder's say; null when zeros */
  tapLimit: number | null;
  /** the no-PIN allowance and what the window that runs has counted against it, said to anyone */
  noPin: { allowance: number; counted: number };
  tagOff: boolean;
  /** the card keeps a keyset table */
  hasTable: boolean;
  /** sats to the dollar: the holder's; null when zeros */
  rate: number | null;
  /** keyset table entries in use, and of them without the holder's mark */
  entries: number; unmarked: number;
  /** the last payment's unit: hidden (zeros) to a reader not told */
  lastUnit: 'card' | 'other' | null;
  noPinStart: number | null;
  /** bytes 55-56 as one number (byte 55 high) */
  profiles: number;
  /** byte 55 bit 7: the card keeps its paid list; a card without it refuses every LOAD_PROOF */
  paidList: boolean;
  /** byte 56 bit 1: keys per load (every 3.0 card) */
  keysPerLoad: boolean;
  /** pieces it will still load today, of 300; null when zeros (hidden from a reader not told: never "none left") */
  loadsLeft: number | null;
}

const orNull = (n: number) => (n === 0 ? null : n);

/** GET_INFO: 30 (P1 0), 42 (P1 1), 43 (P1 2), 51 (P1 3) or 59 (P1 4) bytes. A reader of 3.0 sends P1 = 4. */
export function parseInfo(hex: string): CardInfo {
  const h = String(hex || '').toLowerCase();
  const n = h.length / 2;
  if (![30, 42, 43, 51, 59].includes(n) || !isHex(h, n)) throw new Error('The card did not say what it is.');
  const b = (i: number) => parseInt(h.substr(i * 2, 2), 16);
  const u = (i: number) => u32At(h, i);
  const major = b(0), minor = b(1);
  const at3 = n >= 51, at4 = n === 59;
  const last = at3 ? b(50) : 0;
  return {
    version: major + '.' + minor, major, minor,
    slots: b(2), unspent: b(3), spent: b(4), empty: b(5), capabilities: b(6),
    pin: b(7) === 0 ? 'none' : b(7) === 1 ? 'set' : 'blocked', pinSet: b(7) !== 0, tries: b(9), format: b(8),
    locked: b(10) === 1, hasRecord: b(11) === 1, limit: u(12), owner: b(16) === 1, now: u(17),
    windowStart: orNull(u(21)), spentToday: orNull(u(25)), changeDue: b(29) === 1,
    tapLimit: n >= 42 ? orNull(u(30)) : null,
    noPin: { allowance: n >= 42 ? u(34) : 0, counted: n >= 42 ? u(38) : 0 },
    tagOff: n >= 43 && b(42) === 1,
    hasTable: at3 && b(43) === 1, rate: at3 ? orNull(u(44)) : null, entries: at3 ? b(48) : 0, unmarked: at3 ? b(49) : 0,
    lastUnit: last === 0x80 ? 'card' : last === 0xa0 ? 'other' : null,
    noPinStart: at4 ? orNull(u(51)) : null,
    profiles: at4 ? b(55) * 256 + b(56) : 0,
    paidList: at4 && (b(55) & 0x80) !== 0,
    keysPerLoad: at4 && (b(56) & 0x02) !== 0,
    loadsLeft: at4 ? orNull(b(57) * 256 + b(58)) : null,
  };
}

export interface CardRecord {
  format: number; set: boolean; unit: 'sat' | 'usd' | 'other'; limit: number;
  /** R, the record's refund key ('' for none). Not what a dated piece names: that is R + u·G of its date (SPEND_ALL_BEGIN). */
  refundKey: string;
  /** the hardest header's bits as a header carries them ('' for none) */
  headerBits: string;
  /** the last header's hash: hidden (zeros) to a reader not told, '' then */
  headerHash: string;
  mint: string;
  /** three characters, '' for none (zeros) */
  design: string;
  /** a factory record: mint '-' alone */
  factory: boolean;
}

/** GET_CARD P1 = 0: always 109 + n bytes, n the mint's length (the design's three bytes may be zeros). */
export function parseRecord(hex: string): CardRecord {
  const h = String(hex || '').toLowerCase();
  const bad = () => new Error('The card’s record could not be read.');
  if (!/^[0-9a-f]*$/.test(h) || h.length < 218) throw bad();
  const mintLen = parseInt(h.substr(210, 2), 16);
  if (mintLen > CARD_MINT_MAX || h.length !== (109 + mintLen) * 2) throw bad();
  const refund = h.substr(14, 66);
  const headerBits = h.substr(80, 8), headerHash = h.substr(88, 64);
  let mint = '';
  for (let i = 0; i < mintLen; i++) mint += String.fromCharCode(parseInt(h.substr(212 + i * 2, 2), 16));
  let design = '';
  for (let k = 0; k < 3; k++) design += String.fromCharCode(parseInt(h.substr(212 + (mintLen + k) * 2, 2), 16));
  if (!/^[A-Z0-9]{3}$/.test(design)) design = '';
  const unitByte = parseInt(h.substr(4, 2), 16);
  const refundKey = /^0+$/.test(refund) ? '' : refund;
  return {
    format: parseInt(h.substr(0, 2), 16), set: h.substr(2, 2) === '01',
    unit: unitByte === 0 ? 'sat' : unitByte === 1 ? 'usd' : 'other', limit: u32At(h, 3), refundKey,
    headerBits: /^0*$/.test(headerBits) ? '' : headerBits, headerHash: /^0*$/.test(headerHash) ? '' : headerHash,
    mint, design, factory: mint === CARD_FACTORY_MINT && !refundKey,
  };
}

export interface TableEntry {
  /** the keyset's 8 bytes as on a piece */
  keyset: string;
  unit: 'sat' | 'usd';
  /** bit 1: the card was taught the keyset's keys, so it can make change in it */
  keysKnown: boolean;
  /** bit 7: entered with the holder's say */
  marked: boolean;
}

/** GET_CARD P1 = 2: a count, then each entry in use (keyset 8 ‖ state 1), at most six. A state must have bit 6 (in use) and
 * none of bits 2 to 5 (internal, never shown); bit 0 is the unit (usd), bit 1 the keys known, bit 7 the holder's mark. */
export function parseTable(hex: string): TableEntry[] {
  const h = String(hex || '').toLowerCase();
  const bad = () => new Error('The card’s table of keysets could not be read.');
  if (!/^[0-9a-f]*$/.test(h) || h.length < 2) throw bad();
  const n = parseInt(h.substr(0, 2), 16);
  if (n > 6 || h.length !== 2 + n * 18) throw bad();
  const out: TableEntry[] = [];
  for (let k = 0; k < n; k++) {
    const at = 2 + k * 18, state = parseInt(h.substr(at + 16, 2), 16);
    if (!(state & 0x40) || (state & 0x3c)) throw bad();
    const keyset = h.substr(at, 16);
    if (out.some((e) => e.keyset === keyset)) throw bad();
    out.push({ keyset, unit: (state & 1) ? 'usd' : 'sat', keysKnown: (state & 2) !== 0, marked: (state & 0x80) !== 0 });
  }
  return out;
}

export interface Slot {
  /** the place's number */
  i: number;
  state: 'unspent' | 'spent' | 'empty';
  keyset: string; amount: number; nonce: string; C: string; date: number;
  /** read from the short listing: no nonce and no C yet (GET_PIECES named fills them) */
  bare?: boolean;
}

/** One 82-byte place: status then the 81-byte piece. All zeros is an empty place (a spent one, to a reader not told). */
export function parseSlot(hex: string, i = -1): Slot {
  const h = String(hex || '').toLowerCase();
  if (!isHex(h, CARD_SLOT_BYTES)) throw new Error('A place on the card could not be read.');
  const status = parseInt(h.substr(0, 2), 16);
  return { i, state: status === 1 ? 'unspent' : status === 2 ? 'spent' : 'empty',
           keyset: h.substr(2, 16), amount: u32At(h, 9), nonce: h.substr(26, 64), C: h.substr(90, 66), date: u32At(h, 78) };
}

/** A piece's 81 bytes from its parts. */
export function pieceBytes(p: { keyset: string; amount: number; nonce: string; C: string; date: number }): string {
  const hex = p.keyset + u32Hex(p.amount) + p.nonce + p.C + u32Hex(p.date || 0);
  if (!isHex(hex, CARD_PIECE_BYTES)) throw new Error('That piece does not fit a card.');
  return hex;
}

function pageHex(hex: string): string {
  const h = String(hex || '').toLowerCase();
  if (!/^[0-9a-f]+$/.test(h) || h.length % 2 || h.length < 2 || h.length > 510) throw new Error('A place on the card could not be read.');
  return h;
}

/** GET_PIECES P2 = 0, one page: `next`, then each place not empty by its tag (0x80 spent, told only to the holder) and an
 * unspent one's 81 bytes. */
export function parsePage(hex: string, from: number): { next: number; slots: Slot[] } {
  const h = pageHex(hex);
  const bad = () => new Error('A place on the card could not be read.');
  const next = parseInt(h.substr(0, 2), 16);
  if (!(next > from && next <= CARD_SLOTS)) throw bad();
  let at = 2, last = from - 1;
  const slots: Slot[] = [];
  while (at < h.length) {
    const tag = parseInt(h.substr(at, 2), 16);
    const spent = (tag & 128) !== 0, place = tag & 127;
    at += 2;
    if (place <= last || place < from || place >= next) throw bad();
    last = place;
    if (spent) { slots.push({ i: place, state: 'spent', keyset: '', amount: 0, nonce: '', C: '', date: 0 }); continue; }
    if (at + CARD_PIECE_BYTES * 2 > h.length) throw bad();
    slots.push(parseSlot('01' + h.substr(at, CARD_PIECE_BYTES * 2), place));
    at += CARD_PIECE_BYTES * 2;
  }
  return { next, slots };
}

/** GET_PIECES P2 = 3, the short listing of unspent places. */
export function parseShort(hex: string, from: number): { next: number; slots: Slot[] } {
  const h = pageHex(hex);
  const bad = () => new Error('A place on the card could not be read.');
  const next = parseInt(h.substr(0, 2), 16);
  if (!(next > from && next <= CARD_SLOTS)) throw bad();
  let at = 2, last = from - 1, keyset = '', date = 0, named = false;
  const slots: Slot[] = [];
  while (at < h.length) {
    const tag = parseInt(h.substr(at, 2), 16);
    const place = tag & 127;
    at += 2;
    if (place <= last || place < from || place >= next) throw bad();
    last = place;
    if (tag & 128) {
      if (at + 24 > h.length) throw bad();
      keyset = h.substr(at, 16);
      date = u32At(h, (at + 16) / 2);
      named = true;
      at += 24;
    } else if (!named) {
      throw bad();
    }
    if (at + 2 > h.length) throw bad();
    const size = parseInt(h.substr(at, 2), 16);
    let amount = 0;
    at += 2;
    if (size === 255) {
      if (at + 8 > h.length) throw bad();
      amount = u32At(h, at / 2);
      at += 8;
    } else if (size <= 31) {
      amount = Math.pow(2, size);
    }
    if (!(amount > 0)) throw bad();
    slots.push({ i: place, state: 'unspent', bare: true, keyset, amount, nonce: '', C: '', date });
  }
  return { next, slots };
}

export interface Dleq { e: string; s: string; r: string }

/** GET_DLEQ for n places: e, s, r for each, or null where the card kept none. A malformed answer is all nulls. */
export function parseDleq(hex: string, n: number): Array<Dleq | null> {
  const h = String(hex || '').toLowerCase();
  let at = 0, whole = true;
  const list: Array<Dleq | null> = [];
  for (let k = 0; k < n; k++) {
    const tag = h.substr(at, 2);
    if (tag === '00') { list.push(null); at += 2; continue; }
    if (tag === '01' && h.length >= at + 194) {
      list.push({ e: h.substr(at + 2, 64), s: h.substr(at + 66, 64), r: h.substr(at + 130, 64) });
      at += 194;
      continue;
    }
    whole = false;
    break;
  }
  if (!whole || at !== h.length || !/^[0-9a-f]*$/.test(h)) return Array.from({ length: n }, () => null);
  return list;
}

/** An opening of the card's own change (GET_CHANGE, 83 bytes). */
export interface Opening { number: number; amount: number; keyset: string; date: number; B_: string; K: string }

/** One page of GET_CHANGE: a count (at most 3), then 83 bytes each. */
export function parseOpenings(hex: string): { count: number; openings: Opening[] } {
  const h = String(hex || '').toLowerCase();
  const count = parseInt(h.substr(0, 2), 16);
  if (!/^[0-9a-f]+$/.test(h) || !(count >= 0 && count <= 3) || h.length !== 2 + count * 166) {
    throw new Error('The card did not say what its change is made of.');
  }
  const openings: Opening[] = [];
  for (let k = 0; k < count; k++) {
    const q = h.substr(2 + k * 166, 166);
    const o = { number: parseInt(q.substr(0, 2), 16), amount: u32At(q, 1), keyset: q.substr(10, 16), date: u32At(q, 13), B_: q.substr(34, 66), K: q.substr(100, 66) };
    // an opening's number is one of eight, said once; its amount is never 0
    if (o.number >= CARD_OPENINGS || o.amount === 0 || openings.some((x) => x.number === o.number)) throw new Error('The card did not say what its change is made of.');
    openings.push(o);
  }
  return { count, openings };
}

/** LOAD_CHANGE's answer: place (1), proof kept (1), piece (81). */
export function parseLoadChange(hex: string): { place: number; proofKept: boolean; piece: { keyset: string; amount: number; nonce: string; C: string; date: number } } {
  const h = String(hex || '').toLowerCase();
  if (!isHex(h, 83)) throw new Error('The card did not take its change as it should.');
  return { place: parseInt(h.substr(0, 2), 16), proofKept: h.substr(2, 2) === '01',
           piece: { keyset: h.substr(4, 16), amount: u32At(h, 10), nonce: h.substr(28, 64), C: h.substr(92, 66), date: u32At(h, 79) } };
}

/** SPEND_ALL_BEGIN's answer, 69 bytes: the pieces' sum, t (the date's tweak) and R + u·G (zeros for none: '' here). */
export function parseBegin(hex: string): { sum: number; t: string; refund: string } {
  const h = String(hex || '').toLowerCase();
  if (!isHex(h, 69)) throw new Error('The card did not begin the payment as it should.');
  const refund = h.substr(72, 66);
  if (!/^0+$/.test(refund) && !/^0[23]/.test(refund)) throw new Error('The card did not begin the payment as it should.');
  const t = h.substr(8, 64), k = BigInt('0x' + t);
  if (k === 0n || k >= CURVE_N) throw new CardError('refused', 'The card named a key for its pieces that is not a key. Nothing was taken.');
  return { sum: u32At(h, 0), t, refund: /^0+$/.test(refund) ? '' : refund };
}

/* ---- keys per load ---------------------------------------------------------------------------------------------------- */

const CURVE_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G_HEX = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';

/** P + t·G, compressed: the card's key for a date, from the card key P and the date's t (SPEND_ALL_BEGIN). A piece of that date
 * is locked to it and the card signs with d + t. */
export function dateKey(cardKey: string, t: string): string {
  if (!isHex(cardKey, 33) || !/^0[23]/.test(cardKey)) throw new Error('That is not a card’s key.');
  if (!isHex(t, 32)) throw new Error('That is not a date’s tweak.');
  const k = BigInt('0x' + t);
  // a t of 0 or not below the curve's order is the card's answer, not a programming slip: refused in words
  if (k === 0n || k >= CURVE_N) throw new CardError('refused', 'The card named a key for its pieces that is not a key. Nothing was taken.');
  return pointFromHex(cardKey).add(pointFromHex(G_HEX).multiply(k)).toHex(true).toLowerCase();
}

/**
 * A piece's NUT-10 secret as the card rebuilds it: no spaces, this order, lowercase hex, the date in decimal, SIG_ALL last.
 * `lockKey` is the date's key P + t·G (never the card key P), `refundKey` the date's R + u·G (dated pieces only).
 */
export function cardSecret(nonce: string, lockKey: string, date: number, refundKey: string): string {
  const when = Number(date) || 0;
  if (!isHex(nonce, 32)) throw new Error('That is not a card piece: its nonce is not 32 bytes.');
  if (!isHex(lockKey, 33) || !/^0[23]/.test(lockKey)) throw new Error('That is not a card’s key.');
  if (!(when >= 0 && when <= 4294967295 && Math.floor(when) === when)) throw new Error('That is not a date a card can hold.');
  let text = '["P2PK",{"nonce":"' + nonce + '","data":"' + lockKey + '","tags":[';
  if (when) {
    if (!isHex(refundKey, 33) || !/^0[23]/.test(refundKey)) throw new Error('A piece with a date needs the key that can take it back.');
    text += '["locktime","' + String(when) + '"],["refund","' + refundKey + '"],';
  }
  return text + '["sigflag","SIG_ALL"]]}]';
}

/** NUT-11 SIG_ALL message: Σ inputs (secret ‖ C) ‖ Σ outputs (decimal amount ‖ B_), lowercase hex. */
export function allMessage(inputs: Array<{ secret: string; C: string }>, outputs: Array<{ amount: number; B_: string }>): string {
  return inputs.map((p) => String(p.secret) + String(p.C).toLowerCase()).join('')
    + outputs.map((o) => String(o.amount) + String(o.B_).toLowerCase()).join('');
}

/** SHA-256 of that message as one byte a character. */
export function allDigest(inputs: Array<{ secret: string; C: string }>, outputs: Array<{ amount: number; B_: string }>): string {
  return hexOf(sha256(ascii(allMessage(inputs, outputs))));
}

/* ---- KEYSET_KEYS P1 = 3: an opening's key shown to be one of its keyset's keys ---------------------------------------- */

/**
 * The path that shows key `K` for `amount` to be one of a keyset's keys (`keys`: every key the mint lists for the keyset, by
 * amount). Leaves SHA-256(00 ‖ amount (8) ‖ K (33)) in increasing amount, padded to a power of two with SHA-256(02); nodes
 * SHA-256(01 ‖ left ‖ right). Answers the leaf's index, the depth (0 to 6) and the siblings from the leaf up; null where the
 * keyset does not list that key for that amount, or lists more than 64.
 */
export function keyPath(keys: Record<string, string>, amount: number, K: string): { index: number; depth: number; path: string[]; top: string } | null {
  // an amount that is not a whole number written plainly ('1.5', '0x10', '01') is no amount: null, never BigInt's SyntaxError
  if (Object.keys(keys).some((a) => !/^[1-9][0-9]*$/.test(a))) return null;
  const list = Object.entries(keys).map(([a, k]) => ({ a: BigInt(a), k: String(k).toLowerCase() }))
    .sort((x, y) => (x.a < y.a ? -1 : x.a > y.a ? 1 : 0));
  if (!list.length || list.length > 64 || list.some((x) => x.a <= 0n || !/^0[23][0-9a-f]{64}$/.test(x.k))) return null;
  const index = list.findIndex((x) => x.a === BigInt(amount) && x.k === String(K).toLowerCase());
  if (index < 0) return null;
  const u64 = (a: bigint) => a.toString(16).padStart(16, '0');
  let level = list.map((x) => sha256(concat([0], bytesOf(u64(x.a) + x.k))));
  let size = 1;
  while (size < level.length) size *= 2;
  while (level.length < size) level.push(sha256(Uint8Array.from([2])));
  const path: string[] = [];
  let at = index;
  while (level.length > 1) {
    path.push(hexOf(level[at ^ 1]));
    const up: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) up.push(sha256(concat([1], level[i], level[i + 1])));
    level = up;
    at >>= 1;
  }
  if (path.length > 6) return null;
  return { index, depth: path.length, path, top: hexOf(level[0]) };
}

/** KEYSET_KEYS P1 = 3's data: opening (1) ‖ index (1) ‖ depth (1) ‖ path. */
export function showKeyData(opening: number, p: { index: number; depth: number; path: string[] }): string {
  return byteHex(opening) + byteHex(p.index) + byteHex(p.depth) + p.path.join('');
}

/* ---- keyset ids ------------------------------------------------------------------------------------------------------- */

/** A keyset id as a card holds it: 8 bytes. '' for an id a card cannot hold. */
export function shortId(id: string): string {
  const h = String(id || '').toLowerCase();
  if (/^[0-9a-f]{16}$/.test(h)) return h;
  if (/^01[0-9a-f]{64}$/.test(h)) return h.slice(0, 16);
  return '';
}

/** The full keyset id for a card's 8 bytes: only when exactly one of `ids` begins that way. */
export function fullId(ids: string[], short: string): string {
  const want = String(short || '').toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(want)) return '';
  const found = ids.map((x) => String(x).toLowerCase()).filter((x) => shortId(x) === want);
  return found.length === 1 ? found[0] : '';
}

/** An answer's data and status word. */
export function splitAnswer(hex: string): { data: string; sw: string } {
  const h = String(hex || '').toLowerCase();
  return { data: h.slice(0, -4), sw: h.slice(-4) };
}

/* ---- the card's NFC tag (read by the phone's own tag reader, not by this package's transport) -------------------------- */

/**
 * What a card's tag address says, read from its URL fragment: `new` (a card with no owner or no record: to be set up), `coded`
 * (a set-up card: R, 16 bytes new at every read, and M, the first 8 bytes of HMAC-SHA256(K, R), K from the card's secret c,
 * which only the owner's phone holds), or `none` (no fragment: software before the rotating tag). A receiver cannot check M
 * and must not try: it tells a card to set up from one that is set up, nothing more.
 */
export function readTagFragment(fragment: string): { kind: 'new' } | { kind: 'coded'; R: string; M: string } | { kind: 'none' } | null {
  const f = String(fragment ?? '').replace(/^#/, '');
  if (f === '') return { kind: 'none' };
  if (f === 'new') return { kind: 'new' };
  if (/^[0-9a-f]{48}$/.test(f)) return { kind: 'coded', R: f.slice(0, 32), M: f.slice(32) };
  return null;
}
