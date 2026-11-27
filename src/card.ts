/* The card, protocol 3.0, as a receiver talks to it: select (3.x only), read, the clock, the PIN (sealed), the keys of a
 * date (SPEND_ALL_BEGIN's t), the mint's proofs kept with the pieces, the one-signature payment (BEGIN, OUTPUTS, CHANGE,
 * SIGN, AGAIN), and the card's change written back (KEYSET_KEYS P1 = 3, LOAD_CHANGE) or a piece under the PIN (LOAD_PROOF).
 * Every command and layout follows the card repository's spec/APDU.md. */
import {
  getPubKeyFromPrivKey, createRandomSecretKey, pointFromHex, schnorrVerifyDigest, hasValidDleq,
  type Proof,
} from '@cashu/cashu-ts';
import {
  INS, SELECT_APDU, CARD_MAJOR, CARD_FORMAT_ALL, CARD_FORMAT_UNITS, CARD_SLOTS, CARD_SLOT_BYTES, SIGN_ANSWERS_MOST, PIN_ANSWERS_MOST,
  command, parseVersion, parseInfo, parseRecord, parseTable, parseShort, parseSlot, parseDleq, parseOpenings,
  parseLoadChange, parseBegin, cardSecret, dateKey, allDigest, fullId, shortId, pieceBytes, showKeyData,
  type CardInfo, type CardRecord, type Slot, type Dleq, type Opening, type TableEntry,
} from './apdu.js';
import { ascii, byteHex, bytesOf, concat, hexOf, isHex, sha256, u32At, u32Hex } from './bytes.js';
import { CardError, OlderCardError, cardRefused, CARD_PIN_SHEET } from './errors.js';
import { gated, GateRefused, RECEIVER_INSTRUCTIONS, SELECT_LEGACY, type CardTransport } from './transport.js';
import { HEADER_AHEAD_MOST, type BlockHeader, type ClockSource } from './clock.js';

export { CARD_PIN_SHEET };

/* ---- the PIN, sealed to the card ---- */

export const SEAL_LABEL = 'CashuCard/seal';
export const PINKEY_LABEL = 'CashuCard/pinkey';

/** A PIN as the card takes it: its digits as ASCII, four to eight. */
export function pinHex(pin: string): string {
  const text = String(pin ?? '');
  if (!/^[0-9]{4,8}$/.test(text)) throw new CardError('bad-pin', 'A card PIN is 4 to 8 digits.');
  return hexOf(ascii(text));
}

/** The 9-byte block that is sealed: length, the PIN, zeros. */
export function pinBlock(pinHexText: string): string {
  const n = pinHexText.length / 2;
  return byteHex(n) + pinHexText + '00'.repeat(Math.max(0, 8 - n));
}

export interface PinKey { nonce: string; pub: string }

/**
 * `clear` (hex) sealed for instruction `ins` under the card's PIN key:
 *   shared = x(e · pinKey); head = shared ‖ E(65, uncompressed) ‖ nonce(16) ‖ INS;
 *   keystream block i (from 1) = SHA256("CashuCard/seal" ‖ [i] ‖ head); tag = first 16 of SHA256("CashuCard/seal" ‖ [0] ‖ head ‖ ciphertext).
 * Answers E ‖ ciphertext ‖ tag as hex. `eph` (32 bytes) only for a test that needs the same envelope twice.
 */
export function seal(key: PinKey, ins: string, clear: string, eph?: Uint8Array): string {
  const secret = eph || createRandomSecretKey();
  const mine = hexOf(pointFromHex(hexOf(getPubKeyFromPrivKey(secret))).toBytes(false));
  const shared = hexOf(pointFromHex(key.pub).multiply(BigInt('0x' + hexOf(secret))).toBytes(false)).substr(2, 64);
  const head = concat(bytesOf(shared), bytesOf(mine), bytesOf(key.nonce), [parseInt(ins, 16)]);
  const block = (i: number, more?: Uint8Array) => sha256(concat(ascii(SEAL_LABEL), [i], head, more || new Uint8Array(0)));
  const plain = bytesOf(clear);
  const out = new Uint8Array(plain.length);
  for (let at = 0; at < plain.length; at += 32) {
    const ks = block(1 + at / 32);
    for (let k = 0; k < 32 && at + k < plain.length; k++) out[at + k] = plain[at + k] ^ ks[k];
  }
  const tag = block(0, out).subarray(0, 16);
  return mine + hexOf(out) + hexOf(tag);
}

/* ---- what a read gives ---- */

export type Unit = 'sat' | 'usd';

export interface ClockFeed {
  /** the card's clock before this tap */
  was: number;
  /** after */
  now: number;
  /** a header was shown */
  sent: boolean;
  /** the phone's time was told */
  told: boolean;
  /** the card's refusal of the header, '' for none */
  refused: string;
}

export interface CardRead {
  /** P, the card's key: what identifies the card within a payment (a certified card keeps it across holders) */
  key: string;
  version: string;
  format: number;
  info: CardInfo;
  record: CardRecord;
  /** the unit of the card's record */
  unit: Unit;
  mint: string;
  design: string;
  /** the keyset table, as the card shows it. A keyset here is not proof a mint issued it: anyone with the PIN can load pieces
   * under keysets never taught (LOAD_PROOF checks no mint's signature). See the README, "A card can be loaded without the
   * owner's teaching". */
  table: TableEntry[];
  /** unspent places; `bare` ones carry no nonce and no C yet */
  pieces: Slot[];
  /** what the card LISTS in each unit (cents for usd). Not money: a card takes pieces from anyone with its PIN, without the
   * owner's teaching and without checking them, so a receiver counts only pieces whose mint proof it has checked
   * (`checkDleqs`) */
  listed: { sat: number; usd: number };
  pinSet: boolean;
  /** a card with an owner whose PIN is blocked (a card with no owner never blocks) */
  pinBlocked: boolean;
  /** what the card signs without its PIN now, in the card's unit: the allowance less what the window that runs counted.
   * The window comes back only at an arming the reader cannot see, never by the clock. 0 when none. */
  noPinLeft: number;
  clock: ClockFeed;
  /** read with the short listing */
  bare: boolean;
}

/** A piece's unit on this card: its keyset's in the table; '' for a keyset in no entry (the card will not begin a payment of it). */
export function pieceUnit(card: Pick<CardRead, 'table' | 'unit' | 'info'>, keyset: string): Unit | '' {
  if (!card.info.hasTable) return card.unit;
  const e = card.table.find((x) => x.keyset === keyset);
  return e ? e.unit : '';
}

/** Whether the card can make its own change in a keyset: in its table, of the unit, and its keys taught (state bit 1). */
export function changeKeyset(card: Pick<CardRead, 'table'>, keyset: string, unit: Unit): boolean {
  const e = card.table.find((x) => x.keyset === shortId(keyset));
  return !!e && e.unit === unit && e.keysKnown;
}

/**
 * Whether a payment whose pieces are worth `whole` (the pieces whole: the allowance counts them so, change and all) in `unit`
 * will want the PIN: a card with a PIN pays without it only when what is left of the allowance covers the pieces. The card
 * weighs a payment of its other unit at a rate it does not tell a reader, so such a payment always asks.
 */
export function needsPin(card: CardRead, whole: number, unit: Unit): boolean {
  if (!card.pinSet) return false;
  if (card.pinBlocked) return true;
  if (unit !== card.unit) return true;
  return whole > card.noPinLeft;
}

/* ---- the card ---- */

/** The status words SPEND_ALL_SIGN refuses with, burning nothing (spec/APDU.md, SPEND_ALL_SIGN): only these let a payment
 * whose SIGN went out be given up. */
export const SIGN_REFUSED_NOTHING_BURNED: ReadonlySet<string> = new Set(['6a97', '6985', '6a99', '6aa0', '6a94', '6a9e', '6a8f', '6f00', '6a96']);

export interface SignAnswer { signature: string | null; notYet: boolean; damaged?: boolean }

/** The caller's stop for a card session: an AbortSignal, and an overall deadline in ms since the epoch. */
export interface CardStop { signal?: AbortSignal; deadline?: number; offlineAuth?: boolean }

/** How long the card took in a tap: `workMs` the time of every command but the "not yet" answers, `waitMs` the time of those
 * (the card's wait for a payment over its limit, which the card sets and the library never adds to), and `waits` their count. */
export interface CardTiming { workMs: number; waitMs: number; waits: number }

/** The keys of one date, as SPEND_ALL_BEGIN tells them: t, the card's key P + t·G for the date, and R + u·G ('' undated). */
export interface DateKeys { date: number; t: string; key: string; refund: string }

/** A piece made whole and ready to be proven: its secret under its date's keys, and the mint's proof the card keeps. */
export interface ProvenPiece extends Slot { secret: string; dleq: Dleq | null }

/**
 * One card in the field. `transport` is wrapped in the gate (`gated`): nothing but SELECT until the applet is chosen, then
 * only the receiver's instructions. A rejected transceive is the card gone (`CardError('gone')`).
 */
export class CardSession {
  readonly t: CardTransport;
  /** set by `read`; the card's key */
  key = '';
  info: CardInfo | null = null;
  record: CardRecord | null = null;
  timing: CardTiming = { workMs: 0, waitMs: 0, waits: 0 };
  private told = false;
  private readonly clockMs: () => number;
  private readonly stop: CardStop;

  /** `stop`: the caller's AbortSignal and overall deadline (ms since the epoch, Date.now()'s clock). Once either has passed,
   * no further command is sent (`CardError('stopped')`). The library adds no wait of its own. */
  constructor(transport: CardTransport, clockMs: () => number = () => Date.now(), stop: CardStop = {}) {
    this.t = gated(transport, stop.offlineAuth ? new Set([...RECEIVER_INSTRUCTIONS, 0x15]) : RECEIVER_INSTRUCTIONS);
    this.clockMs = clockMs;
    this.stop = stop || {};
  }

  /** Bind an offline payment to a fresh proof of possession of the card's spending key. */
  async authenticate(): Promise<void> {
    const challenge = createRandomSecretKey().subarray(0, 16);
    const r = await this.ask(command(INS.auth, 0, hexOf(challenge), 80));
    const tag = sha256(ascii('CashuCard/auth'));
    if (r.sw !== '9000' || !isHex(r.data, 80) || !this.key ||
        !signatureGood(r.data.slice(32), hexOf(sha256(concat(tag, tag, challenge, bytesOf(r.data.slice(0, 32)), bytesOf(this.key)))), this.key)) {
      throw new CardError('bad-signature', 'The card could not prove its identity for an offline payment.');
    }
  }

  /** One command, any status: { data, sw }. Its time is counted as the card's work. */
  async ask(apduHex: string): Promise<{ data: string; sw: string; ms: number }> {
    if (this.stop.signal && this.stop.signal.aborted) throw new CardError('stopped', 'Stopped by the caller before the card was asked anything more.', { aborted: true });
    if (typeof this.stop.deadline === 'number' && Date.now() > this.stop.deadline) throw new CardError('stopped', 'The caller’s deadline passed before the card was asked anything more.', { deadline: this.stop.deadline });
    let answer: Uint8Array;
    const at = this.clockMs();
    try {
      answer = await this.t.transceive(bytesOf(apduHex));
    } catch (e) {
      if (e instanceof GateRefused) throw e;
      throw new CardError('gone', 'Card taken away too soon.');
    } finally {
      this.timing.workMs += Math.max(0, this.clockMs() - at);
    }
    const h = hexOf(answer);
    if (h.length < 4) throw new CardError('gone', 'Card taken away too soon.');
    return { data: h.slice(0, -4), sw: h.slice(-4), ms: Math.max(0, this.clockMs() - at) };
  }

  /** One command that must answer 9000. */
  async want(apduHex: string, doing: string): Promise<string> {
    const r = await this.ask(apduHex);
    if (r.sw !== '9000') throw cardRefused(r.sw, doing, this.info ? this.info.owner : true);
    return r.data;
  }

  /** A new time in the field: the card has forgotten the phone's time, and the tap's timing begins again. */
  newTap(): void { this.told = false; this.timing = { workMs: 0, waitMs: 0, waits: 0 }; }

  /**
   * SELECT by the whole AID. A 3.x card answers its version, two bytes (`03 00`, `03 01`, or a minor not known yet: every
   * minor is taken, and read the same way); any other major is an older card (`OlderCardError`),
   * refused before anything that moves money. `6A82` (no such applet) is a card of the software before 2.0 or no card for
   * paying: the 1.x applet is then asked its version, to say which, and nothing else is carried to it.
   */
  async select(): Promise<{ major: number; minor: number }> {
    const r = await this.ask(SELECT_APDU);
    const v = r.sw === '9000' ? parseVersion(r.data) : null;
    if (v && v.major === CARD_MAJOR) return v;
    if (v) throw new OlderCardError(v, r.sw);
    if (r.sw === '6a82') {
      let old: { major: number; minor: number } | null = null;
      try {
        const legacy = await this.ask(SELECT_LEGACY);
        old = legacy.sw === '9000' ? parseVersion(legacy.data) : null;
      } catch (e) {
        if (e instanceof CardError && e.kind === 'gone') throw e;
        old = null;
      }
      throw new OlderCardError(old, '6a82');
    }
    throw new CardError('not-a-card', 'That is not a card this reader takes.', { sw: r.sw });
  }

  /** GET_INFO P1 = 4: 59 bytes. */
  async readInfo(): Promise<CardInfo> {
    this.info = parseInfo(await this.want(command(INS.info, 4, '', 0), 'to say what it is'));
    return this.info;
  }

  /**
   * The clock: TELL_TIME with the phone's own time once per time in the field (a note, trusted for nothing); then, if
   * `header` is later than the card's clock, SET_HEADER. If the clock moved, GET_INFO is read again. A refusal is reported,
   * never thrown; only a card that is gone throws. Never fetches.
   */
  async feedClock(header: BlockHeader | null, phoneTimeSec = Math.floor(Date.now() / 1000)): Promise<ClockFeed> {
    const info = this.info;
    if (!info) throw new Error('read GET_INFO first');
    const feed: ClockFeed = { was: info.now, now: info.now, sent: false, told: false, refused: '' };
    if (!this.told) {
      const r = await this.ask(command(INS.tell, 0, u32Hex(phoneTimeSec)));
      if (r.sw === '9000') { this.told = true; feed.told = true; }
    }
    if (!header || !(Number(header.time) > info.now)) return feed;
    if (!/^[0-9a-f]{160}$/.test(header.hex)) return feed;
    // never a header more than two hours ahead of this phone's own clock (spec/APDU.md, SET_HEADER)
    if (Number(header.time) > phoneTimeSec + HEADER_AHEAD_MOST) return feed;
    feed.sent = true;
    const r = await this.ask(command(INS.header, 0, header.hex, 4));
    if (r.sw !== '9000' || r.data.length !== 8) { feed.refused = r.sw; return feed; }
    feed.now = u32At(r.data, 0);
    if (feed.now !== info.now) await this.readInfo();
    return feed;
  }

  /** GET_PUBKEY: the card's 33-byte key P. */
  async readKey(): Promise<string> {
    const d = await this.want(command(INS.key, 0, '', 0x21), 'to give its key');
    if (!isHex(d, 33) || !/^0[23]/.test(d)) throw new CardError('not-a-card', 'That card’s key is not a key.');
    this.key = d;
    return d;
  }

  /** GET_CARD: the record (109 + n bytes). */
  async readRecord(): Promise<CardRecord> {
    this.record = parseRecord(await this.want(command(INS.card, 0, '', 0), 'to give its record'));
    return this.record;
  }

  /** GET_CARD P1 = 2: the keyset table. */
  async readTable(): Promise<TableEntry[]> {
    return parseTable(await this.want(command(INS.card, 2, '', 0), 'to give its table of keysets'));
  }

  /** The unspent pieces: the short listing (`bare`, to be filled), and with `whole` each made whole by named reads (GET_PIECES
   * P2 = 2). Pages (P2 = 0) are never read: a named read carries the same 82 bytes, only of the places wanted, and the gate
   * carries no pages. */
  async readPieces(whole: boolean): Promise<Slot[]> {
    const info = this.info;
    if (!info) throw new Error('read GET_INFO first');
    const slots: Slot[] = [];
    if (!info.unspent) return slots;
    let from = 0;
    for (let turns = 0; turns < CARD_SLOTS; turns++) {
      const d = await this.want(command(INS.pieces, from, '', 0, 3), 'to list what it holds');
      const got = parseShort(d, from);
      slots.push(...got.slots);
      if (got.next >= CARD_SLOTS) break;
      from = got.next;
    }
    const unspent = slots.filter((s) => s.state === 'unspent');
    if (whole) await this.fill(unspent);
    return unspent;
  }

  /**
   * GET_PIECES named (P2 = 2), three at a time: each place as the card holds it now, in the order asked. A spent place reads,
   * to a reader without the PIN, as an empty one (82 zeros): only `unspent` says anything. Used to see, in the same tap, whether
   * the pieces of a payment whose SIGN went out are still on the card as they were.
   */
  async named(placesWanted: number[]): Promise<Slot[]> {
    const out: Slot[] = [];
    for (let at = 0; at < placesWanted.length; at += 3) {
      const some = placesWanted.slice(at, at + 3);
      const d = await this.want(command(INS.pieces, 0, some.map(byteHex).join(''), 0, 2), 'to show the pieces named');
      if (!isHex(d, some.length * CARD_SLOT_BYTES)) throw new CardError('refused', 'The card did not show the pieces named.');
      some.forEach((i, k) => out.push(parseSlot(d.substr(k * CARD_SLOT_BYTES * 2, CARD_SLOT_BYTES * 2), i)));
    }
    return out;
  }

  /** Whether every piece of `inputs` (place, nonce, C) is on the card now, unspent, as it was: a named read in this tap. */
  async stillOnCard(inputs: Array<{ slot: number; secret: string; C: string }>): Promise<boolean> {
    if (!inputs.length) return false;
    const now = await this.named(inputs.map((p) => p.slot));
    return inputs.every((p, k) => now[k].state === 'unspent' && now[k].C.toLowerCase() === p.C.toLowerCase() && now[k].nonce === nonceOf(p.secret));
  }

  /**
   * Bare pieces made whole: GET_PIECES named, three at a time, each held to what the listing said (still unspent, same keyset,
   * amount and date) before its nonce and C are believed. Fills the slots where they stand.
   */
  async fill(pieces: Slot[]): Promise<void> {
    const bare = pieces.filter((p) => p.bare);
    for (let at = 0; at < bare.length; at += 3) {
      const some = bare.slice(at, at + 3);
      const d = await this.want(command(INS.pieces, 0, some.map((p) => byteHex(p.i)).join(''), 0, 2), 'to show the pieces chosen');
      if (!isHex(d, some.length * CARD_SLOT_BYTES)) throw new CardError('refused', 'The card did not show the pieces chosen.');
      some.forEach((p, k) => {
        const s = parseSlot(d.substr(k * CARD_SLOT_BYTES * 2, CARD_SLOT_BYTES * 2), p.i);
        if (s.state !== 'unspent' || s.amount !== p.amount || s.date !== p.date || s.keyset !== p.keyset) {
          throw new CardError('card-changed', 'The card’s pieces are not what its listing said they were (unspent, of that keyset, amount and date). Nothing was taken.');
        }
        p.nonce = s.nonce;
        p.C = s.C;
        delete p.bare;
      });
    }
  }

  /**
   * A tap's read: SELECT (3.x only); GET_INFO P1 = 4; TELL_TIME and SET_HEADER; GET_PUBKEY; GET_CARD; the keyset table; the
   * listing. Refuses, with nothing asked of the money: an older card; not a card; no record, a factory record, a unit other
   * than sats or cents; a card with an owner whose PIN is blocked.
   */
  async read(clock?: ClockSource | null, opts: { whole?: boolean; header?: BlockHeader | null } = {}): Promise<CardRead> {
    await this.select();
    const info = await this.readInfo();
    if (info.major !== CARD_MAJOR) throw new OlderCardError({ major: info.major, minor: info.minor });
    if (info.format !== CARD_FORMAT_ALL && info.format !== CARD_FORMAT_UNITS) {
      throw new CardError('old-card', 'This card holds pieces of a format this reader does not take (' + info.format + ').');
    }
    // a tap never waits on a fetch: the clock source answers what it keeps
    const header = opts.header !== undefined ? opts.header : (clock ? await clock.header().catch(() => null) : null);
    const clockFeed = await this.feedClock(header);
    const key = await this.readKey();
    const record = await this.readRecord();
    const now = this.info!;
    if (!now.hasRecord || !record.set || record.factory || !record.mint) throw new CardError('not-set-up', 'This card has not been set up.');
    if (record.unit !== 'sat' && record.unit !== 'usd') throw new CardError('unit', 'That card holds something other than bitcoin or dollars.');
    if (now.pin === 'blocked') throw new CardError('blocked', 'This card is blocked: its PIN was typed wrong too many times.', { sw: '6983' });
    const table = now.hasTable ? await this.readTable() : [];
    const whole = !!opts.whole;
    const pieces = await this.readPieces(whole);
    const unit: Unit = record.unit;
    const listed = { sat: 0, usd: 0 };
    const read: CardRead = {
      key, version: now.version, format: now.format, info: now, record, unit, mint: record.mint, design: record.design, table,
      pieces, listed, pinSet: now.pinSet, pinBlocked: false /* a blocked card is refused above */,
      noPinLeft: now.pinSet ? Math.max(0, now.noPin.allowance - now.noPin.counted) : 0,
      clock: clockFeed, bare: !whole,
    };
    for (const p of pieces) {
      const u = pieceUnit(read, p.keyset);
      if (u === 'sat' || u === 'usd') listed[u] += p.amount;
    }
    return read;
  }

  /* ---- the keys of a date, and the mint's proofs ---- */

  /**
   * The keys of each date `pieces` are of: SPEND_ALL_BEGIN of one place of that date (P1 = 03: the keys per load, and units
   * read), answered with t and R + u·G and given up unsigned (nothing burned, nothing written). The card's key for the date is
   * P + t·G, worked out here. A date whose place the card will not begin (a keyset in no entry: 6A9A) is left out.
   */
  async learnDates(pieces: Slot[]): Promise<Map<number, DateKeys>> {
    if (!this.key) throw new Error('read the card key first');
    const out = new Map<number, DateKeys>();
    const dates = Array.from(new Set(pieces.map((p) => p.date || 0)));
    for (const date of dates) {
      for (const p of pieces.filter((x) => (x.date || 0) === date)) {
        const r = await this.ask(command(INS.begin, 3, byteHex(p.i), 0x45));
        if (r.sw === '6a9a' || r.sw === '6a88' || r.sw === '6985') continue;
        if (r.sw !== '9000') throw cardRefused(r.sw, 'to say the keys of its pieces', this.info ? this.info.owner : true);
        const b = parseBegin(r.data);
        if (date !== 0 && !b.refund) throw new CardError('refused', 'The card names no refund key for its dated pieces.');
        out.set(date, { date, t: b.t, key: dateKey(this.key, b.t), refund: date ? b.refund : '' });
        break;
      }
    }
    return out;
  }

  /** GET_DLEQ for places, two to a command: e, s and r for each, or null where the card kept none. */
  async readDleq(placesWanted: number[]): Promise<Array<Dleq | null>> {
    const out: Array<Dleq | null> = [];
    for (let at = 0; at < placesWanted.length; at += 2) {
      const two = placesWanted.slice(at, at + 2);
      const r = await this.ask(command(INS.dleq, two[0], '', 0, two.length > 1 ? two[1] : 0xff));
      out.push(...parseDleq(r.sw === '9000' ? r.data : '', two.length));
    }
    return out;
  }

  /**
   * Pieces made ready to be proven, in this tap: filled where bare, their dates' keys learned, their mint proofs read. Answers
   * each piece with its secret (under its date's keys) and its proof, and the dates' keys. A piece of a date the card will
   * not begin is left out.
   */
  async prove(pieces: Slot[]): Promise<{ pieces: ProvenPiece[]; dates: Map<number, DateKeys> }> {
    await this.fill(pieces);
    const dates = await this.learnDates(pieces);
    const ready = pieces.filter((p) => dates.has(p.date || 0));
    const proofs = await this.readDleq(ready.map((p) => p.i));
    return {
      dates,
      pieces: ready.map((p, k) => {
        const d = dates.get(p.date || 0)!;
        return Object.assign({}, p, { secret: cardSecret(p.nonce, d.key, p.date, d.refund), dleq: proofs[k] });
      }),
    };
  }

  /* ---- PIN ---- */

  /** GET_NONCE P1 = 1: sixteen fresh bytes and the PIN key, held to the card's own key. */
  async pinKey(): Promise<PinKey> {
    if (!this.key) throw new Error('read the card key first');
    const d = await this.want(command(INS.nonce, 1, '', 113), 'its PIN key');
    if (!isHex(d, 113)) throw new CardError('refused', 'The card did not give its PIN key.');
    const nonce = d.substr(0, 32), pub = d.substr(32, 66), sig = d.substr(98, 128);
    let good = false;
    try {
      const digest = sha256(concat(ascii(PINKEY_LABEL), bytesOf(pub)));
      good = /^0[23]/.test(pub) && schnorrVerifyDigest(sig, digest, this.key) === true;
    } catch { good = false; }
    if (!good) throw new CardError('not-a-card', 'That card’s PIN key is not signed by the card. The PIN was not sent.');
    return { nonce, pub };
  }

  /**
   * VERIFY_PIN, sealed (P1 = 1, 90 bytes). Never logged. On a card with no owner a wrong try makes the next one wait: the card
   * answers `6A98` (keep holding) to the same command until its wait is served, and the same envelope is sent again each
   * time (`onHold` is told each asking). The holder sets the pace: the library adds no wait of its own.
   */
  async verifyPin(pin: string, onHold?: (askings: number) => void): Promise<void> {
    const p = pinHex(pin);
    if (!this.info) throw new Error('read GET_INFO first');
    const key = await this.pinKey();
    const apdu = command(INS.verify, 1, seal(key, INS.verify, pinBlock(p)));
    for (let held = 0; ; held++) {
      const r = await this.ask(apdu);
      if (r.sw === '9000') return;
      // keep holding: only a card with no owner says it (spec/APDU.md, VERIFY_PIN); from an owned card it is refused
      if (r.sw === '6a98' && this.info.owner) throw new CardError('refused', 'The card asked to keep holding for its PIN, which a card with an owner never does. The PIN was not tried again.', { sw: r.sw });
      if (r.sw === '6a98' && held < PIN_ANSWERS_MOST) { if (onHold) onHold(held + 1); continue; }
      throw cardRefused(r.sw, 'its PIN', this.info.owner);
    }
  }

  /* ---- one signature for a payment ---- */

  /** SPEND_ALL_BEGIN (P1 = 03) with the places in input order: their sum, the date's t and R + u·G. */
  async begin(placesInOrder: number[]): Promise<{ sum: number; t: string; refund: string }> {
    return parseBegin(await this.want(command(INS.begin, 3, placesInOrder.map(byteHex).join(''), 0x45), 'to take the pieces of a payment'));
  }

  /** SPEND_ALL_OUTPUTS P1 = 01: the outputs' keyset (8 bytes) first, then six outputs a command (37 bytes each). */
  async outputs(list: Array<{ amount: number; B_: string }>, keyset: string): Promise<void> {
    const ks = shortId(keyset);
    if (!ks) throw new CardError('refused', 'That keyset cannot be named to a card.');
    for (let at = 0; at < list.length; at += 6) {
      const some = list.slice(at, at + 6);
      await this.want(command(INS.outputs, 1, ks + some.map((o) => u32Hex(o.amount) + o.B_.toLowerCase()).join('')), 'to take where a payment goes');
    }
  }

  /**
   * SPEND_ALL_CHANGE: the card makes one change output for itself, bound to the mint's key for the amount (`K`, compressed),
   * in `keyset` (the mint's active keyset of the unit, taught to the card), and answers its B_. `6A84` (no opening, no table),
   * `6A9F` (keys not taught) and `6A8F` (no room left in the day's 300 loads for this change) answer `noOpening`: the payment
   * is begun again without the card's change.
   */
  async makeChange(amount: number, K: string, keyset: string): Promise<{ B_: string } | { noOpening: true; sw: string }> {
    if (!/^0[23][0-9a-f]{64}$/.test(K)) throw new CardError('refused', 'The mint’s key for this change is not known here.');
    const ks = shortId(keyset);
    if (!ks) throw new CardError('refused', 'That keyset cannot be named to a card.');
    const r = await this.ask(command(INS.change, 0, u32Hex(amount) + K.toLowerCase() + ks, 33));
    if (r.sw === '6a84' || r.sw === '6a9f' || r.sw === '6a8f') return { noOpening: true, sw: r.sw };
    if (r.sw !== '9000') throw cardRefused(r.sw, 'to make its change', this.info ? this.info.owner : true);
    let good = isHex(r.data, 33) && /^0[23]/.test(r.data);
    if (good) { try { pointFromHex(r.data); } catch { good = false; } }
    if (!good) throw new CardError('refused', 'The card did not make its change as it should.');
    return { B_: r.data };
  }

  /** SPEND_ALL_SIGN, once: a 64-byte signature, or `notYet` (`00 01`: the card is making the holder wait), or `damaged`: a
   * 9000 whose data is neither (the card may have signed and burned its pieces; the signature is asked again by digest). */
  async signOnce(): Promise<SignAnswer & { ms: number }> {
    const r = await this.ask(command(INS.signAll, 0, '', 64));
    if (r.sw === '6a94') throw new CardError('pin-needed', 'Card needs PIN entered.', { sw: r.sw, sheetText: CARD_PIN_SHEET });
    if (r.sw !== '9000') throw cardRefused(r.sw, 'to sign for a payment', this.info ? this.info.owner : true);
    if (r.data === '0001') return { signature: null, notYet: true, ms: r.ms };
    if (!isHex(r.data, 64)) return { signature: null, notYet: false, damaged: true, ms: r.ms };
    return { signature: r.data, notYet: false, ms: r.ms };
  }

  /**
   * After a SIGN went out and its answer was not a signature that holds: the card may have signed and burned its pieces (a
   * relay can turn the signature into any word, a transport can send SIGN twice and pass on the second answer), so the
   * signature is asked again at once by the payment's digest (SPEND_ALL_AGAIN P1 = 01) and held to the date's key. Answers it,
   * or null when it is not had in this tap; the card gone or the caller's stop is `interrupted` (`signed`).
   */
  private async againInTap(digest: string, key: string): Promise<string | null> {
    let sig: string | null = null;
    try { sig = await this.signAgain(digest); } catch (e) {
      if (e instanceof CardError && (e.kind === 'gone' || e.kind === 'stopped')) throw interruptedAt(digest);
      sig = null;
    }
    return sig && signatureGood(sig, digest, key) ? sig : null;
  }

  /** Whether the pieces of a payment are still on the card as they were, read in this tap; the card gone or the caller's stop is
   * `interrupted`, and anything else it answers is "not shown" (false). */
  private async unspentInTap(inputs: Array<{ slot: number; secret: string; C: string }>, digest: string): Promise<boolean> {
    try { return await this.stillOnCard(inputs); } catch (e) {
      if (e instanceof CardError && (e.kind === 'gone' || e.kind === 'stopped')) throw interruptedAt(digest);
      return false;
    }
  }

  /**
   * SPEND_ALL_AGAIN P1 = 01: the signature of the payment whose SIG_ALL message hashes to `digest`, from the card's last sixteen
   * receipts (P1 = 00 would answer the last signature, which may be another payment's). Null where the card keeps none for it
   * (`6A88`); a payment made under the PIN is found only with the PIN given in this tap.
   */
  async signAgain(digest: string): Promise<string | null> {
    return (await this.again(digest)).signature;
  }

  /** SPEND_ALL_AGAIN with its status word: P1 = 01 by `digest`, or P1 = 00 (`digest` null: the last signature the card gave,
   * which may be another payment's; held to a digest by the caller). `6982` throws `pin-needed`. */
  async again(digest: string | null): Promise<{ signature: string | null; sw: string }> {
    if (digest === null) {
      const r = await this.ask(command(INS.again, 0, '', 64));
      if (r.sw === '6982') throw new CardError('pin-needed', 'Card needs PIN entered.', { sw: r.sw, again: true });
      return { signature: r.sw === '9000' && isHex(r.data, 64) ? r.data : null, sw: r.sw };
    }
    return this.againByDigest(digest);
  }

  private async againByDigest(digest: string): Promise<{ signature: string | null; sw: string }> {
    if (!isHex(digest, 32)) throw new Error('a payment is asked for again by its 32-byte digest');
    const r = await this.ask(command(INS.again, 1, digest, 64));
    if (r.sw === '6982') throw new CardError('pin-needed', 'Card needs PIN entered.', { sw: r.sw, again: true });
    return { signature: r.sw === '9000' && isHex(r.data, 64) ? r.data : null, sw: r.sw };
  }

  /**
   * One signature for a payment: BEGIN with the places in input order (the sum and the date's t checked against what the
   * secrets were built with), the receiver's outputs (P1 = 01, their keyset first), the card's own change one output a
   * command (its B_ handed to `afterChange` before the card is asked anything else), then SIGN, and SIGN again while the card
   * answers "not yet". The library adds no delay: the card sets the pace, and `onWait` is told each "not yet" with the time
   * waited and the time worked so far, apart. The signature is checked against the date's key P + t·G over SHA-256 of the
   * SIG_ALL message (inputs in BEGIN order, outputs in OUTPUTS order then CHANGE order) before it is answered.
   *
   * `beforeSign` runs with the digest just before the first SIGN: write the plan down there. From then on the card may have
   * signed and burned its pieces, whatever it seems to answer (LEFTOVER.md, "A payment the card may have signed"):
   * - a signature that holds: answered;
   * - one of the applet's nine refusals with nothing burned (`SIGN_REFUSED_NOTHING_BURNED`) AND, read in this same tap, every
   *   piece still on the card as it was: thrown as the card's refusal with `letGo` true (the caller keeps the claim);
   * - anything else (a damaged or wrong signature, one of the nine with a piece gone or not shown, another word, a wait past
   *   the card's own longest): the signature asked again by digest in this tap (`againInTap`); had, answered; not had, thrown
   *   with `signed` true (the payment is kept at sign-asked);
   * - the card gone or the caller's stop: `interrupted`, `signed` true.
   * A 6F00 is not begun again here: the caller begins a fresh payment in a fresh tap.
   */
  async signPayment(p: {
    places: number[]; sum: number;
    /** t the secrets were built with (from `learnDates`): BEGIN must answer the same */
    t: string;
    inputs: Array<{ secret: string; C: string }>;
    outputs: Array<{ amount: number; B_: string }>;
    keyset: string;
    change: Array<{ amount: number; K: string }>;
    onChange?: (i: number, n: number) => void;
    afterChange?: (index: number, B_: string) => Promise<void>;
    beforeSign?: (digest: string, changeB: string[]) => Promise<void>;
    onWait?: (waits: number, timing: CardTiming) => void;
  }): Promise<{ signature: string; changeB: string[]; digest: string } | { noOpening: true }> {
    const begun = await this.begin(p.places);
    if (begun.sum !== p.sum) throw new CardError('refused', 'The card does not hold what it said it holds.');
    if (begun.t !== p.t) throw new CardError('other-card', 'The card’s keys for these pieces are not the ones read before (it was reset, or it is another card). Nothing was taken.');
    if (p.outputs.length) await this.outputs(p.outputs, p.keyset);
    const changeB: string[] = [];
    for (let k = 0; k < p.change.length; k++) {
      if (p.onChange) p.onChange(k + 1, p.change.length);
      const got = await this.makeChange(p.change[k].amount, p.change[k].K, p.keyset);
      if ('noOpening' in got) return { noOpening: true };
      changeB.push(got.B_);
      if (p.afterChange) await p.afterChange(k, got.B_);
    }
    const every = p.outputs.concat(p.change.map((c, k) => ({ amount: c.amount, B_: changeB[k] })));
    const digest = allDigest(p.inputs, every);
    if (p.beforeSign) await p.beforeSign(digest, changeB);
    const key = dateKey(this.key, begun.t);
    const pieces = p.inputs.map((x, k) => ({ slot: p.places[k], secret: x.secret, C: x.C }));
    const kept = (why: string, sw = '') => new CardError('bad-signature', 'The card did not give its signature for this payment, and asked again by its digest it was not had. The card may have spent its pieces: the payment is kept, and asked again at the card’s next tap.', { signed: true, resumable: true, digest, why, sw, by: 'card' });
    let waits = 0;
    for (;;) {
      let answer: SignAnswer & { ms: number };
      try {
        answer = await this.signOnce();
      } catch (e) {
        if (e instanceof CardError && (e.kind === 'gone' || e.kind === 'stopped')) throw interruptedAt(digest);
        const sw = e instanceof CardError ? e.sw : '';
        // one of the nine, and the pieces read unspent as they were in this same tap: nothing was burned
        if (e instanceof CardError && SIGN_REFUSED_NOTHING_BURNED.has(sw) && await this.unspentInTap(pieces, digest)) {
          throw new CardError(e.kind, e.message, Object.assign({}, e.details, { letGo: true, digest }));
        }
        const sig = await this.againInTap(digest, key);
        if (sig) return { signature: sig, changeB, digest };
        throw kept(sw || 'refused', sw);
      }
      if (answer.damaged || (answer.signature && !signatureGood(answer.signature, digest, key))) {
        const sig = await this.againInTap(digest, key);
        if (sig) return { signature: sig, changeB, digest };
        throw kept('bad-card-signature');
      }
      if (answer.signature) return { signature: answer.signature, changeB, digest };
      // a "not yet": the card's own wait, counted apart from its work
      this.timing.workMs = Math.max(0, this.timing.workMs - answer.ms);
      this.timing.waitMs += answer.ms;
      this.timing.waits += 1;
      waits += 1;
      if (waits > SIGN_ANSWERS_MOST) {
        // past the card's own longest wait: not a refusal of the applet's; the card is asked whether it signed
        if (await this.unspentInTap(pieces, digest)) {
          throw new CardError('card-fault', 'The card asked to wait past its own longest wait. Nothing was taken from it.', { waits, letGo: true, digest });
        }
        const sig = await this.againInTap(digest, key);
        if (sig) return { signature: sig, changeB, digest };
        // L5: the claim kept, as for a card taken away while it signed (the caller table's `interrupted`; card-rust's)
        throw new CardError('interrupted', 'The card asked to wait past its own longest wait, and its pieces are gone. Nothing is paid yet: tap it again to finish.', { waits, signed: true, resumable: true, digest, why: 'wait-too-long' });
      }
      if (p.onWait) p.onWait(this.timing.waits, Object.assign({}, this.timing));
    }
  }

  /* ---- the card's own change, written back (no PIN) ---- */

  /** GET_CHANGE, every page: the openings of change the card made and has not been handed. */
  async readOpenings(): Promise<Opening[]> {
    const out: Opening[] = [];
    for (let page = 0; page < 3; page++) {
      const got = parseOpenings(await this.want(command(INS.getChange, page, '', 0), 'to say what its change is made of'));
      out.push(...got.openings);
      if (got.count < 3) break;
    }
    return out;
  }

  /** KEYSET_KEYS P1 = 3: opening `number`'s key shown to be one of its keyset's keys, by its path in the keyset's tree. */
  async showKey(number: number, path: { index: number; depth: number; path: string[] }): Promise<'shown' | 'gone' | 'refused'> {
    const r = await this.ask(command(INS.keys, 3, showKeyData(number, path)));
    if (r.sw === '9000') return 'shown';
    if (r.sw === '6a88') return 'gone';
    if (r.sw === '6a80' || r.sw === '6a9f') return 'refused';
    throw cardRefused(r.sw, 'to be shown its change’s key', this.info ? this.info.owner : true);
  }

  /**
   * LOAD_CHANGE (INS 27, P2 02): the mint's C_ and K (both sent uncompressed) and its DLEQ e, s for opening `number`. The card
   * checks the proof under the K it kept (shown first, `showKey`), unblinds and stores the piece. `written` (with the place and
   * the piece's nonce it answered); `already` (6A94: its piece is on the card); `gone` (6A88: not owed, the card was reset or
   * it was written); `refused` (6A80, 6A9F, or a 9000 whose answer does not read: owed still). Each is the card's word only.
   */
  async loadChange(number: number, C_: string, K: string, e: string, s: string): Promise<{ how: 'written' | 'already' | 'gone' | 'refused'; place?: number; nonce?: string }> {
    const wide = (hex: string) => pointFromHex(hex).toHex(false);
    const data = wide(C_) + wide(K) + e.toLowerCase().padStart(64, '0') + s.toLowerCase().padStart(64, '0');
    const r = await this.ask(command(INS.loadChange, number, data, 83, 2));
    if (r.sw === '6a94') return { how: 'already' };
    if (r.sw === '6a88') return { how: 'gone' };
    if (r.sw === '6a80' || r.sw === '6a9f') return { how: 'refused' };
    if (r.sw !== '9000') throw cardRefused(r.sw, 'to take its change', this.info ? this.info.owner : true);
    /* a 9000 whose answer does not read (a relay that answers 9000 and never passes the write on, or a card's fault) says
     * nothing: the change stays owed, written at a later tap, never a throw out of a paid sale */
    let got: ReturnType<typeof parseLoadChange>;
    try { got = parseLoadChange(r.data); } catch { return { how: 'refused' }; }
    return { how: 'written', place: got.place, nonce: got.piece.nonce };
  }

  /* ---- a piece made for the card by this phone, written to it (LOAD_PROOF, under the PIN) ---- */

  /**
   * LOAD_PROOF for one piece locked to the card's keys of its date (P2 = 03: keys per load, its unit first), with the mint's
   * proof (P1 = 01: the 81 bytes, then e, s and r). The card takes it only under the PIN given in this tap (`6982`; `6A97` on
   * a card with no PIN). 'written' (`proofKept` where it kept the proof too) or 'already' (`6A94`: on the card, or on its paid
   * list); any other refusal is thrown in words.
   */
  async loadPiece(piece: { keyset: string; amount: number; nonce: string; C: string; date: number; dleq: { e: string; s: string; r: string } },
    unit: Unit): Promise<{ how: 'written' | 'already'; place: number; proofKept: boolean }> {
    const whole = (v: string) => String(v || '').toLowerCase().padStart(64, '0');
    const proof = whole(piece.dleq.e) + whole(piece.dleq.s) + whole(piece.dleq.r);
    if (!isHex(proof, 96) || /^0+$/.test(proof)) throw new CardError('refused', 'A piece goes onto a card only with the mint’s proof.');
    const body = (unit === 'usd' ? '01' : '00') + pieceBytes(piece) + proof;
    const r = await this.ask(command(INS.load, 1, body, 2, 3));
    if (r.sw === '6a94') return { how: 'already', place: -1, proofKept: false };
    if (r.sw !== '9000') throw cardRefused(r.sw, 'to take its change', this.info ? this.info.owner : true);
    const h = r.data.toLowerCase();
    if (!/^[0-9a-f]{4}$/.test(h)) throw new CardError('refused', 'The card did not say where it put its change.');
    return { how: 'written', place: parseInt(h.substr(0, 2), 16), proofKept: h.substr(2, 2) === '01' };
  }

  /** Tap-1 helper as a static. */
  static async read(transport: CardTransport, clock?: ClockSource | null): Promise<CardRead> {
    return new CardSession(transport).read(clock);
  }
}

/** A SIGN went out and the card left (or the caller stopped) before its answer was had. */
function interruptedAt(digest: string): CardError {
  return new CardError('interrupted', 'The card was taken away as it was signing. Nothing is paid yet: tap it again to finish.', { signed: true, resumable: true, digest });
}

/** The nonce of a card piece's secret (NUT-10 kind and data), '' where it does not read. */
export function nonceOf(secret: string): string {
  try { const n = JSON.parse(secret)[1].nonce; return typeof n === 'string' ? n.toLowerCase() : ''; } catch { return ''; }
}

/** A BIP-340 signature by `key` (x-only) over the SIG_ALL digest. */
export function signatureGood(signature: string, digestHex: string, key: string): boolean {
  try { return isHex(signature, 64) && schnorrVerifyDigest(signature, bytesOf(digestHex), key) === true; } catch { return false; }
}

/**
 * The mint's NUT-12 proof for each piece, checked against the mint's key for its amount and the piece's own secret (under its
 * date's keys). Answers per piece: 'ok', 'fake' (a proof that does not hold), or 'unproven' (no proof kept, or no key at
 * hand). Only an 'ok' piece is paid with or counted: one that is not would make the mint refuse the whole swap after the card
 * had burned every piece of it.
 */
export function checkDleqs(pieces: ProvenPiece[], keysets: Array<{ id: string; keys: Record<string, string> }>): Array<'ok' | 'fake' | 'unproven'> {
  const ids = keysets.map((k) => k.id);
  return pieces.map((x) => {
    if (!x.dleq) return 'unproven';
    const id = fullId(ids, x.keyset);
    const ks = id ? keysets.find((k) => k.id.toLowerCase() === id) : undefined;
    if (!ks || !ks.keys[String(x.amount)]) return 'unproven';
    try {
      const proof = { id, amount: x.amount, C: x.C, secret: x.secret, dleq: x.dleq };
      return hasValidDleq(proof as unknown as Proof, { id, keys: ks.keys }, { require: true }) === true ? 'ok' : 'fake';
    } catch { return 'fake'; }
  });
}

export { allDigest };

/* The clock feed's source, re-exported beside the card it feeds (src/clock.ts holds it). */
export { EsploraClock, fixedClock, ESPLORA_SOURCES, ESPLORA_ONIONS, type ClockSource, type BlockHeader } from './clock.js';
