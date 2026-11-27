/* The payout: one interface, two kinds. What the library took (a card's pieces or a phone's ecash, swapped into the
 * receiver's own fresh ecash) goes to an Ecash Engine, which pays the wallet's node, Lightning address or Ecash ID
 * (`enginePayout`), or the app keeps it because it is a Cashu wallet (`walletPayout`). `deliver` may be called any number
 * of times with the same delivery; the same `id` never pays twice. That one promise is the whole contract. */
import type { Unit } from './card.js';
import type { Delivery } from './journal.js';
import { answerMoved, type HttpFetch } from './mint.js';
import { readJson, JsonNumber, type JsonValue } from './payload.js';

/** What a payout takes: its mints and their units, the least a delivery may be (a receive floor) and the most that may
 * wait under it. `refused` says in words why it can place no money at all (an engine with no node, for `to: 'node'`). */
export interface Accepts {
  mints: string[];
  units: Record<string, Unit[]>;
  least: Partial<Record<Unit, number>>;
  most: Partial<Record<Unit, number>>;
  refused?: string;
  /** the one split this payout names for a delivery that carries none (an engine's `to`): written into each delivery as it
   * is set out, so a later change of the payout's settings never changes the body of a delivery already sent */
  to?: string;
  /** an engine's: the kinds of split it pays (`cashuid`, `address`, `node`) and the least of a Lightning split, in the
   * sale's unit */
  kinds?: string[];
  lightningMin?: number;
}

/** The most splits, and the most a memo or a note may be, as the engine counts: UTF-16 code units (`String.length`). */
export const SPLITS_MOST = 20;
export const TEXT_MOST = 140;

/** What kind of payee a split names, read as the engine reads it. */
export function kindOf(to: string): 'node' | 'address' | 'cashuid' {
  const t = String(to).trim();
  return t === 'node' ? 'node' : t.includes('@') ? 'address' : 'cashuid';
}

/**
 * Why an engine's deposit would refuse these splits (ENGINE-API 2.1 sections 1 and 3), in words, or null: checked when
 * the sale is opened, so no money is taken for a deposit that cannot be made. Amounts and their sum are the caller's.
 */
export function splitsProblem(splits: Array<{ to: string; amount: number; fee?: string; note?: string }>, a: Accepts | null): string | null {
  if (splits.length > SPLITS_MOST) return 'A sale has at most ' + SPLITS_MOST + ' splits.';
  for (const [i, x] of splits.entries()) {
    if (x.fee !== undefined && x.fee !== 'shop' && x.fee !== 'payee') return 'Split ' + i + ': fee is shop or payee.';
    if (x.note !== undefined && (typeof x.note !== 'string' || x.note.length > TEXT_MOST)) return 'Split ' + i + ': a note is at most ' + TEXT_MOST + ' characters.';
    const kind = kindOf(x.to);
    if (a && a.kinds && !a.kinds.includes(kind)) {
      return kind === 'node' ? 'Split ' + i + ' names the node, and the engine has no node.' : 'Split ' + i + ': the engine does not pay to ' + (kind === 'address' ? 'a Lightning address' : 'an Ecash ID') + '.';
    }
    if (a && kind !== 'cashuid' && x.amount < (a.lightningMin || 0)) return 'Split ' + i + ' is paid by Lightning and is under the engine’s least of ' + a.lightningMin + '.';
  }
  return null;
}

/** What became of a delivery: the payout has it (`ref` names it there; `elsewhere` when it names a deposit it took before
 * under another delivery, `already_deposited`, so it speaks of pieces, not of this delivery, and the library holds it
 * against the mint member by member); not yet (asked again at the next `settle`, not before `wait` seconds); or refused,
 * `gone` when nothing is left to deliver (the pieces were spent elsewhere, which the library also asks of the mint). */
export type Delivered =
  | { kind: 'delivered'; ref?: string; elsewhere?: boolean }
  | { kind: 'later'; why: string; wait?: number }
  | { kind: 'refused'; why: string; gone: boolean };

export interface Payout {
  readonly kind: 'engine' | 'wallet';
  accepts(): Promise<Accepts>;
  deliver(delivery: Delivery): Promise<Delivered>;
}

export interface EnginePayoutOptions {
  /** what reaches the engine's `GET /v1/info` and `POST /v1/deposit` (its own machine, or a wallet backend's pass-through).
   * https only (an .onion included): at any other address nothing is sent, `accepts` throws and a delivery waits with why
   * `engine-not-https`. A redirect is never followed: an answer that is one, or that came from another address, is no
   * answer (`accepts` throws; a delivery waits with why `engine-redirected`), and this payout sends the engine nothing
   * more: make a new one once the address is put right */
  url: string;
  /** sent as `Authorization: Bearer <token>` */
  token: string;
  /** the one split of every delivery: the word `node`, a Lightning address, or an Ecash ID */
  to: string;
  /** a wallet's receive floor, by unit (neither the sat nor the cent least is under the engine's `limits.lightning_min` when `to` is
   * `node` or a Lightning address) */
  least?: Partial<Record<Unit, number>>;
  /** the most that may wait under the least (twice the least unless set) */
  most?: Partial<Record<Unit, number>>;
  /** the HTTP fetch (`globalThis.fetch` unless given) */
  fetch?: HttpFetch;
  /** one call's limit, ms (default 45 s, as the engine asks) */
  timeoutMs?: number;
}

export const ENGINE_TIMEOUT_MS = 45000;
/** How long a delivery waits after the engine answered with a redirect, in seconds: an hour, the longest wait `settle` keeps
 * (`RETRY_MOST_MS`). Within one payout nothing is sent again at all (`enginePayout`). */
export const ENGINE_REDIRECT_WAIT_S = 3600;

const norm = (u: string) => String(u || '').replace(/\/+$/, '');

/** The exact body of a deposit (ENGINE-API version 2, section 6): the same delivery always makes the same bytes. */
export function depositBody(d: Delivery, to: string): string {
  const body: Record<string, unknown> = { idempotency_key: d.id, unit: d.unit, token: d.token,
    splits: d.splits && d.splits.length ? d.splits : [{ to, amount: d.amount }] };
  if (d.memo) body.memo = d.memo;
  return JSON.stringify(body);
}

/**
 * What an engine's answer to a deposit means for the delivery (API.md section 7, one rule in every library). `null` is no
 * answer. Only 200 and 202 carry a status object, read by the strict reader; it must name `deposit`, the delivery's mint (a
 * slash at the end aside), unit and amount (an integer written as one) and a non-empty text `id`, or it is `later` with why
 * `answer-mismatch`. An error is read by its code: a 400, 409, 413 or 422 with no code is `later`, never a refusal, and a
 * 409 `idempotency_mismatch` is `later` too, since the same key's first body may have been taken.
 */
export function readDepositAnswer(d: Delivery, status: number | null, text: string): Delivered {
  if (!status) return { kind: 'later', why: 'no-answer' };
  let body: { [k: string]: JsonValue } | null = null;
  try { body = readJson(text, 8); } catch { body = null; }
  const str = (x: JsonValue | undefined) => (typeof x === 'string' ? x : null);
  const int = (x: JsonValue | undefined) => (x instanceof JsonNumber && /^(0|[1-9][0-9]{0,15})$/.test(x.raw) ? Number(x.raw) : null);
  const slash = (u: string) => u.replace(/\/+$/, '');
  if (status === 200 || status === 202) {
    if (!body) return { kind: 'later', why: 'answer-mismatch' };
    const mint = str(body.mint);
    const id = str(body.id);
    if (body.kind !== 'deposit' || mint === null || slash(mint) !== slash(d.mint) || body.unit !== d.unit || int(body.amount) !== d.amount || !id) {
      return { kind: 'later', why: 'answer-mismatch' };
    }
    if (body.state === 'paid' || body.state === 'complete') return { kind: 'delivered', ref: id };
    if (body.state === 'received') return { kind: 'later', why: 'received' };
    if (body.state === 'refused') return { kind: 'refused', why: 'refused', gone: true };
    return { kind: 'later', why: 'answer-mismatch' };
  }
  const err = body && body.error && typeof body.error === 'object' && !Array.isArray(body.error) && !(body.error instanceof JsonNumber)
    ? body.error as { [k: string]: JsonValue } : {};
  const code = str(err.code) || null;
  const why = code || 'http-' + status;
  if (status === 409 && code === 'already_deposited') {
    const pay = str(err.pay);
    return pay ? { kind: 'delivered', ref: pay, elsewhere: true } : { kind: 'refused', why: 'deposited-elsewhere', gone: true };
  }
  if (status === 409 && code === 'deposit_refused') return { kind: 'refused', why: code, gone: true };
  if (status === 409 && code === 'idempotency_mismatch') return { kind: 'later', why: code };
  if (code && (status === 400 || status === 409 || status === 413 || status === 422)) return { kind: 'refused', why: code, gone: false };
  if (status === 429) {
    const wait = int(err.retry_after);
    return wait ? { kind: 'later', why, wait } : { kind: 'later', why };
  }
  return { kind: 'later', why };
}

/** The payout of the kind *engine*: an Ecash Engine's deposit call. */
export function enginePayout(o: EnginePayoutOptions): Payout {
  const url = norm(o.url);
  const f = o.fetch || (globalThis.fetch as unknown as HttpFetch);
  // the token and the ecash go to an https address only (an .onion included), as card-rust: anything else is never sent
  const https = /^https:\/\/[^/]/i.test(url);
  /* a redirect is never followed: a 307 or 308 to another address would send the deposit, which carries the ecash, and the
   * token again. `redirect: 'manual'` asks the fetch not to follow; any 3xx, an opaque redirect (status 0), or an answer that
   * says it came from another address than the one asked (a fetch that follows whatever it is told, as React Native's does
   * on iOS) is no answer (`moved`). Where the fetch followed anyway, the body has gone to that address once already, so
   * after one redirect this payout sends the engine nothing more (`redirectedOnce`): every `accepts` throws and every
   * delivery waits with why `engine-redirected` and a wait of `ENGINE_REDIRECT_WAIT_S`, until the app makes a new payout
   * (a corrected address, or the app started again). Across a start the same delivery is sent at most once an hour. */
  let redirectedOnce = false;
  const call = async (method: string, path: string, body?: string): Promise<{ status: number | null; text: string; moved?: true }> => {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), o.timeoutMs ?? ENGINE_TIMEOUT_MS);
    try {
      const headers: Record<string, string> = { Authorization: 'Bearer ' + o.token };
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const asked = url + path;
      const r = await f(asked, { method, headers, body, signal: ctl.signal, redirect: 'manual' });
      if (answerMoved(asked, r)) { redirectedOnce = true; return { status: null, text: '', moved: true }; }
      return { status: r.status, text: await r.text() };
    } catch {
      return { status: null, text: '' };
    } finally { clearTimeout(timer); }
  };
  return {
    kind: 'engine',
    async accepts() {
      if (!https) throw new Error('The engine is not at an https address, so nothing is sent to it.');
      if (redirectedOnce) throw new Error('The engine answered with a redirect, which is never followed; nothing more is sent to it.');
      const r = await call('GET', '/v1/info');
      if (r.moved) throw new Error('The engine answered with a redirect, which is never followed.');
      if (r.status !== 200) throw new Error('The engine did not say what it accepts' + (r.status ? ' (' + r.status + ')' : '') + '.');
      const info = JSON.parse(r.text) as { mints?: string[]; units?: Record<string, Unit[]>; kinds?: string[]; limits?: { lightning_min?: number } };
      const mints = (info.mints || []).map(norm);
      const units: Record<string, Unit[]> = {};
      for (const [m, us] of Object.entries(info.units || {})) units[norm(m)] = (us || []).filter((u): u is Unit => u === 'sat' || u === 'usd');
      const kinds = info.kinds || [];
      const kind = kindOf(o.to);
      const lightningMin = Number(info.limits && info.limits.lightning_min) || 0;
      const least: Partial<Record<Unit, number>> = Object.assign({}, o.least || {});
      // the engine's least of a Lightning split holds in the sale's unit, cents as sats
      if (kind !== 'cashuid') for (const u of ['sat', 'usd'] as const) least[u] = Math.max(least[u] || 0, lightningMin);
      const out: Accepts = { mints, units, least, most: Object.assign({}, o.most || {}), to: o.to, kinds, lightningMin };
      if (!kinds.includes(kind)) {
        out.refused = kind === 'node' ? 'The engine has no node to pay, so it cannot place a sale for the node.'
          : 'The engine does not pay to ' + (kind === 'address' ? 'a Lightning address' : 'an Ecash ID') + ', so it cannot place this sale.';
      }
      return out;
    },
    async deliver(d) {
      if (!https) return { kind: 'later', why: 'engine-not-https' };
      if (redirectedOnce) return { kind: 'later', why: 'engine-redirected', wait: ENGINE_REDIRECT_WAIT_S };
      const r = await call('POST', '/v1/deposit', depositBody(d, o.to));
      if (r.moved) return { kind: 'later', why: 'engine-redirected', wait: ENGINE_REDIRECT_WAIT_S };
      return readDepositAnswer(d, r.status, r.text);
    },
  };
}

export interface WalletPayoutOptions {
  /** the mints this wallet takes */
  mints: string[];
  /** their units (both unless given) */
  units?: Record<string, Unit[]>;
  /** store the delivery's token where the wallet's own backup reaches, before returning. Seeing an `id` it has stored, it
   * answers without storing twice. Throwing is "later". */
  keep: (delivery: Delivery) => Promise<void> | void;
}

/** The payout of the kind *wallet*: the app keeps the ecash itself (a Cashu wallet). */
export function walletPayout(o: WalletPayoutOptions): Payout {
  return {
    kind: 'wallet',
    async accepts() {
      const units: Record<string, Unit[]> = {};
      for (const m of o.mints) units[norm(m)] = (o.units && (o.units[m] || o.units[norm(m)])) || ['sat', 'usd'];
      return { mints: o.mints.map(norm), units, least: {}, most: {} };
    },
    async deliver(d) {
      try {
        await o.keep(d);
        return { kind: 'delivered', ref: d.id };
      } catch (e) {
        return { kind: 'later', why: String((e as Error).message || e) };
      }
    },
  };
}
