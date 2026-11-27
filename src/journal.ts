/* The durable journal: every step of a payment is written down before the next one is taken, so that a crash, a card
 * taken away or a lost answer never loses money in transit. The integrator supplies the storage; it must be durable when
 * `write` resolves (fsync'd file, SQLite in WAL mode with a commit, the platform keychain or encrypted store). The rows
 * hold blinding factors, secrets and unlocked proofs: bearer money. Store them encrypted and never log them.
 *
 * Three kinds of row: a sale (`receive`), a payment (a card's or a phone's ecash, taken for a sale), and a delivery (held
 * payments handed to the payout). */
import type { BlindSignatureJson, ProofJson } from './mint.js';
import type { Unit } from './card.js';

/** A payment's states (LEFTOVER.md). `taking`: the swap is set out and its answer is not had; `held`: the mint signed and
 * the ecash is the receiver's, in the journal; `delivered`: the payout has it; `exported`: taken out by hand as a token;
 * `gone`: the engine says its pieces were spent by someone else, or deposited from a copy of this journal; `unrecovered`: a
 * card payment whose pieces are gone from the card and whose signature it has not given back (asked again at its later taps;
 * never final, holds no sale); `lost`: ended by the mint's word, never the card's (why `card-burned-unswappable`: the card
 * signed and the mint showed the inputs unspent and the keyset of the outputs it signed for retired; reported, and the mint's
 * keysets asked again at `settle`, for ever); `spent-not-restored`: the card signed (or may have) and the mint showed every
 * input spent and gave nothing back for our outputs (NUT-09), and no payment of this journal spent them: a mint's or a proxy's
 * fault or lie, since the card's signature names our outputs; reported, and asked again at `settle` for ever (held once our
 * outputs restore, back to the step it was in once the inputs show unspent); `returning`, `returned`: an extra payment being
 * made, and made, back into pieces for the payer's card (owed to it as a lot of reason `extra`). */
export const PAYMENT_STATES = ['taking', 'held', 'delivered', 'exported', 'gone', 'unrecovered', 'lost', 'spent-not-restored', 'returning', 'returned'] as const;
export type PaymentState = (typeof PAYMENT_STATES)[number];

/** Every state a lot of change owed to a card can be in (LEFTOVER.md). An earlier version's `stuck` lot reads as `locked`,
 * its bad pieces unproved (`LOT_STATES_READ`). */
export const LOT_STATES = ['locked', 'written', 'kept'] as const;
export const LOT_STATES_READ: readonly string[] = [...LOT_STATES, 'stuck'];
export type LotState = (typeof LOT_STATES)[number] | 'stuck';
/** How many times the mint is asked again (NUT-09, at each `settle`) for the proof of a piece of change whose proof is missing
 * or did not hold, before it is no longer asked (`Payment.unproved`). The same as card-rust's CHANGE_PROOF_ASKS. */
export const CHANGE_PROOF_ASKS = 8;

export interface OutputSecret { amount: number; id: string; B_: string; secret: string; r: string }

export interface PlanJson {
  /** the keyset of every output of the swap (the mint's active keyset of the unit) */
  keyset: string;
  inputs: Array<ProofJson & { slot: number }>;
  /** this phone's outputs, in order: the receiver's own (`ownCount` of them), then the remainder locked to the card */
  own: OutputSecret[];
  ownCount: number;
  /** the card's own change outputs, after `own`: their B_ filled in as the card answers */
  change: Array<{ amount: number; B_: string; K: string }>;
  sum: number;
  fee: number;
  net: number;
  want: number;
  /** SHA-256 of the SIG_ALL message, once every B_ is known */
  digest: string;
  /** every keyset the swap was set out in, in order (the first is the one the card was told at CHANGE): a keyset retired
   * between SIGN and the swap moves the outputs to the active one (NUT-11's SIG_ALL message names no keyset: the same amounts
   * and B_ stand), journalled before the swap is posted again; restore by B_ finds the signatures under whichever it was */
  keysets?: string[];
}

export interface CardChangeOwed {
  amount: number; B_: string; K: string; C_: string; dleq: { e: string; s: string } | null;
  /** the card answered 9000 to its LOAD_CHANGE (or "on the card already"): the card's word, `confirmed` only later; written
   * again if a later tap lists its opening again */
  written: boolean;
  /** (earlier versions) let go when the card did not list its opening */
  gone?: boolean;
  /** the card did not list its opening, or answered "not owed" (6A88): the card's word only, so it stays owed; it is looked
   * for on the card at later taps (`confirmed` once found) */
  unlisted?: boolean;
  /** written on the card's word, then seen on it at a later tap (its nonce read, and Y + r·G of the piece is our B_), or
   * spent at the mint */
  confirmed?: boolean;
  /** where the card said it put it and its nonce (LOAD_CHANGE's answer) */
  place?: number;
  nonce?: string;
  /** the mint's signature for it is missing a proof or does not read (`readSig`): unproved, still owed, never written until
   * the mint gives one that holds (asked again by its B_ at each settle), counted in `stuck` */
  bad?: boolean;
  /** how many times the mint was asked again for its proof (NUT-09) */
  asked?: number;
}

/** A piece made for the card: locked to its keys of the payment's date, at its mint, with the mint's NUT-12 proof (e, s and
 * the blinding factor r) the card keeps with it. `written` once the card holds it. */
export interface CardPiece {
  /** the keyset's full id at the mint */
  id: string;
  /** the keyset as the card holds it (8 bytes) */
  keyset: string;
  amount: number; nonce: string; C: string; date: number;
  dleq: { e: string; s: string; r: string } | null;
  written: boolean;
  /** a LOAD_PROOF was sent for it: written again only once the mint says it is unspent */
  tried?: boolean;
  /** the mint said it is spent (the card paid with it after a write whose answer was lost): not written again */
  spent?: boolean;
  /** where the card said it put it (LOAD_PROOF's answer), -1 when it answered "on the card already" */
  place?: number;
  /** a write the card answered for is only the card's word: `confirmed` once a later tap's named read shows it on the card,
   * or the mint shows it spent. Not shown and unspent at the mint, it is owed again. */
  confirmed?: boolean;
  /** the mint's DLEQ proof for it is missing or did not hold: unproved, still owed, never written until the mint gives one
   * that holds (asked again by its B_ at each settle) */
  bad?: boolean;
  /** how many times the mint was asked again for its proof (NUT-09) */
  asked?: number;
}

/**
 * Change owed to a card: the overpay the card did not make itself, locked to the card's key inside the very swap the card
 * signs (so it is the card's from the moment the mint signs). `locked` until written at the card's next tap that can
 * take it (`written`); `kept` when it was worth no more than the fees to spend it (the payment's, said once); `stuck` when
 * (earlier versions) a piece's mint proof failed: read as `locked`, the piece unproved.
 */
export interface OwedLot {
  state: LotState;
  /** when it became owed (ms) */
  since: number;
  /** what it is worth at the mint */
  amount: number;
  /** the pieces made for the card (none for `kept`) */
  pieces: CardPiece[];
  /** why it is still waiting (no PIN in the tap, no room, the mint did not answer, ...) */
  why?: string;
  /** the integrator has been told of it (`kept`, `stuck`) */
  told?: boolean;
  /** what it is: a leftover of the payment (none), or an extra payment made back for the card (`extra`) */
  reason?: 'extra';
}

/** A sale as the integrator names it (`cashuCard.receive`). */
export interface SaleRecord {
  /** 1 to 64 of A-Z a-z 0-9 . _ : - ; never used twice by one journal (the app's to keep: once `archive` takes a sale's row
   * out, its id is not refused again), and never sent anywhere */
  id: string;
  sats?: number;
  cents?: number;
  /** at most 140 characters, counted as the engine counts them (UTF-16 code units) */
  memo?: string;
  /** the wallet's own invoice for the same sale, offered beside the request */
  invoice?: string;
  /** the engine's splits, passed through untouched (one price only, and they add up to it) */
  splits?: Array<{ to: string; amount: number; fee?: string; note?: string }>;
}

export interface SaleRow {
  offline?: true;
  kind: 'sale';
  /** `sale:` and the sale's id */
  id: string;
  sale: SaleRecord;
  /** the request's id (`i`): random, made here */
  request: string;
  /** the request's unit and amount, and the mints that answered at `receive` (empty: Lightning only) */
  unit: Unit;
  amount: number;
  mints: string[];
  /** marked by `sale.close`: paid by the wallet's own Lightning, or withdrawn */
  closed?: 'paid' | 'withdrawn';
  /** when it was closed (ms), as the clock read then: told, never used to order (`closedGen`) */
  closedAt?: number;
  /** the journal's generation of the write that closed it (`ReadableJournal` stamps it): a phone's payment held by a later
   * write (`PaymentRow.heldGen`) is the payer's (`extra`). The journal's own order, never the clock's. */
  closedGen?: number;
  /** when `CashuCard.archive` chose it (ms): it takes nothing more, and the row itself goes once its payments and deliveries
   * have gone (a row still marked was left by an archive that stopped part way: the next finishes it) */
  archived?: number;
  at: number;
}

export interface PaymentRow {
  kind: 'payment';
  /** `pay:` and random hex */
  id: string;
  /** the sale's id */
  sale: string;
  how: 'card' | 'ecash';
  /** the payment's state; `none` while nothing is the payer's to lose (set out, not signed) or once the take was refused */
  state: PaymentState | 'none';
  /** Explicitly accepted offline; never merchant takings until settled by the mint. */
  offline?: true;
  /** the take's own progress (LEFTOVER.md, "After SIGN", has the whole table; card-rust's Step in kebab case, its `Failed`
   * being `abandoned` or `refused` here): `planned` (set out, SIGN not sent), `sign-asked` (SIGN went out and the signature is
   * not had: the card may have signed; it holds its sale), `released` (the card refused with one of its nine nothing-burned
   * words AND showed every piece unspent in the same tap, or showed them so at a later tap: the sale may be paid again, the
   * claim kept and asked by digest at the card's later taps), `unrecovered` (the pieces gone from the card and its final "no
   * such signature": asked again at later taps, holds no sale), `signed` (the swap may be sent: the same outputs only),
   * `swapped`, `abandoned` (nothing signed: set out and never sent; or a claim whose pieces another payment of this journal
   * swapped, why `spent-by-another`), `refused` (a phone's take the mint refused; or a card payment ended by the mint's word,
   * state `lost`) */
  step: 'planned' | 'sign-asked' | 'released' | 'unrecovered' | 'signed' | 'swapped' | 'abandoned' | 'refused' | 'spent-not-restored';
  /** `spent-not-restored`: the step it came from (a claim's, or `signed`), taken again once the mint shows the inputs unspent */
  prior?: 'sign-asked' | 'released' | 'unrecovered' | 'signed';
  /** a loss the mint's word left (`spent-not-restored`, `card-burned-unswappable`) asked again at `settle`: `n` asks so far,
   * the last at `last` (ms); due at `last + recheckWait(n)` (none after the first, then an hour doubling, at most a day), at
   * once on a clock put back */
  recheck?: { n: number; last: number };
  /** an extra payment's return to the card refused for good (its inputs unspent) or not made: tries so far and the last's time;
   * made again when due (`retryWait`) */
  returnTry?: { n: number; last: number };
  /** a claim (`sign-asked`, `released`, `unrecovered`): the card's final "no such signature" answers so far (`misses`, told,
   * never a reason to drop it), when it began and when it was last asked (ms), how many asks had no signature (`asks`, for
   * its aging) and the card's tap number at its last ask (`tap`), and when the mint was last asked about its pieces
   * (`checked`, ms) */
  claim?: { misses: number; since: number; asked?: number; asks?: number; tap?: number; checked?: number };
  /** its signature was had back from a claim (at a later tap of the card, or by the mint at settle) */
  recovered?: boolean;
  /** a claim's signature had back after its sale was paid another way (`paid-twice`) or withdrawn (`late`): held for the
   * payer, never paid out by `settle` */
  extra?: 'paid-twice' | 'late';
  why?: string;
  at: number;
  mint: string;
  unit: Unit;
  /** the price */
  amount: number;
  /** the mint's input fee on the payer's pieces, paid by the payer */
  fee: number;
  /** the card paid from: its key P, mint and unit, and what change made for it is built with: the payment's date, the card's
   * key for that date (P + t·G) and its refund key for that date (R + u·G, '' undated) */
  card?: { key: string; mint: string; unit: Unit; version: string; format: number; date?: number; refundKey?: string;
           dateKey?: string; dateRefund?: string; t?: string;
           /** the PIN was given in the tap that signed (its signature is then found again only under the PIN) */
           pinUsed?: boolean;
           /** the amounts the card holds after this payment (its drawer), for cutting change to fill it */
           held?: number[];
           /** the card keeps a paid list and was not locked at the payment: it takes pieces made for it (LOAD_PROOF) */
           takesPieces?: boolean };
  /** what was shown to the holder and accepted: the most the card pays */
  total?: number;
  plan?: PlanJson;
  signature?: string;
  cardChange?: CardChangeOwed[];
  owed?: OwedLot[];
  /** a phone's payment: its pieces, and the swap set out for them (the receiver's outputs, then the change locked to
   * `changeTo`) */
  swap?: { keyset: string; inputs: ProofJson[]; own: OutputSecret[]; change: OutputSecret[];
           /** sets of outputs made before, at a keyset the mint retired before it signed them (the swap made again in its active
            * keyset): asked back too, should the inputs show spent */
           earlier?: Array<{ keyset: string; own: OutputSecret[]; change: OutputSecret[] }> };
  /** a phone's swap with no definite answer: the mint's like answers so far (every input `unspent`, or every input `spent`,
   * nothing restored), `n` of them since `first` (ms); `ECASH_SETTLES` over `ECASH_SETTLE_MS` end it as refused */
  checks?: { kind: 'unspent' | 'spent'; n: number; first: number };
  changeTo?: string;
  /** the change token handed to the payer (locked to `changeTo`) */
  change?: string;
  /** what the payer's overpay left with the payment, too small to be worth its fees */
  kept?: number;
  /** the receiver's own ecash, once the mint signed and every DLEQ held */
  proofs?: ProofJson[];
  /** the mint's signatures for the swap's outputs, journalled as soon as the swap answered (in the outputs' order) */
  sigs?: BlindSignatureJson[];
  /** the receiver's pieces as unblinded where their DLEQ was missing or did not hold (`why` `bad-signature`): never delivered,
   * kept so that the money the mint gave is not lost; `export` takes them out by hand */
  unchecked?: ProofJson[];
  /** pieces the card signed whose swap the mint refused for good (the keyset of the outputs the card signed for retired):
   * spent on the card, unspent at the mint, kept with the signed swap for support */
  signedUnswapped?: ProofJson[];
  /** a signed swap the mint has not taken yet (a refusal or no answer, its inputs unspent at the mint): `n` tries so far, the
   * last at `last` (ms); tried again by `settle` from `last + retryWait(n)` on (`retryDue`: a clock put back, or a wait past an
   * hour as the clock reads now, is due at once). `next` is that time as it was reckoned (earlier versions kept only it). */
  retry?: { n: number; last?: number; next: number };
  /** when the payment became `held` (ms), as the clock read then: told, and the age `archive` reads */
  heldAt?: number;
  /** the journal's generation of the write that first made it `held` (`ReadableJournal` stamps it): of two payments holding
   * one sale the later is the extra one, and a phone's payment held after its sale's close (`SaleRow.closedGen`) is the
   * payer's. The journal's own order, never the clock's. */
  heldGen?: number;
  /** the card's time in the taps of this payment: its work and the wait it set, apart (ms) */
  timing?: { workMs: number; waitMs: number; waits: number };
  /** an extra payment made back into pieces for the payer's card: the swap set out (its outputs locked to the card's keys of
   * the payment's date, journalled before it is sent) and its input fee */
  back?: { keyset: string; outs: Array<OutputSecret & { nonce: string; date: number }>; fee: number };
  /** the delivery that carries it, and the payout's reference once delivered */
  delivery?: string;
  ref?: string;
}

export interface Delivery {
  /** `fx-` and 26 base32 letters, made by the journal: the engine's idempotency key */
  id: string;
  mint: string;
  unit: Unit;
  /** what the deposit asks: the sum of its splits */
  amount: number;
  /** one cashuB token of the payments' ecash */
  token: string;
  memo?: string;
  splits?: SaleRecord['splits'];
}

export interface DeliveryRow {
  kind: 'delivery';
  /** the delivery's id */
  id: string;
  delivery: Delivery;
  /** the payment rows it carries */
  payments: string[];
  /** `out` until an answer that is not "later": `delivered`; `gone` (nothing left to deliver); `refused` (a definite
   * refusal the owner may mend: asked again at every settle); `void` (dissolved before it was sent, or after a definite
   * refusal, for an export) */
  state: 'out' | 'delivered' | 'gone' | 'refused' | 'void';
  /** it was handed to the payout at least once: from then on only a final answer frees its pieces */
  sent: boolean;
  why?: string;
  ref?: string;
  /** not before this time (ms): an engine's `retry_after` */
  waitUntil?: number;
  at: number;
}

/** A card's own count of the taps that asked it about its claims (`card:` and its key): a claim long asked with no signature
 * is asked only every 2^n-th of them (`CLAIM_AGING_MOST`). */
export interface CardRow {
  kind: 'card';
  /** `card:` and the card's key */
  id: string;
  key: string;
  taps: number;
}

export type Row = SaleRow | PaymentRow | DeliveryRow | CardRow;

export interface Journal {
  /** Write (or replace, by `id`) a row. Must be durable when it resolves. */
  write(row: Row): Promise<void>;
  read(id: string): Promise<Row | null>;
  /** Every row kept. */
  list(): Promise<Row[]>;
  /** Optional: write `row` only if no row of its id is kept, atomically (put-if-absent: SQLite's `INSERT OR IGNORE`, a
   * keychain add, a file created exclusively); answers whether it was written. Given, a sale's row is opened with it, so two
   * instances over one journal can never both open (and take) one sale. */
  insert?(row: Row): Promise<boolean>;
  /** Optional: remove the row of `id`. Needed only by `CashuCard.archive`, which removes final rows the caller has kept elsewhere. */
  remove?(id: string): Promise<void>;
}

/** Optional: where the integrator keeps the journal's generation OUTSIDE the journal (the platform keychain, a preference, a
 * file not in the journal's backup), so that a journal restored from a backup or copied from another device is told from the
 * live one (`Config.generation`). `set` is called after every journal write with the generation that write carries. */
export interface GenerationStore {
  get(): Promise<number | null>;
  set(generation: number): Promise<void>;
}

/** The lease: which instance of the library acts on the journal now (`CashuCard` opened last). Kept by `ReadableJournal`, never
 * listed. */
export interface LeaseRow { kind: 'lease'; id: 'lease'; owner: string; beat: number; at: number }
/** A lease older than this (ms) is not live: another `open` with `exclusive` takes it. */
export const LEASE_MS = 60_000;
/** The lease's heartbeat: refreshed by a write or an operation at most this often (ms). */
export const LEASE_BEAT_MS = 15_000;

/** In memory only: for tests and for trying the package out. NOT durable: a crash loses the money in transit. */
export class MemoryJournal implements Journal {
  readonly rows = new Map<string, Row>();
  async insert(row: Row): Promise<boolean> {
    if (this.rows.has(row.id)) return false;
    await this.write(row);
    return true;
  }
  async remove(id: string): Promise<void> { this.rows.delete(id); }
  readonly history: Array<{ id: string; step: string }> = [];
  async write(row: Row): Promise<void> {
    this.rows.set(row.id, JSON.parse(JSON.stringify(row)));
    this.history.push({ id: row.id, step: row.kind === 'payment' ? row.step + '/' + row.state : row.kind === 'delivery' ? row.state : 'sale' });
  }
  async read(id: string): Promise<Row | null> {
    const e = this.rows.get(id);
    return e ? JSON.parse(JSON.stringify(e)) : null;
  }
  async list(): Promise<Row[]> {
    return Array.from(this.rows.values()).map((e) => JSON.parse(JSON.stringify(e)));
  }
}

export const paymentsOf = (rows: Row[]): PaymentRow[] => rows.filter((r): r is PaymentRow => r.kind === 'payment');
export const deliveriesOf = (rows: Row[]): DeliveryRow[] => rows.filter((r): r is DeliveryRow => r.kind === 'delivery');

/** Lots still to go back to the card (locked and not all written). */
export function lotsOwed(e: PaymentRow): OwedLot[] {
  return (e.owed || []).filter((l) => l.state === 'locked' || l.state === 'stuck');
}

/** What the receiver still holds for the card, in the card's unit: lots not written yet, and the card's own change not
 * written yet. */
export function owedAmount(e: PaymentRow): number {
  const lots = lotsOwed(e).reduce((n, l) => n + l.pieces.filter((p) => !p.written).reduce((m, p) => m + p.amount, 0), 0);
  return lots + (e.cardChange || []).filter((c) => !c.written).reduce((n, c) => n + c.amount, 0);
}

/** Payments that owe a card something, by the card's key. */
export function owingCard(rows: Row[], key: string): PaymentRow[] {
  return paymentsOf(rows).filter((e) => !!e.card && e.card.key === key && owedAmount(e) > 0);
}

/** Pieces made for the card that were written on the card's word only, not yet spent at the mint (a read of one on the card
 * is a hint only, never a confirmation). */
export function unconfirmedPieces(e: PaymentRow): CardPiece[] {
  return (e.owed || []).filter((l) => l.state !== 'kept').flatMap((l) => l.pieces.filter((p) => p.written && !p.spent && !p.confirmed && !p.bad));
}

/** The card's own change written on its word only (not yet seen on it, nor spent at the mint). */
export function unconfirmedChange(e: PaymentRow): CardChangeOwed[] {
  return (e.cardChange || []).filter((c) => c.written && !c.gone && !c.confirmed && !c.bad);
}

/** What went onto the card on its word only, not yet confirmed: its own change and pieces made for it. */
export function unconfirmedAmount(e: PaymentRow): number {
  return unconfirmedChange(e).reduce((n, c) => n + c.amount, 0) + unconfirmedPieces(e).reduce((n, p) => n + p.amount, 0);
}

/** Payments a tap of the card visits: those that owe it something, and those with change or pieces written on its word only. */
export function visitingCard(rows: Row[], key: string): PaymentRow[] {
  return paymentsOf(rows).filter((e) => !!e.card && e.card.key === key && (owedAmount(e) > 0 || unconfirmedPieces(e).length > 0
    || unconfirmedChange(e).length > 0));
}

/**
 * Rows this version does not read, named: a journal kept by an earlier version (pooled payments, payments part way through
 * steps this version does not have, change of kinds or states it does not have). Nothing is migrated: `open` leaves such rows
 * untouched and lists them (`CashuCard.olderRows`). Answers the names found, none for rows it reads.
 */
export function oldRows(rows: unknown[]): string[] {
  const names = new Set<string>();
  for (const raw of rows) {
    const r = (raw || {}) as Record<string, unknown>;
    if (r.kind === 'sale' || r.kind === 'payment' || r.kind === 'delivery' || r.kind === 'card' || r.kind === 'lease') continue;
    names.add(r.pool ? 'a pooled payment' : typeof r.step === 'string' ? 'a payment at step ' + r.step : 'a row of no kind this version knows');
    for (const l of (Array.isArray(r.owed) ? r.owed : []) as Array<Record<string, unknown>>) {
      if (typeof l.kind === 'string') names.add('change of kind ' + l.kind);
      if (typeof l.state === 'string' && !LOT_STATES_READ.includes(l.state)) names.add('change ' + l.state);
    }
  }
  return [...names].sort();
}

/** A row this version leaves alone: kept by an earlier version (`older`, named as `oldRows` names it), or of this version and
 * not readable (`damaged`). Listed by `CashuCard.olderRows` and `CashuCard.damagedRows`; never read as money, never written over. */
export interface SkippedRow { id: string; why: string }

const PAY_STEPS = ['planned', 'sign-asked', 'released', 'unrecovered', 'signed', 'swapped', 'abandoned', 'refused', 'spent-not-restored'];
const DELIVERY_STATES = ['out', 'delivered', 'gone', 'refused', 'void'];

/** What a row is to this version: `ok`, `older` (with what `oldRows` names) or `damaged` (a row of a kind this version writes
 * that does not have the shape it writes: with what is wrong). */
export function rowKind(raw: unknown): { kind: 'ok' } | { kind: 'older' | 'damaged'; why: string } {
  const r = (raw || {}) as Record<string, unknown>;
  const old = oldRows([raw]);
  if (old.length) return { kind: 'older', why: old.join(', ') };
  const str = (k: string) => typeof r[k] === 'string';
  const num = (k: string) => typeof r[k] === 'number' && Number.isFinite(r[k] as number);
  const bad = (why: string) => ({ kind: 'damaged' as const, why });
  if (!str('id')) return bad('no id');
  if (r.kind === 'sale') {
    if (!String(r.id).startsWith('sale:') || !r.sale || typeof r.sale !== 'object' || !num('amount') || !Array.isArray(r.mints)) return bad('a sale without its record');
  } else if (r.kind === 'payment') {
    if (!str('sale') || (r.how !== 'card' && r.how !== 'ecash') || !PAY_STEPS.includes(String(r.step))
        || !(r.state === 'none' || (PAYMENT_STATES as readonly string[]).includes(String(r.state))) || !num('amount') || !str('mint')) return bad('a payment without its sale, way, step, state, amount or mint');
    if (r.owed !== undefined && !Array.isArray(r.owed)) return bad('change owed that is not a list');
  } else if (r.kind === 'delivery') {
    if (!r.delivery || typeof r.delivery !== 'object' || !Array.isArray(r.payments) || !DELIVERY_STATES.includes(String(r.state))) return bad('a delivery without its body, payments or state');
  } else if (r.kind === 'card') {
    if (!str('key') || !num('taps')) return bad('a card count without its key or count');
  } else if (r.kind === 'lease') {
    if (!str('owner') || !num('beat')) return bad('a lease without its owner or heartbeat');
  }
  return { kind: 'ok' };
}

/** The integrator's journal failed (a write, a read or a list threw): not the card's word, not the mint's. Kept apart from
 * `CardError` inside the library; a card's take answers it as `CardError` kind `journal`. */
export class JournalError extends Error {
  constructor(readonly doing: string, cause: unknown) {
    super('The journal could not ' + doing + ': ' + String((cause as Error)?.message || cause));
    this.name = 'JournalError';
  }
}
const guard = async <T>(doing: string, f: () => Promise<T>): Promise<T> => {
  try { return await f(); } catch (e) { throw e instanceof JournalError || (e as { kind?: unknown })?.kind ? e : new JournalError(doing, e); }
};

/** The journal's own order of the two events a sale's close is judged by, stamped by the write that makes them (M4, L3: never
 * the clock, which may be put back): a sale's first write as closed (`closedGen`), a payment's first write as `held`
 * (`heldGen`). Taken in the same step as the write's generation, so two writes are ordered as the journal numbers them. */
function stampOrder(row: Row, gen: number): void {
  if (row.kind === 'sale' && row.closed && row.closedGen === undefined) row.closedGen = gen;
  else if (row.kind === 'payment' && row.state === 'held' && row.heldGen === undefined) row.heldGen = gen;
}

/** What the rows this version does not read say of sales (`ReadableJournal.unreadableSales`). */
export interface UnreadableSales { sales: Set<string>; unnamed: boolean }

const isLease = (r: unknown) => (r as { kind?: unknown; id?: unknown } | null)?.kind === 'lease' || (r as { id?: unknown } | null)?.id === 'lease';

/** The sales unreadable rows name, and whether one that may hold a sale's money names none. A sale's own row, a delivery and a
 * card's count hold no money of a sale by themselves (a delivery's payments are rows of their own). */
function salesNamed(rows: unknown[]): UnreadableSales {
  const out: UnreadableSales = { sales: new Set(), unnamed: false };
  for (const raw of rows) {
    const r = (raw || {}) as Record<string, unknown>;
    if (r.kind === 'sale' || r.kind === 'delivery' || r.kind === 'card') continue;
    if (typeof r.sale === 'string' && r.sale) out.sales.add(r.sale);
    else out.unnamed = true;
  }
  return out;
}

/** A row as it is kept: its own copy, so that a row read and changed is changed in the journal only by a write. */
const copy = <T>(r: T): T => JSON.parse(JSON.stringify(r)) as T;

/** A row's generation: every write this version makes carries the journal's next (`ReadableJournal`). */
const genOf = (r: unknown) => { const g = (r as { gen?: unknown } | null)?.gen; return typeof g === 'number' && Number.isSafeInteger(g) ? g : 0; };

/**
 * The journal as this version reads it: rows it does not read (`rowKind`) are left out of `list` and `read`, and never written
 * over (a write to such an id is refused). Nothing is migrated: such rows stay as they are for the version that wrote them.
 *
 * Two guards of its own (`start`, from `open`):
 * - the generation: every write carries the journal's next generation (`gen`), handed to the integrator's `GenerationStore`
 *   after it; a journal opened with a generation lower than the one stored outside it was rolled back (restored from a backup,
 *   copied from another device) and is refused (`JournalRolledBackError`) unless the caller says to take it;
 * - the lease: the instance opened last holds the journal (`lease` row, its heartbeat refreshed by its writes); an instance whose
 *   lease another took refuses every write and every operation (`JournalInUseError`) before anything is sent, so two instances
 *   over one journal never both act. With `exclusive`, `open` refuses while another instance's lease is live.
 */
export class ReadableJournal implements Journal {
  private gen = 0;
  private owner = '';
  private beat = 0;
  private store: GenerationStore | undefined;
  private now: () => number = () => Date.now();
  private log: (line: string) => void = () => undefined;
  /* One read of the journal for an operation (`snapshot`): while one or more operations hold it, `list` and `read` answer from
   * the rows read at its start, and every write, insert and remove of this instance changes them as it changes the journal
   * (after the journal's own call resolves), so they are the journal as this instance has made it. Rows are copied in and out:
   * a caller that changes a row it read changes nothing here until it writes it. Nothing else writes to a journal while this
   * instance holds its lease (another instance's writes are refused before they are made, and so are this one's once another
   * takes it). */
  private snap: Map<string, Row> | null = null;
  /** the ids the snapshot's read left out (rows this version does not read: `olderRows`, `damagedRows`), the lease aside */
  private snapSkipped = new Set<string>();
  /** what the left-out rows say of sales (`unreadableSales`), as the snapshot's read found them */
  private snapNamed: UnreadableSales = { sales: new Set(), unnamed: false };
  private holders = 0;
  /** every write, insert and remove of this instance, counted: a read for a snapshot that one overlapped is read again */
  private changes = 0;
  constructor(readonly inner: Journal) {}

  /** Run `f` with the journal read once (`snap`): calls that overlap share one read, dropped when the last ends. */
  async snapshot<T>(f: () => Promise<T>): Promise<T> {
    this.holders += 1;
    try {
      while (!this.snap) {
        const at = this.changes;
        const rows = await guard('be read', () => this.inner.list());
        if (this.snap || at !== this.changes) continue;
        const skipped = rows.filter((r) => !isLease(r) && rowKind(r).kind !== 'ok');
        this.snapSkipped = new Set(skipped.map((r) => String((r as unknown as { id?: unknown }).id ?? '')));
        this.snapNamed = salesNamed(skipped);
        this.snap = new Map(rows.filter((r) => rowKind(r).kind === 'ok' && !isLease(r)).map((r) => [r.id, copy(r)]));
      }
      return await f();
    } finally {
      this.holders -= 1;
      if (!this.holders) this.snap = null;
    }
  }
  private kept(row: Row): void { this.changes += 1; if (this.snap) this.snap.set(row.id, copy(row)); }

  /** Whether a row of `id` is kept but does not read to this version (damaged, or an earlier version's): told apart from a row
   * that is not there at all, which `read` answers alike (null). From the snapshot where one is held, else from the journal. */
  async unreadable(id: string): Promise<boolean> {
    if (id === 'lease') return false;
    if (this.snap) return this.snapSkipped.has(id);
    const r = await guard('be read', () => this.inner.read(id));
    return !!r && rowKind(r).kind !== 'ok';
  }

  /**
   * What the rows this version does not read say of sales: the sale ids they name (a row's own `sale` field, where it has a
   * text one, read from the row as kept), and whether any that may hold money for a sale (a payment, or a row of no kind this
   * version knows) names none it can read (`unnamed`). `archive` takes no sale such a row may belong to. From the snapshot
   * where one is held, else from the journal.
   */
  async unreadableSales(): Promise<UnreadableSales> {
    if (this.snap) return this.snapNamed;
    const rows = await guard('be read', () => this.inner.list());
    return salesNamed(rows.filter((r) => !isLease(r) && rowKind(r).kind !== 'ok'));
  }

  /** Take the journal for this instance: the generation checked against the store, the lease taken. */
  async start(o: { generation?: GenerationStore; acceptRollback?: boolean; exclusive?: boolean; now?: () => number; log?: (line: string) => void;
                   owner: string; rolledBack: (journal: number, stored: number) => Error; inUse: (beat: number) => Error }): Promise<void> {
    if (o.now) this.now = o.now;
    if (o.log) this.log = o.log;
    this.store = o.generation;
    const rows = (await guard('be read', () => this.inner.list())) as unknown[];
    let gen = rows.reduce<number>((n, r) => Math.max(n, genOf(r)), 0);
    if (this.store) {
      const stored = await this.store.get();
      if (stored !== null && stored !== undefined) {
        if (!Number.isSafeInteger(stored) || stored < 0) throw o.rolledBack(gen, Number(stored));
        if (stored > gen && !o.acceptRollback) throw o.rolledBack(gen, stored);
        gen = Math.max(gen, stored);
      }
    }
    this.gen = gen;
    const had = (await guard('be read', () => this.inner.read('lease'))) as unknown as LeaseRow | null;
    const t = this.now();
    if (o.exclusive && had && had.kind === 'lease' && had.owner !== o.owner && Math.abs(t - had.beat) < LEASE_MS) throw o.inUse(had.beat);
    this.owner = o.owner;
    await this.putLease(t);
    await this.handOn();
  }

  private async putLease(t: number): Promise<void> {
    const lease: LeaseRow & { gen?: number } = { kind: 'lease', id: 'lease', owner: this.owner, beat: t, at: t, gen: ++this.gen };
    await guard('be written', () => this.inner.write(lease as unknown as Row));
    this.beat = t;
  }

  private async handOn(): Promise<void> {
    if (!this.store) return;
    try { await this.store.set(this.gen); } catch (e) { this.log('the journal’s generation could not be stored outside it: ' + String((e as Error).message || e)); }
  }

  /** Before anything is written or sent: this instance still holds the journal (its lease is its own), the heartbeat kept. */
  async fence(inUse: () => Error): Promise<void> {
    if (!this.owner) return;
    const l = (await guard('be read', () => this.inner.read('lease'))) as unknown as LeaseRow | null;
    if (l && l.kind === 'lease' && l.owner !== this.owner) throw inUse();
    const t = this.now();
    if (!l || t - this.beat >= LEASE_BEAT_MS || t < this.beat) await this.putLease(t);
  }

  /** @internal set by `open`: what a write refused for a lease another took throws */
  inUse: () => Error = () => new Error('This journal is held by another instance.');

  async write(row: Row): Promise<void> {
    await this.fence(this.inUse);
    const there = await guard('be read', () => this.inner.read(row.id));
    if (there && rowKind(there).kind !== 'ok') throw new JournalError('be written', 'it holds a row by this id that this version does not read; it is not written over');
    const gen = ++this.gen;
    (row as Row & { gen?: number }).gen = gen;
    stampOrder(row, gen);
    await guard('be written', () => this.inner.write(row));
    this.kept(row);
    await this.handOn();
  }
  /** Put-if-absent: the inner journal's own `insert` where it has one (atomic), else a read then a write (not atomic: two
   * instances may both write; the lease is then the only guard). */
  async insert(row: Row): Promise<boolean> {
    await this.fence(this.inUse);
    const gen = ++this.gen;
    (row as Row & { gen?: number }).gen = gen;
    stampOrder(row, gen);
    let wrote: boolean;
    if (this.inner.insert) { const ins = this.inner.insert.bind(this.inner); wrote = await guard('be written', () => ins(row)); }
    else { wrote = !(await guard('be read', () => this.inner.read(row.id))); if (wrote) await guard('be written', () => this.inner.write(row)); }
    if (wrote) { this.kept(row); await this.handOn(); }
    return wrote;
  }
  get canRemove(): boolean { return typeof this.inner.remove === 'function'; }
  async remove(id: string): Promise<void> {
    // the lease is never removed: it carries the journal's highest generation (`seal`)
    if (id === 'lease') throw new JournalError('remove a row', 'the lease is never removed');
    await this.fence(this.inUse);
    const rm = this.inner.remove ? this.inner.remove.bind(this.inner) : null;
    if (!rm) throw new JournalError('remove a row', 'it has no remove');
    await guard('remove a row', () => rm(id));
    this.changes += 1;
    if (this.snap) this.snap.delete(id);
  }
  /**
   * The lease written again, with the journal's next generation, handed to the `GenerationStore`: a row never removed and never
   * listed then carries a generation above every one handed out before. `archive` calls it before its first remove and after
   * its last, so a remove never leaves the journal's highest generation below one the store may hold (`start` would read that
   * as a rollback).
   */
  async seal(): Promise<void> {
    await this.fence(this.inUse);
    await this.putLease(this.now());
    await this.handOn();
  }
  async read(id: string): Promise<Row | null> {
    if (id === 'lease') return null;
    if (this.snap) { const r = this.snap.get(id); return r ? copy(r) : null; }
    const r = await guard('be read', () => this.inner.read(id));
    return r && rowKind(r).kind === 'ok' && (r as { kind: string }).kind !== 'lease' ? r : null;
  }
  async list(): Promise<Row[]> {
    if (this.snap) return Array.from(this.snap.values(), copy);
    return (await guard('be read', () => this.inner.list())).filter((r) => rowKind(r).kind === 'ok' && (r as { kind: string }).kind !== 'lease');
  }
  /** the rows left out, by what they are */
  async skipped(kind: 'older' | 'damaged'): Promise<SkippedRow[]> {
    const out: SkippedRow[] = [];
    for (const r of await this.inner.list()) {
      const k = rowKind(r);
      if (k.kind === kind) out.push({ id: String((r as unknown as Record<string, unknown>).id ?? ''), why: k.why });
    }
    return out;
  }
}

/** Change signatures as the mint gave them, kept for the card (also the type the swap answers in). */
export type { BlindSignatureJson };
