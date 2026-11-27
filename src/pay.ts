/* The receiver kit: one `CashuCard` over a journal and a payout.
 *
 * A payment has two halves. The take happens in the tap: a card's pieces (`sale.card`) or a phone's ecash
 * (`sale.ecash`) are swapped at their mint into the receiver's own fresh ecash, any change made in the same swap and
 * locked to the payer. The payout happens after, in `settle`: held ecash goes to the payout, which places it. The library
 * pays no invoice itself.
 *
 * The card's flow (card software 3.x):
 *
 *   tap 1: read, every piece made whole, its date's keys (SPEND_ALL_BEGIN's t) and the mint's proof kept with it →
 *   the card's mint: keysets, keys, NUT-12 and NUT-09 → each piece's proof checked (only a checked piece is counted or paid
 *   with) → the price in the card's unit, the input fee, and how nothing is left over (LEFTOVER.md: exact pieces, else the
 *   card's own change, else a leftover written back under the PIN, which the payer may decline) → the confirmation (and the
 *   PIN, if the card or the leftover wants it) →
 *   tap 2: read again, the same proven pieces chosen, the PIN, set out the swap (the receiver's outputs, a leftover locked to
 *   the card's keys of the date, the card's own change) → sign (the card sets any wait) → swap → the receiver's pieces checked
 *   (DLEQ) → the card's change written back (its key shown, LOAD_CHANGE) and a leftover under the PIN → let go → PAID.
 *
 * Every step is written to the journal before the next is taken. */
import { currentOfflineKit, checkOfflineCapacity, offlineInputFingerprint, type OfflineKit } from './offline.js';
import { getEncodedToken, hashToCurve } from '@cashu/cashu-ts';
import { fullId, allDigest, keyPath, shortId, cardSecret, CARD_OPENINGS, CHANGE_OUTPUTS_MOST, CHANGE_PIECES_MOST, type Opening, type Slot } from './apdu.js';
import { hexOf, randomBytes } from './bytes.js';
import { cardOutput, changeWorth, confirmPieces, drawerCut, freshOutput, giveBack, yOfPiece, keptLot, lockedLot, ownProofs, pieceOf, readSig, unblind, PIECES_PER_TAP, type GiveBackResult } from './change.js';
import { CardSession, changeKeyset, checkDleqs, needsPin, nonceOf, pieceUnit, signatureGood, type CardRead, type DateKeys, type ProvenPiece, type Unit } from './card.js';
import type { ClockSource } from './clock.js';
import { lateEcash, LATE_WHY, mintReachable, readRefusal, restoreOutputs, reproveEcash, takeEcash, sendSwap, withDleqs, WHY, type Answer, type EcashContext } from './ecash.js';
import { CardError, JournalInUseError, JournalRolledBackError } from './errors.js';
import { invoiceMsat, buildOffer, writeRequest, OfferError } from './payload.js';
import {
  ReadableJournal, JournalError, type GenerationStore, owedAmount, owingCard, visitingCard, unconfirmedPieces, unconfirmedChange, unconfirmedAmount, paymentsOf, deliveriesOf, CHANGE_PROOF_ASKS,
  type CardRow, type DeliveryRow, type Journal, type SkippedRow, type OutputSecret, type PaymentRow, type PaymentState, type PlanJson, type Row, type SaleRecord, type SaleRow,
} from './journal.js';
import { KeysetMismatchError, MintClient, MintHttpError, MintUnreachableError, inputFee, type HttpFetch, type KeysetInfo, type KeysetKeys, type ProofJson, type BlindSignatureJson } from './mint.js';
import { binary, choosePieces, ONLINE_MARGIN, type Usable } from './pick.js';
import { chooseChange, PPK_MOST, type ChangeChoice } from './choose.js';
import { splitsProblem, type Accepts, type Delivered, type Payout } from './payout.js';
import { stageWords, type Stage, type StageInfo, type StageWords } from './stages.js';
import type { CardTransport } from './transport.js';

/* ---- what the integrator gives and gets ---- */

export interface Config {
  journal: Journal;
  payout: Payout;
  /** the HTTP fetch for mints (`globalThis.fetch` unless given): the integrator chooses the route (clearnet, Tor) */
  http?: HttpFetch;
  /** where a card's clock comes from (block headers), for cards that keep one */
  clock?: ClockSource | null;
  /** a log line (never a secret, a key, a nonce or the PIN) */
  log?: (line: string) => void;
  /** the phone's clock, ms (tests) */
  now?: () => number;
  /** the most change outputs a card is asked to make itself (each about two thirds of a signature's work). Default 8, the card's openings */
  maxCardChange?: number;
  /** LEFTOVER.md's last resort: where neither exact pieces nor the card's own change can pay, ask the holder for the card's PIN
   * so that what is left over is written back to the card in the same tap (the payer may decline: nothing is then taken).
   * Default true; false refuses such a payment before anything is asked of the card. */
  leftoverByPin?: boolean;
  /** take a card whose mint is an .onion: only when `http` can reach one */
  allowOnion?: boolean;
  /** an extra payment (its sale paid another way or withdrawn) is the payer's: `settle` makes it back into pieces locked to the
   * payer's card (one swap at its mint, its input fee the payer's), written to the card at its next tap with the PIN, where the
   * card keeps a paid list and was not locked. Default true; false leaves it held for `export` by its payment id. */
  returnExtras?: boolean;
  /** where the journal's generation is kept outside the journal (`GenerationStore`): given, `open` refuses a journal rolled back
   * (restored from a backup, copied from another device) with `JournalRolledBackError`. Without it nothing can tell. */
  generationStore?: GenerationStore;
  /** take a journal whose generation is lower than the stored one anyway (the owner's call, knowing what was done since the
   * backup is unknown to it); the stored generation is carried on. Default false. */
  acceptRollback?: boolean;
  /** refuse to open while another instance's lease on the journal is live (written less than `LEASE_MS` ago): for a desktop
   * app that may run twice. Default false: the instance opened last takes the journal, and the earlier one refuses everything
   * from then on (`JournalInUseError`). */
  exclusive?: boolean;
}

/** The confirmation between the taps: THE CARD PAYS `total` (the price and the mint's input fee on the card's pieces). */
export interface CardConfirmation {
  price: number;
  unit: Unit;
  /** the mint's input fee on the card's pieces: the holder's to pay */
  inputFees: number;
  /** THE CARD PAYS: the price, the mint's input fee on the card's pieces, and what is kept (`kept`, named on its own too) */
  total: number;
  /** what the card holds in this unit in pieces whose mint proof this reader checked (only those are counted) */
  balance: number;
  /** what the card lists in this unit that could not be checked (no proof kept, or one that does not hold): not counted, never paid with */
  unchecked: number;
  /** THE CARD'S MINT */
  mint: string;
  /** the card will want its PIN for this */
  pinNeeded: boolean;
  /** why: the payment is over the card's no-PIN allowance, or what is left over is to be written back to the card (the last
   * resort of LEFTOVER.md: declining it takes nothing) */
  pinFor: 'allowance' | 'leftover' | null;
  /** how the overpay goes back: none (exact pieces), the card's own change (no PIN), or a leftover written under the PIN */
  change: 'none' | 'card-change' | 'leftover';
  /** what goes back to the card: `cardChange` and `leftover` together */
  changeAmount: number;
  /** what the card makes as its own change (no PIN) */
  cardChange: number;
  /** what is written back under the PIN (the PIN is then asked for it; declining takes nothing) */
  leftover: number;
  /** what is too small to be worth its fee to spend again and stays with the payment (the receiver's): part of `total`, told
   * here, never silently */
  kept: number;
  version: string;
  design: string;
}

export interface CardListener {
  /** Explicit per-sale opt-in. Only verified keys from a previously prepared mint kit may be used. */
  offline?: (mint: string) => Promise<OfflineKit | null>;
  /** Locally redeemed inputs from an external archive. Apps that move payments out of the journal
   * supply this lookup for offline sales. Its arguments are SHA-256 fingerprints, never bearer secrets. */
  archivedOfflineInputs?: (mint: string, candidates: readonly string[]) => Promise<readonly string[]>;
  /** show THE CARD PAYS and the PIN pad if `pinNeeded`; `pay` false gives up with nothing signed */
  confirm: (c: CardConfirmation) => Promise<{ pay: boolean; pin?: string }>;
  onStage?: (stage: Stage, words: StageWords, info: StageInfo) => void;
  /** asked when the card refuses for want of its PIN, or the PIN was wrong, or a leftover needs it; null gives up with nothing
   * signed. `tries` is the tries left on a card with an owner, null on a card with none (its PIN never blocks; it makes the
   * holder wait instead) */
  askPin?: (why: { wrong: boolean; tries: number | null; why?: 'allowance' | 'leftover' | 'recover' }) => Promise<string | null>;
  /** a card that holds both units: which pays (ask the holder every time) */
  chooseUnit?: (balance: { sat: number; usd: number }) => Promise<Unit>;
  /** the caller's stop: once aborted, no further command is sent to the card (a card stopped after SIGN was sent is kept as
   * `interrupted`, finished at its next tap) */
  signal?: AbortSignal;
  /** the caller's overall deadline (ms since the epoch, Date.now()'s clock): past it, no further command is sent, as for
   * `signal`. The library adds no wait of its own either way. */
  deadline?: number;
}

/** What a tap that gives back to a card is told and asks: the PIN must be askable (`askPin`), `signal` and `deadline` as on
 * `CardListener`. */
export type GiveBackListener = Pick<CardListener, 'onStage' | 'signal' | 'deadline'> & Required<Pick<CardListener, 'askPin'>>;

/** A payment as the integrator shows it (API.md section 8). */
export interface Payment {
  /** Signed offline; state and mint settlement still determine what the merchant owns. */
  offline?: true;
  /** the sale's id */
  id: string;
  state: PaymentState;
  /** what it waits for (`under-least`, `later`, a refusal's code), or why it is gone */
  why?: string;
  mint: string;
  unit: Unit;
  /** the price */
  amount: number;
  /** the mint's input fee on the payer's pieces, paid by the payer */
  fee: number;
  cardKey?: string;
  /** what is still owed to the card (its own change and change made for it, not written yet) */
  owedToCard: number;
  /** what went back onto the card */
  givenBack: number;
  /** of `givenBack`, what went on on the card's word only (a 9000 or "on the card already"): the card's own change not yet
   * seen on the card at a later tap nor spent at the mint; a piece made for the card not yet spent at the mint (a read of it on
   * the card is a hint only, so a genuine leftover stays here until the card spends it) */
  unconfirmed: number;
  /** change worth no more than its fees, kept by the payment */
  kept: number;
  /** change owed to the card and unproved: the mint's proof of it missing or not holding, so not written yet (asked again by
   * B_ at each settle); part of `owedToCard` */
  stuck: number;
  /** of `stuck`, what is no longer asked (`CHANGE_PROOF_ASKS` times with no proof that holds): still owed, never written by
   * this library */
  unproved: number;
  /** the payment's own id in the journal (`pay:` and hex): what `export` and the claims list name */
  paymentId: string;
  /** a card payment lost by the protocol (state `lost`, why `card-burned-unswappable`): what the card burned and nobody can
   * take */
  lost?: number;
  /** a phone's change token (locked to its key), for showing as a code when it was not handed over */
  change?: string;
  /** a claim's signature had back after its sale was paid another way (`paid-twice`) or withdrawn (`late`): held for the
   * payer, never paid out by `settle` (`export` takes it out) */
  extra?: 'paid-twice' | 'late';
  delivery?: { id: string; ref?: string };
  /** the card's time in the taps of this payment: `workMs` its work, `waitMs` the wait it set for a payment over its limit
   * ("not yet" answers, `waits` of them), apart. The library adds no wait of its own. */
  timing?: { workMs: number; waitMs: number; waits: number };
  at: number;
}

/** Sale ids: 1 to 64 of A-Z a-z 0-9 . _ : - */
export const SALE_ID = /^[A-Za-z0-9._:-]{1,64}$/;
/** The engine's limit on a memo. */
export const MEMO_MOST = 140;
/** How long a payout's word on what it accepts is kept. */
export const ACCEPTS_MS = 10 * 60 * 1000;
/** How soon an answer with a mint of no units (the engine has not yet fetched that mint's keysets) is asked again: not
 * sooner, so an engine that stays that way is not hammered. */
export const ACCEPTS_RETRY_MS = 5 * 1000;
/** How long a mint's answer at `receive` lets the offer carry a request. */
/** The most pieces one delivery may hold (the engine takes 300 in one deposit). */
export const DELIVERY_PIECES = 250;

const norm = (u: string) => String(u || '').replace(/\/+$/, '');
const sumOf = (list: Array<{ amount: number }>) => list.reduce((n, p) => n + p.amount, 0);
const hostOf = (url: string) => { try { return new URL(url).hostname; } catch { return String(url); } };
const unitWord = (u: Unit) => (u === 'usd' ? 'cents' : 'sats');
const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** A delivery's id: `fx-` and 26 base32 letters, random. */
export function deliveryId(): string {
  const b = randomBytes(17);
  let bits = 0, acc = 0, out = '';
  for (const x of b) { acc = (acc << 8) | x; bits += 8; while (bits >= 5 && out.length < 26) { bits -= 5; out += BASE32[(acc >> bits) & 31]; } acc &= (1 << bits) - 1; }
  return 'fx-' + out;
}

/** Open the kit over a journal and a payout. Rows of an earlier version, and rows of this version that do not read, are left
 * untouched, never read as money and never written over: `olderRows` and `damagedRows` list them (card-rust does the same). */
export async function open(config: Config): Promise<CashuCard> {
  const journal = new ReadableJournal(config.journal instanceof ReadableJournal ? config.journal.inner : config.journal);
  journal.inUse = () => new JournalInUseError(false);
  await journal.start({ generation: config.generationStore, acceptRollback: config.acceptRollback, exclusive: config.exclusive,
    now: config.now, log: config.log ? (l) => config.log!('[card] ' + l) : undefined, owner: hexOf(randomBytes(16)),
    rolledBack: (j, st) => new JournalRolledBackError(j, st), inUse: () => new JournalInUseError(true) });
  return new CashuCard(Object.assign({}, config, { journal }));
}

export class CashuCard {
  /** @internal */ readonly c: Config;
  private acceptsAt = 0;
  private acceptsWord: Accepts | null = null;
  /** whether every accepted mint of the kept answer had units */
  private acceptsFull = true;
  private cardBusy = false;
  private settling = false;
  /** @internal sales being paid now, and payment rows a take is still working on */
  readonly holding = new Set<string>();
  /** @internal the sales an archive running now holds (among `holding`): a take of one is told `sale-busy` */
  readonly archiving = new Set<string>();
  /** @internal sales a card's take is running on now */
  readonly cardOn = new Set<string>();
  readonly working = new Set<string>();
  private clients = new Map<string, MintClient>();

  /** @internal */
  constructor(config: Config) { this.c = config; }

  /** @internal */ now(): number { return this.c.now ? this.c.now() : Date.now(); }
  /** @internal Before an operation: this instance still holds the journal (`JournalInUseError` if another opened it since). */
  async fence(): Promise<void> { await (this.c.journal as ReadableJournal).fence(() => new JournalInUseError(false)); }
  /** @internal */ log(line: string): void { if (this.c.log) this.c.log('[card] ' + line); }
  /** @internal */ mint(url: string): MintClient {
    const k = norm(url);
    let m = this.clients.get(k);
    if (!m) { m = new MintClient(k, { fetch: this.c.http }); this.clients.set(k, m); }
    return m;
  }
  /** @internal */ ecashContext(): EcashContext {
    return {
      journal: this.c.journal, now: () => this.now(), log: (l) => this.log(l),
      mint: (url, ms) => new MintClient(norm(url), { fetch: this.c.http, timeoutMs: ms }),
      least: (u) => (this.acceptsWord && this.acceptsWord.least[u]) || 0,
      overMost: (mint, unit, amount, pieces) => this.overMost(mint, unit, amount, pieces),
      working: this.working, allowOnion: !!this.c.allowOnion,
    };
  }

  /** @internal Whether a payment under the least, one that would wait for it, would take what waits past the payout's
   * most (twice its least unless set), or past `DELIVERY_PIECES` pieces. A payment at or over the least goes as it is. */
  async overMost(mint: string, unit: Unit, amount: number, pieces: number): Promise<boolean> {
    const a = this.acceptsWord;
    const least = (a && a.least[unit]) || 0;
    if (amount >= least) return false;
    const most = (a && a.most[unit]) ?? 2 * least;
    const waiting = paymentsOf(await this.c.journal.list()).filter((p) => p.state === 'held' && !p.delivery && norm(p.mint) === norm(mint) && p.unit === unit);
    return (most > 0 && sumOf(waiting) + amount > most) || waiting.reduce((n, p) => n + (p.proofs || []).length, 0) + pieces > DELIVERY_PIECES;
  }

  /** What the payout accepts, asked at most every ten minutes (an answer with a mint of no units: every 5 seconds); null
   * when it does not answer. */
  /** @internal */ async accepts(): Promise<Accepts | null> {
    if (this.acceptsWord && this.now() - this.acceptsAt < (this.acceptsFull ? ACCEPTS_MS : ACCEPTS_RETRY_MS)) return this.acceptsWord;
    try {
      const a = await this.c.payout.accepts();
      this.acceptsWord = { mints: a.mints.map(norm), units: Object.fromEntries(Object.entries(a.units).map(([m, u]) => [norm(m), u])),
                           least: a.least || {}, most: a.most || {}, refused: a.refused, to: a.to,
                           kinds: a.kinds, lightningMin: a.lightningMin };
      this.acceptsAt = this.now();
      this.acceptsFull = this.acceptsWord.mints.every((m) => (this.acceptsWord!.units[m] || []).length > 0);
      return this.acceptsWord;
    } catch (e) {
      this.log('the payout did not say what it accepts: ' + String((e as Error).message || e));
      return this.acceptsAt && this.now() - this.acceptsAt < ACCEPTS_MS ? this.acceptsWord : null;
    }
  }

  /**
   * Open a sale. Refuses a sale id this journal still keeps a row of (an id `archive` took out is not known any more: an app
   * must never use a sale id twice), a memo over 140 characters (UTF-16 code units, as the engine counts),
   * splits the engine's deposit would refuse (`splitsProblem`), splits that do not add up to
   * a single price, and (with an engine payout that cannot place the money) the sale itself. Asks the payout what it
   * accepts and those mints for their keysets: the mints that answer, and give DLEQ proofs, are the ones its request
   * names. With no payout answer, or no mint, the sale is for Lightning only.
   */
  async receive(sale: SaleRecord, opts?: { offline: true }): Promise<Sale> {
    const s = Object.assign({}, sale);
    const no = (why: string) => new CardError('bad-sale', why + ' Nothing was opened.');
    if (!SALE_ID.test(String(s.id || ''))) throw no('A sale’s id is 1 to 64 of A-Z a-z 0-9 . _ : -.');
    for (const k of ['sats', 'cents'] as const) {
      if (s[k] !== undefined && !(Number.isSafeInteger(s[k]) && s[k]! > 0)) throw no('A price is a whole number over 0.');
    }
    if (s.sats === undefined && s.cents === undefined) throw no('A sale needs a price in sats or in cents.');
    // counted as the engine counts it: UTF-16 code units, so a character outside the basic plane is two
    if (s.memo !== undefined && String(s.memo).length > MEMO_MOST) throw no('A memo is at most ' + MEMO_MOST + ' characters.');
    if (s.invoice !== undefined) {
      let msat: bigint;
      try { msat = invoiceMsat(s.invoice); } catch (e) { throw no('The invoice cannot be read: ' + (e as Error).message); }
      if (s.sats !== undefined && msat !== BigInt(s.sats) * 1000n) throw no('The invoice is not for the price.');
    }
    if (s.splits !== undefined) {
      if ((s.sats === undefined) === (s.cents === undefined)) throw no('A sale with splits names one price only.');
      const price = (s.sats ?? s.cents)!;
      if (!Array.isArray(s.splits) || !s.splits.length || s.splits.some((x) => !x || typeof x.to !== 'string' || !(Number.isSafeInteger(x.amount) && x.amount > 0))
          || sumOf(s.splits) !== price) throw no('The splits must add up to the price.');
      if (this.c.payout.kind === 'wallet') throw no('A wallet’s own payout takes no splits.');
    }
    await this.fence();
    if (await this.c.journal.read('sale:' + s.id)) throw new CardError('same-sale', 'That sale id has been used already. Nothing was opened.');
    const unit: Unit = s.sats !== undefined ? 'sat' : 'usd';
    const amount = (s.sats ?? s.cents)!;
    const accepts = await this.accepts();
    if (accepts && accepts.refused) throw new CardError('payout-cannot-place', accepts.refused + ' Nothing was opened.');
    const problem = s.splits ? splitsProblem(s.splits, accepts) : null;
    if (problem) throw no(problem);
    const mints: string[] = [];
    if (opts?.offline) {
      if (this.c.payout.kind !== 'wallet' || unit !== 'sat' || !accepts?.mints.length || s.invoice || s.splits || s.cents !== undefined)
        throw no('Offline payment needs a local merchant wallet, an accepted mint and a price in sats.');
      checkOfflineCapacity(await this.c.journal.list(), amount);
    } else if (accepts) {
      // only a mint reached over https (or an allowed .onion) is asked, and so offered
      const asked = accepts.mints.filter((m) => (accepts.units[m] || []).includes(unit) && mintReachable(m, !!this.c.allowOnion));
      const said = await Promise.all(asked.map(async (m) => {
        try {
          const c = this.mint(m);
          const [info, keysets] = await Promise.all([c.info(), c.keysets(true)]);
          const nut12 = !!(info.nuts && (info.nuts['12'] as { supported?: boolean } | undefined)?.supported);
          return nut12 && keysets.some((k) => k.unit === unit && k.active) ? m : '';
        } catch { return ''; }
      }));
      mints.push(...said.filter(Boolean));
    }
    const row: SaleRow = { kind: 'sale', id: 'sale:' + s.id, sale: s, request: hexOf(randomBytes(8)), unit, amount, mints,
                           at: this.now(), ...(opts?.offline ? { offline: true as const } : {}) };
    if (!opts?.offline && !s.invoice && !mints.length) throw new CardError('nothing-to-offer', 'No mint answered and no invoice was given: there is nothing to offer. Nothing was opened.');
    // put-if-absent: two instances over one journal never both open one sale (atomic where the journal gives `insert`)
    if (!(await (this.c.journal as ReadableJournal).insert(row))) throw new CardError('same-sale', 'That sale id has been used already. Nothing was opened.');
    return new Sale(this, row);
  }

  /**
   * The handle of a sale opened before (by this instance or an earlier one over this journal, after a restart say): to close
   * it, show its offer again, or take a card or a phone's ecash for it, as the handle `receive` gave. `sale-busy` while an
   * archive running now holds it, `sale-archived` once it is marked archived; `empty` for an id never opened here, or one whose
   * sale's row `archive` took out (nothing of it is kept to tell the two apart). Nothing is written. As card-rust's `sale(id)`.
   */
  async sale(id: string): Promise<Sale> {
    await this.fence();
    if (this.archiving.has(String(id))) throw saleBusy();
    const row = SALE_ID.test(String(id || '')) ? ((await this.c.journal.read('sale:' + id)) as SaleRow | null) : null;
    if (row && row.archived) throw saleArchived();
    if (!row && SALE_ID.test(String(id || '')) && await (this.c.journal as ReadableJournal).unreadable('sale:' + id)) throw saleUnreadableError();
    // a sale whose row archive took out is not known here any more: told as one never opened
    if (!row || row.kind !== 'sale') throw new CardError('empty', 'No sale of that id is kept here: never opened, or archived and its records handed out.', { id });
    return new Sale(this, row);
  }

  /**
   * Finish what a crash or a lost answer left, and deliver what is held. Swaps whose answer was lost are restored by their
   * outputs, else sent again the same; held payments go to the payout (one delivery for those under the least, once they
   * reach it), and every open delivery is asked again with the same id. Answers the payments whose state changed. One at
   * a time: a second call while one runs is refused `busy`.
   */
  async settle(): Promise<Payment[]> {
    if (this.settling) throw new CardError('busy', 'A settle is already running.');
    // set in the same turn as its check: a second call started before the fence answers is refused, not run beside this one
    this.settling = true;
    try {
      await this.fence();
      // one read of the journal for the whole settle: every pass works from it, kept as this instance writes (`snapshot`)
      return await (this.c.journal as ReadableJournal).snapshot(() => this.settleNow());
    } catch (e) {
      throw typedError(e, false, true);
    } finally {
      this.settling = false;
    }
  }

  private async settleNow(): Promise<Payment[]> {
    {
      const started = this.now();
      const before = new Map(paymentsOf(await this.c.journal.list()).map((p) => [p.id, p.state + '|' + (p.why || '') + '|' + (p.ref || '')]));
      await this.finishTakes();
      try { await checkClaims(this); } catch (err) { this.log('the mint could not be asked about open claims now: ' + String((err as Error).message || err)); }
      await this.recheckLosses(started);
      await this.sweepExtras();
      if (this.c.returnExtras !== false) {
        for (const e of paymentsOf(await this.c.journal.list())) {
          if (!(e.how === 'card' && !!e.extra && (e.state === 'held' || e.state === 'returning')) || this.working.has(e.id)) continue;
          try { await returnExtra(this, e); } catch (err) { this.log('an extra payment could not be made back for its card now: ' + String((err as Error).message || err)); }
        }
      }
      try { await this.confirmByMint(); } catch { /* the mint not reached: asked at the next settle */ }
      await this.deliverHeld();
      const after = paymentsOf(await this.c.journal.list());
      // what changed, and every held payment that waits for its delivery (a delivery not answered or refused, the least)
      const waits = (p: PaymentRow) => p.state === 'held' && !p.extra && !!p.why;
      return after.filter((p) => p.state !== 'none' && (before.get(p.id) !== p.state + '|' + (p.why || '') + '|' + (p.ref || '') || waits(p))).map(paymentOf);
    }
  }

  private async finishTakes(): Promise<void> {
    const cx = this.ecashContext();
    for (const e of paymentsOf(await this.c.journal.list())) {
      if (this.working.has(e.id)) continue;
      try {
        if (e.step === 'planned') {
          e.step = 'abandoned'; e.state = 'none'; e.why = 'set out and never signed';
          await this.c.journal.write(e);
        } else if (e.step === 'signed' && e.how === 'card') {
          if (!retryDue(e.retry, this.now())) continue;
          const mint = this.mint(e.mint);
          await markExtra(e, this.c.journal);
          await cardSwap(e, mint, await mint.keys(e.plan!.keyset), this, (l) => this.log(l), false);
          await markExtra(e, this.c.journal);
        } else if (e.step === 'swapped' && e.state === 'taking' && e.how === 'card' && e.why === 'bad-signature' && e.plan) {
          const mint = this.mint(e.mint);
          await recheckOwn(e, mint, await mint.keys(e.plan.keyset), this);
        } else if (e.step === 'swapped' && e.state === 'taking' && e.how === 'ecash' && e.why === 'bad-signature') {
          await reproveEcash(cx, e);
        } else if (e.step === 'signed' && e.how === 'ecash') {
          // a sale closed while its phone's swap had no answer: never sent again (the payer may have paid another way)
          const sale = (await this.c.journal.read('sale:' + e.sale)) as SaleRow | null;
          // a sale with no row was archived: over, as one withdrawn (`closedOf`)
          const closed = closedOf(sale, !sale && await saleUnreadable(this.c.journal, e.sale));
          if (closed) await lateEcash(cx, e, closed);
          else await sendSwap(cx, e, 20000, false);
        }
        // change owed to a card whose mint proof is missing or failed: asked again by B_, bounded
        if (e.how === 'card' && e.plan && unprovedOf(e, 0) > unprovedOf(e, CHANGE_PROOF_ASKS)) await reproveChange(e, this.mint(e.mint), this.c.journal);
      } catch (err) {
        this.log('a payment could not be finished now: ' + String((err as Error).message || err));
      }
    }
  }

  /** `settle`'s part for the losses the mint's word left (`spent-not-restored`, `card-burned-unswappable`): never final, each
   * asked of the mint again when due (`recheckDue`: every settle at first, then hourly, at most daily), for as long as the journal
   * lives (`recheckLoss`), at most once a settle (one that became such a loss in this settle waits for the next). A card row an
   * earlier version closed as `spent-elsewhere` is such a loss too. */
  private async recheckLosses(started: number): Promise<void> {
    const j = this.c.journal;
    for (const e of paymentsOf(await j.list())) {
      if (e.how !== 'card' || !e.plan || this.working.has(e.id)) continue;
      if (e.state === 'lost' && e.why === SPENT_ELSEWHERE) {
        e.prior = e.signature ? 'signed' : 'released';
        e.step = 'spent-not-restored'; e.state = 'spent-not-restored'; e.why = SPENT_NOT_RESTORED;
        await j.write(e);
      }
      const burned = e.state === 'lost' && e.why === LOSS_UNSWAPPABLE;
      if (!burned && e.step !== 'spent-not-restored') continue;
      if ((e.recheck && e.recheck.last >= started) || !recheckDue(e.recheck, this.now())) continue;
      e.recheck = { n: (e.recheck ? e.recheck.n : 0) + 1, last: this.now() };
      await j.write(e);
      try { await recheckLoss(this, e, burned); } catch (err) {
        this.log('a payment the mint left unpaid could not be asked again now: ' + String((err as Error).message || err));
      }
    }
  }

  /** A held payment whose sale another payment already holds (held, delivered, exported, or kept unproved) is the payer's:
   * marked `extra` here, whatever came between (a crash between a swap and its mark). The one marked is the one had back from a
   * claim; where neither or both were, the later. One in a delivery already is never marked. */
  private async sweepExtras(): Promise<void> {
    const j = this.c.journal;
    const rows = await j.list();
    const holds = (p: PaymentRow) => p.state === 'held' || p.state === 'delivered' || p.state === 'exported' || (p.state === 'taking' && p.why === 'bad-signature');
    const bySale = new Map<string, PaymentRow[]>();
    for (const p of paymentsOf(rows)) if (!p.extra && holds(p)) bySale.set(p.sale, (bySale.get(p.sale) || []).concat([p]));
    for (const [saleId, ps] of bySale) {
      if (ps.length < 2) continue;
      const movable = (p: PaymentRow) => p.state === 'held' && !p.delivery;
      const fixed = ps.filter((p) => !movable(p));
      // the first held in the journal's own order (`heldGen`); a row of before the stamp by its time
      const order = (a: PaymentRow, b: PaymentRow) => (a.heldGen !== undefined && b.heldGen !== undefined ? a.heldGen - b.heldGen : a.at - b.at);
      const keep = fixed.length ? null : ps.slice().sort((a, b) => Number(!!a.recovered) - Number(!!b.recovered) || order(a, b))[0];
      const sale = rows.find((r) => r.id === 'sale:' + saleId) as SaleRow | undefined;
      const unreadable = !sale && await saleUnreadable(j, saleId);
      for (const p of ps) {
        if (p === keep || !movable(p)) continue;
        p.extra = closedOf(sale, unreadable) === 'withdrawn' ? EXTRA_LATE : EXTRA_PAID_TWICE;
        await j.write(p);
      }
    }
    /* a phone's or a card's payment held only after its sale was closed (its take was still waiting on the mint when `close`
     * came, or a crash came between a card's swap and its mark): the payer's, as a late swap's is (`lateEcash`), never paid out. "After" is the journal's own order (M4, L3): the write that
     * closed the sale and the one that first held the payment, by their generations; never the clock, which may be put back.
     * The take marks it at its own write where it sees the close (`landed`); this is for a close written between. */
    for (const p of paymentsOf(rows)) {
      if ((p.how !== 'ecash' && p.how !== 'card') || p.extra || p.state !== 'held' || p.delivery || this.working.has(p.id)) continue;
      const sale = rows.find((r) => r.id === 'sale:' + p.sale) as SaleRow | undefined;
      // a payment held for a sale whose row is gone (archived as the payment was taken) is the payer's: never paid out
      if (sale && (!sale.closed || sale.closedGen === undefined || p.heldGen === undefined || p.heldGen < sale.closedGen)) continue;
      // a sale row kept but unreadable is not one archive took out: the payment stays held (told at delivery)
      if (!sale && await saleUnreadable(j, p.sale)) continue;
      p.extra = closedOf(sale) === 'withdrawn' ? EXTRA_LATE : EXTRA_PAID_TWICE;
      if (p.how === 'ecash') p.why = LATE_WHY;
      await j.write(p);
    }
  }

  /** `settle`'s part for what went onto a card on its word only: the mint asked (NUT-07) whether each piece made for the card,
   * and each piece of its own change whose nonce it answered, is spent. Spent, the card had it: confirmed. Unspent says nothing
   * here (the card may hold it unspent); the card's next tap looks, and for a piece made for the card a read there is a hint
   * only: this, and the same ask in a tap, are what confirm it. */
  private async confirmByMint(): Promise<void> {
    const j = this.c.journal;
    for (const e of paymentsOf(await j.list())) {
      if (!e.card || !e.card.dateKey) continue;
      const pieces = unconfirmedPieces(e);
      const change = unconfirmedChange(e).filter((c) => !!c.nonce);
      if (!pieces.length && !change.length) continue;
      const card = e.card;
      const yOf = (secret: string) => hashToCurve(new TextEncoder().encode(secret)).toHex(true);
      const ys = pieces.map((p) => yOfPiece(p, e)).concat(change.map((c) => yOf(cardSecretOf(c.nonce!, card))));
      const states = await this.mint(e.mint).checkState(ys);
      const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
      let moved = false;
      pieces.forEach((p, k) => { if (by.get(ys[k]) === 'SPENT') { p.confirmed = true; moved = true; } });
      change.forEach((c, k) => { if (by.get(ys[pieces.length + k]) === 'SPENT') { c.confirmed = true; moved = true; } });
      if (moved) await j.write(e);
    }
  }

  private async deliverHeld(): Promise<void> {
    const j = this.c.journal;
    const accepts = await this.accepts();
    let rows = await j.list();
    // held payments in no delivery yet (a delivery's own list is the truth: its row is written first)
    const carried = new Set(deliveriesOf(rows).filter((d) => d.state !== 'void').flatMap((d) => d.payments));
    // a payment held for the payer (`extra`) is never paid out
    const held = paymentsOf(rows).filter((p) => p.state === 'held' && !p.extra && p.proofs && p.proofs.length && !carried.has(p.id));
    const sales = new Map(rows.filter((r): r is SaleRow => r.kind === 'sale').map((r) => [r.sale.id, r]));
    /* a payment whose sale's row is kept but does not read is never delivered (nor marked, nor made back): it waits, told
     * (why `sale-unreadable`), for the row to read again; the row is listed by `damagedRows` or `olderRows` */
    const free: PaymentRow[] = [];
    for (const p of held) {
      if (sales.has(p.sale) || !(await saleUnreadable(j, p.sale))) {
        // its sale reads again: the old reason goes, so that what it waits for now (if anything) is what it says
        if (p.why === SALE_UNREADABLE) { delete p.why; await j.write(p); }
        free.push(p);
        continue;
      }
      if (p.why !== SALE_UNREADABLE) { p.why = SALE_UNREADABLE; await j.write(p); }
    }
    if (accepts) {
      /* a sale with splits goes alone; every other held payment waits with its mint's and unit's others, and they go together
       * in one delivery (or several, by `DELIVERY_PIECES`) once they reach the least: a small payment never waits alone */
      const groups = new Map<string, PaymentRow[]>();
      for (const p of free) {
        const sale = sales.get(p.sale);
        if (sale && sale.sale.splits) await this.newDelivery([p], sale, accepts.to);
        else { const k = norm(p.mint) + ' ' + p.unit; groups.set(k, (groups.get(k) || []).concat([p])); }
      }
      for (const k of Array.from(groups.keys()).sort()) {
        const g = groups.get(k)!.sort((a, b) => a.at - b.at);
        if (sumOf(g) < (accepts.least[g[0].unit] || 0)) {
          for (const p of g) if (p.why !== 'under-least') { p.why = 'under-least'; await j.write(p); }
          continue;
        }
        let cur: PaymentRow[] = [];
        for (const p of g) {
          if (cur.length && cur.reduce((n, x) => n + (x.proofs || []).length, 0) + (p.proofs || []).length > DELIVERY_PIECES) { await this.newDelivery(cur, cur.length === 1 ? sales.get(cur[0].sale) : undefined, accepts.to); cur = []; }
          cur.push(p);
        }
        if (cur.length) await this.newDelivery(cur, cur.length === 1 ? sales.get(cur[0].sale) : undefined, accepts.to);
      }
      rows = await j.list();
    }
    for (const d of deliveriesOf(rows)) {
      if (d.state === 'void') continue;
      // a final answer already written (a crash may have come before its payments were): only its payments follow it
      if (d.state === 'out' || d.state === 'refused') {
        // the engine's own wait, never longer than an hour as the clock reads now (a clock put back does not stretch it)
        if (d.waitUntil && d.waitUntil > this.now() && d.waitUntil <= this.now() + RETRY_MOST_MS) continue;
        // unanswered from here until a final answer: a refused delivery sent again is `out` again, so no export runs meanwhile
        if (!d.sent || d.state !== 'out') { d.sent = true; d.state = 'out'; await j.write(d); }
        let got: Delivered = await this.c.payout.deliver(d.delivery).catch((e) => ({ kind: 'later' as const, why: String((e as Error).message || e) }));
        /* A payout's word about the pieces rather than this delivery (gone, or deposited before under another delivery) is
         * held against the mint (NUT-07), member by member: a member
         * whose pieces are all spent takes that word; one whose pieces are all unspent goes back to held, out of this
         * delivery (the engine never had them); anything else leaves the delivery unanswered, sent again at the next settle. */
        if ((got.kind === 'delivered' && got.elsewhere) || (got.kind === 'refused' && got.gone)) {
          const back = await this.membersUnspent(d);
          if (!back) got = { kind: 'later', why: got.kind === 'refused' ? got.why : 'already_deposited' };
          else if (back.length) {
            const freed = got.kind === 'refused' ? got.why : 'not-taken';
            for (const p of paymentsOf(await j.list()).filter((x) => back.includes(x.id))) { delete p.delivery; p.why = freed; await j.write(p); }
            d.payments = d.payments.filter((x) => !back.includes(x));
            if (!d.payments.length) { d.state = 'void'; d.why = 'its pieces were never taken'; await j.write(d); continue; }
          }
        }
        if (got.kind === 'delivered') {
          d.state = 'delivered'; d.ref = got.ref; delete d.why; delete d.waitUntil;
        } else if (got.kind === 'later') {
          d.why = got.why;
          if ('wait' in got && got.wait) d.waitUntil = this.now() + got.wait * 1000; else delete d.waitUntil;
        } else {
          d.state = got.gone ? 'gone' : 'refused'; d.why = got.why; delete d.waitUntil;
          if (got.gone) this.log('the payout refused a delivery: ' + got.why);
        }
        await j.write(d);
      }
      for (const p of paymentsOf(await j.list()).filter((x) => d.payments.includes(x.id))) {
        // a payment's state only moves forward: nothing takes a delivered, exported or gone payment back
        if (p.state !== 'held') continue;
        const was = JSON.stringify([p.state, p.why, p.ref, p.delivery]);
        if (d.state === 'delivered') { p.state = 'delivered'; p.ref = d.ref; delete p.why; }
        else if (d.state === 'gone') { p.state = 'gone'; p.why = d.why; }
        else if (d.why) p.why = d.why;
        p.delivery = d.id;
        if (JSON.stringify([p.state, p.why, p.ref, p.delivery]) !== was) await j.write(p);
      }
    }
  }

  /** The members of a delivery whose pieces the mint says are all unspent; null unless every member's pieces are all
   * spent or all unspent. */
  private async membersUnspent(d: DeliveryRow): Promise<string[] | null> {
    const rows = paymentsOf(await this.c.journal.list());
    const members = d.payments.map((id) => rows.find((p) => p.id === id));
    if (members.some((p) => !p || !p.proofs || !p.proofs.length)) return null;
    const ys = members.map((p) => p!.proofs!.map((x) => hashToCurve(new TextEncoder().encode(x.secret)).toHex(true)));
    let states: Array<{ Y: string; state: string }>;
    try { states = await this.mint(d.delivery.mint).checkState(ys.flat()); } catch { return null; }
    const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
    const back: string[] = [];
    for (let k = 0; k < members.length; k++) {
      const of = ys[k].map((y) => by.get(y));
      if (of.every((x) => x === 'UNSPENT')) back.push(members[k]!.id);
      else if (!of.every((x) => x === 'SPENT')) return null;
    }
    return back;
  }

  private async newDelivery(members: PaymentRow[], sale: SaleRow | undefined, to?: string): Promise<void> {
    const proofs = members.flatMap((p) => p.proofs || []);
    const value = sumOf(proofs);
    const first = members[0];
    const d: DeliveryRow = {
      kind: 'delivery', id: deliveryId(), payments: members.map((p) => p.id), state: 'out', sent: false, at: this.now(),
      delivery: {
        id: '', mint: norm(first.mint), unit: first.unit, amount: sale && sale.sale.splits ? sumOf(sale.sale.splits) : value,
        token: getEncodedToken({ mint: norm(first.mint), unit: first.unit, proofs: proofs as never }),
      },
    };
    d.delivery.id = d.id;
    // the destination goes into the delivery itself: the same delivery always makes the same body
    if (sale && sale.sale.splits) d.delivery.splits = sale.sale.splits;
    else if (to) d.delivery.splits = [{ to, amount: value }];
    if (members.length === 1 && sale && sale.sale.memo) d.delivery.memo = sale.sale.memo;
    await this.c.journal.write(d);
    for (const p of members) { p.delivery = d.id; await this.c.journal.write(p); }
  }

  /**
   * Take final rows out of the journal (the journal must give `remove`), every one through `remove` and every one in the answer.
   * A sale goes whole or not at all: its payments, its finished deliveries, and its own row. A sale goes when every payment of
   * it is final and fully settled, the newest older than `olderThanDays` days: `delivered`, `exported`, a phone's `gone`, or
   * taken nothing (`refused`, `abandoned`), none an open claim, none `extra`, none reported (`lost`, `spent-not-restored`), none
   * owing its card anything or holding a write to it not yet confirmed, none whose pieces a claim, a reported loss or a signed
   * swap not taken yet also names (`keptAsEvidence`: it may be what closes that one). A sale with no payment goes once it is
   * closed (paid by the wallet's Lightning, or withdrawn) that long ago. Never a card's tap count or the lease.
   *
   * The steps, each a write or a remove the process may die between: the sales marked archived (a handle refuses any payment
   * from then on, and `receive` the id); the lease written again (`seal`: a kept row above every generation handed out, before
   * anything is removed); the payments, then the deliveries, then the sale rows removed, in the answer's order; the lease
   * written again. A throw part way (a `remove` refused, the process gone) leaves the rest: archive again, and a sale marked
   * archived is finished whatever `olderThanDays` says. Answers `{ id, kind, sale, state, at, text }` for each row removed, in
   * the order removed (`text` the row as stored, its mark included), once every one is removed: a caller that must keep them
   * keeps them in its `remove` (a move to its own archive), since a throw part way answers nothing.
   *
   * Once its row is gone, a sale's id is free again: `receive` no longer refuses it, so an app must never use a sale id twice.
   * A payment that lands for a sale with no row (one taken as its sale was archived) is the payer's: held as `extra` (`late`),
   * never paid out. As card-rust's `archive` (which must follow).
   */
  async archive(olderThanDays: number): Promise<ArchivedRow[]> {
    const j = this.c.journal as ReadableJournal;
    if (!j.canRemove) throw new CardError('journal', 'This journal has no remove: archive needs one. Nothing was removed.');
    if (!(olderThanDays >= 0)) throw new CardError('bad-sale', 'archive takes a number of days, 0 or more.');
    if (this.settling) throw new CardError('busy', 'A settle is running; archive after it.');
    this.settling = true;
    try {
      try { await this.fence(); } catch (e) { throw typedError(e, false, true); }
      return await j.snapshot(() => this.archiveNow(j, this.now() - olderThanDays * 86400_000));
    } finally {
      this.settling = false;
    }
  }

  private async archiveNow(j: ReadableJournal, before: number): Promise<ArchivedRow[]> {
    const rows = await j.list();
    const pays = paymentsOf(rows);
    const evidence = keptAsEvidence(pays);
    const final = (p: PaymentRow, cut: boolean) => (!cut || Math.max(p.at, p.heldAt || 0) <= before) && !this.working.has(p.id) && !p.extra && !isClaim(p)
      && !evidence(p)
      && (p.state === 'delivered' || p.state === 'exported' || (p.state === 'gone' && p.how === 'ecash')
          || (p.state === 'none' && (p.step === 'refused' || p.step === 'abandoned')))
      && p.step !== 'spent-not-restored' && owedAmount(p) === 0 && unconfirmedAmount(p) === 0;
    const going: PaymentRow[] = [];
    const sales: SaleRow[] = [];
    const resumed = new Set<string>();
    /* rows this version does not read (damaged, or an earlier version's) may hold a sale's money: no sale one names goes, and
     * where one names no sale that reads, no sale goes that has no payment counted for it here, until that row is put right */
    const unread = await j.unreadableSales();
    for (const sale of rows.filter((r): r is SaleRow => r.kind === 'sale' && !this.holding.has(r.sale.id))) {
      const mine = pays.filter((p) => p.sale === sale.sale.id);
      // a sale marked archived by an archive that stopped part way is finished, whatever the cut
      const marked = !!sale.archived;
      const counted = mine.some(countsForSale);
      // an open sale with nothing that counts for it (no payment, or only attempts that took nothing) may still be paid: it never goes
      if (!marked && !sale.closed && !counted) continue;
      if (unread.sales.has(sale.sale.id) || (unread.unnamed && !counted)) continue;
      if (!mine.every((p) => final(p, !marked))) continue;
      // a sale closed with nothing taken goes by the time of its close
      if (!marked && !counted && Math.max(sale.at, sale.closedAt || 0) > before) continue;
      going.push(...mine);
      sales.push(sale);
      if (marked) for (const p of mine) resumed.add(p.id);
    }
    const ids = new Set(going.map((p) => p.id));
    // a delivery of a sale an archive left marked, or one whose payments an archive took already, goes whatever the cut
    const late = (d: DeliveryRow) => d.payments.some((id) => resumed.has(id) || !pays.some((p) => p.id === id));
    const deliveries = deliveriesOf(rows).filter((d) => (d.state === 'delivered' || d.state === 'gone' || d.state === 'void')
      && (d.at <= before || late(d)) && d.payments.every((id) => ids.has(id) || !pays.some((p) => p.id === id)));
    if (!going.length && !deliveries.length && !sales.length) return [];
    /* the sales held for this archive, in the same turn as they were chosen (a sale held by a take was left out): a take begun
     * from here on is refused (`same-sale`, or 422 to a phone), so no payment lands for a sale while its rows go */
    const held = sales.map((x) => x.sale.id).filter((id) => !this.holding.has(id));
    for (const id of held) { this.holding.add(id); this.archiving.add(id); }
    try {
      return await this.archiveRows(j, going, deliveries, sales);
    } finally {
      for (const id of held) { this.holding.delete(id); this.archiving.delete(id); }
    }
  }

  private async archiveRows(j: ReadableJournal, going: PaymentRow[], deliveries: DeliveryRow[], sales: SaleRow[]): Promise<ArchivedRow[]> {
    // the sales marked first: a handle refuses any payment once its sale is archived, and `receive` its id, before anything goes
    for (const sale of sales) if (!sale.archived) { sale.archived = this.now(); await j.write(sale); }
    const out: ArchivedRow[] = going.map((p): ArchivedRow => ({ id: p.id, kind: 'payment', sale: p.sale, state: p.state === 'none' ? (p.step === 'refused' ? 'refused' : 'abandoned') : p.state, at: p.at, text: JSON.stringify(p) }))
      .concat(deliveries.map((d): ArchivedRow => ({ id: d.id, kind: 'delivery', sale: '', state: d.state, at: d.at, text: JSON.stringify(d) })))
      .concat(sales.map((x): ArchivedRow => ({ id: x.id, kind: 'sale', sale: x.sale.id, state: x.closed || 'open', at: x.at, text: JSON.stringify(x) })));
    // a kept row above every generation handed out, before anything is removed, and again after (`seal`)
    await j.seal();
    for (const r of out) await j.remove(r.id);
    await j.seal();
    return out;
  }

  /** Every payment, with its state. */
  async payments(): Promise<Payment[]> {
    return paymentsOf(await this.c.journal.list()).filter((p) => p.state !== 'none').map(paymentOf);
  }

  /** Every open claim (a card payment whose SIGN went out and whose signature is not had), oldest first: never dropped on
   * anything the card says; ended only by its signature, or by the mint at `settle` (`checkClaims`). */
  async openClaims(): Promise<Claim[]> {
    return paymentsOf(await this.c.journal.list()).filter((e) => e.how === 'card' && !!e.card && !!e.plan && isClaim(e))
      .sort((a, b) => a.at - b.at)
      .map((e) => {
        const c: Claim = { id: e.id, sale: e.sale, cardKey: e.card!.key, mint: e.mint, unit: e.unit, amount: e.plan!.sum, fee: e.fee, price: e.amount,
                           step: e.step as Claim['step'], at: e.at, asks: (e.claim && e.claim.asks) || 0, misses: (e.claim && e.claim.misses) || 0 };
        if (e.why) c.why = e.why;
        return c;
      });
  }

  /** Rows kept by an earlier version, left untouched (what each is, by name): settle them with the version that wrote them. */
  async olderRows(): Promise<SkippedRow[]> { return (this.c.journal as ReadableJournal).skipped('older'); }

  /** Rows of this version that do not read (what is wrong with each), left untouched and never written over. */
  async damagedRows(): Promise<SkippedRow[]> { return (this.c.journal as ReadableJournal).skipped('damaged'); }

  /** Every payment the mint's word leaves unpaid after the card signed: state `lost` (why `card-burned-unswappable`) and state
   * `spent-not-restored`. Neither is final: each is asked of the mint again at `settle` for as long as the journal lives. */
  async losses(): Promise<Payment[]> {
    return paymentsOf(await this.c.journal.list()).filter((p) => p.state === 'lost' || p.state === 'spent-not-restored').map(paymentOf);
  }

  /** Whether the card `key` should be tapped again (`giveBackToCard`) to finish an earlier payment or take what it is owed: it
   * has a claim whose pieces it may have burned (`sign-asked`, `unrecovered`, one kept for want of its PIN, a
   * `spent-not-restored` one whose signature is not had), or anything owed to it. A till may say "tap again to finish an
   * earlier payment". */
  async needsGiveBack(key: string): Promise<boolean> {
    const rows = await this.c.journal.list();
    const mine = paymentsOf(rows).filter((e) => e.how === 'card' && !!e.card && e.card.key === key && !!e.plan);
    if (mine.some((e) => e.step === 'sign-asked' || e.step === 'unrecovered' || (isClaim(e) && e.why === 'pin-not-given')
        || (e.step === 'spent-not-restored' && !e.signature))) return true;
    return owingCard(rows, key).length > 0;
  }

  /** What is owed to a card, piece by piece: its own change (`change`), pieces of a leftover (`leftover`) and of an extra
   * payment made back for it (`extra`); each `owed`, `unproved` (the mint's proof of it missing or failed) or `unconfirmed`
   * (written on the card's word only: the card's own change not yet seen on it nor spent at the mint, a piece made for the card
   * not yet spent at the mint). */
  async owedList(cardKey: string): Promise<Owed[]> {
    const out: Owed[] = [];
    for (const e of paymentsOf(await this.c.journal.list()).filter((x) => !!x.card && x.card.key === cardKey)) {
      // an extra payment not made back yet (`held`, its why saying what it waits for) or being made back (`returning`)
      if (e.extra && (e.state === 'held' || e.state === 'returning') && e.proofs && e.proofs.length) {
        const o: Owed = { paymentId: e.id, sale: e.sale, amount: sumOf(e.proofs), reason: 'extra', state: e.state };
        if (e.why) o.why = e.why;
        out.push(o);
      }
      for (const c of e.cardChange || []) {
        if (c.gone || c.confirmed) continue;
        const state = c.bad && !c.written ? 'unproved' : !c.written ? 'owed' : 'unconfirmed';
        const o: Owed = { paymentId: e.id, sale: e.sale, amount: c.amount, reason: 'change', state };
        // signed in another keyset than the card's opening (the swap moved after SIGN): the holder's wallet moves the opening
        if (!c.written && e.plan && (e.plan.keysets || []).length > 1) o.why = CHANGE_MOVED + e.plan.keyset;
        out.push(o);
      }
      for (const l of (e.owed || []).filter((x) => x.state !== 'kept')) {
        for (const p of l.pieces) {
          if (p.spent || p.confirmed) continue;
          const state = p.bad && !p.written ? 'unproved' : !p.written ? 'owed' : 'unconfirmed';
          out.push({ paymentId: e.id, sale: e.sale, amount: p.amount, reason: l.reason === 'extra' ? 'extra' : 'leftover', state });
        }
      }
    }
    return out;
  }

  /** `owedList` summed by payment, reason and state: one entry each, its `amount` the pieces' total and `pieces` their count. */
  async owedTotals(cardKey: string): Promise<Array<Owed & { pieces: number }>> {
    const by = new Map<string, Owed & { pieces: number }>();
    for (const o of await this.owedList(cardKey)) {
      const k = o.paymentId + ' ' + o.reason + ' ' + o.state;
      const had = by.get(k);
      if (had) { had.amount += o.amount; had.pieces += 1; } else by.set(k, Object.assign({}, o, { pieces: 1 }));
    }
    return Array.from(by.values());
  }

  /** What a card is owed now, in its unit. */
  async owedToCard(cardKey: string): Promise<number> {
    return owingCard(await this.c.journal.list(), cardKey).reduce((n, e) => n + owedAmount(e), 0);
  }

  /**
   * A held payment handed out as a Cashu token, by hand: the way out when a payout cannot be reached or a mint is failing, and
   * for an extra payment (`extra`) not made back for its card. `id` is the payment's own id (`Payment.paymentId`), or a sale's
   * id when that sale has exactly one such payment (more than one: `ambiguous`). Also a payment kept with why `bad-signature`
   * (the mint swapped but its DLEQ on the receiver's pieces was missing or did not hold): its pieces as unblinded, which nobody
   * can show are good; the owner's call. A payment in a delivery handed to the payout and not answered yet is taken out only
   * where the mint shows every piece of that delivery unspent (NUT-07): the delivery is voided in the journal first (its other
   * payments back to held); else `delivery-unanswered`. An engine's "delivered" is believed as it is.
   */
  async export(id: string): Promise<string> {
    if (this.settling) throw new CardError('busy', 'A settle is running; export after it.');
    this.settling = true;
    try {
      await this.fence();
      const rows = await this.c.journal.list();
      const can = (x: PaymentRow) => x.state === 'held'
        || ((x.state === 'taking' || x.state === 'gone') && x.why === 'bad-signature' && !!x.unchecked && x.unchecked.length > 0);
      const byId = paymentsOf(rows).find((x) => x.id === id);
      // an extra payment being made back, or made back and not yet tried on the card: by its payment id only
      if (byId && byId.extra && (byId.state === 'returning' || byId.state === 'returned')) return await this.exportReturn(byId);
      const bySale = paymentsOf(rows).filter((x) => x.sale === id && can(x));
      if (!byId && bySale.length > 1) throw new CardError('ambiguous', 'That sale has more than one payment that could be taken out; name the payment by its id.', { id, payments: bySale.map((x) => x.id) });
      const p = byId ? (can(byId) ? byId : undefined) : bySale[0];
      const proofs = p ? (p.state === 'held' ? p.proofs : p.unchecked) : undefined;
      if (!p || !proofs) throw new CardError('empty', 'No payment of that id is held.');
      const d = deliveriesOf(rows).find((x) => x.payments.includes(p.id) && x.state !== 'void');
      if (d) {
        if (d.state !== 'refused' && (d.sent || d.state !== 'out')) {
          // sent and not answered: only the mint's word that none of its pieces was taken lets it go
          const back = await this.membersUnspent(d);
          if (!back || back.length !== d.payments.length) {
            throw new CardError('delivery-unanswered', 'This payment was handed to the payout, which has not answered for it yet, and the mint does not show all its pieces unspent. It cannot be taken out until one of them does.');
          }
        }
        d.state = 'void';
        d.why = 'dissolved for an export';
        await this.c.journal.write(d);
      }
      const token = getEncodedToken({ mint: norm(p.mint), unit: p.unit, proofs: proofs as never });
      p.state = 'exported';
      p.why = EXPORTED;
      delete p.delivery;
      await this.c.journal.write(p);
      for (const other of paymentsOf(rows).filter((x) => d && d.payments.includes(x.id) && x.id !== p.id)) {
        delete other.delivery;
        await this.c.journal.write(other);
      }
      return token;
    } finally {
      this.settling = false;
    }
  }

  /**
   * `export` of an extra payment on its way back to its card. `returning`: our outputs asked back first (landed: it is made
   * `returned` and taken out as such); else the mint's word that every input is unspent voids the return and its own ecash is
   * taken out; anything else refuses (`empty`, state `returning`). `returned`: only while no piece of its lot was tried on the
   * card; the token holds the lot's pieces (locked to the card's keys of the payment's date, for the holder), the lot dropped.
   */
  private async exportReturn(e: PaymentRow): Promise<string> {
    const j = this.c.journal;
    const mint = this.mint(e.mint);
    if (e.state === 'returning' && e.back) {
      const outputs = e.back.outs.map((o) => ({ amount: o.amount, id: o.id, B_: o.B_ }));
      const sigs = await restoreOutputs(mint, outputs).catch(() => null);
      if (sigs && sigs.length === outputs.length) {
        const keys = await mint.keys(e.back.keyset);
        const lot = lockedLot(e, e.back.outs.map((o, k) => pieceOf(o, sigs[k], keys)), this.now());
        if (lot) lot.reason = 'extra';
        e.state = 'returned'; e.why = e.extra; delete e.proofs; delete e.returnTry;
        await j.write(e);
      } else if (e.proofs && await allUnspent(mint, e.proofs)) {
        const token = getEncodedToken({ mint: norm(e.mint), unit: e.unit, proofs: e.proofs as never });
        delete e.back;
        e.state = 'exported'; e.why = EXPORTED;
        await j.write(e);
        return token;
      } else {
        throw new CardError('empty', 'This extra payment is being made back for its card and its mint has not settled that yet; it can be taken out once the mint shows its pieces unspent.', { state: 'returning' });
      }
    }
    const lot = (e.owed || []).find((l) => l.reason === 'extra' && l.state !== 'kept');
    if (!lot || !e.card || lot.pieces.some((p) => p.tried || p.written)) {
      throw new CardError('empty', 'This extra payment went onto its card already (or was tried there); it is not taken out by hand.', { state: e.state });
    }
    const card = e.card;
    const proofs = lot.pieces.map((p) => ({ id: p.id, amount: p.amount, secret: cardSecret(p.nonce, card.dateKey!, p.date, card.dateRefund || ''), C: p.C }));
    const token = getEncodedToken({ mint: norm(e.mint), unit: e.unit, proofs: proofs as never });
    e.owed = (e.owed || []).filter((l) => l !== lot);
    e.state = 'exported'; e.why = EXPORTED;
    await j.write(e);
    return token;
  }

  /**
   * At any later tap of a card: its open claims are asked first (`askClaims`: payments whose SIGN went out and whose signature
   * is not had, `sign-asked`, `let-go` and `lost`), each by a named read of its pieces and SPEND_ALL_AGAIN by its digest; a
   * signature had back is swapped at once (a mint that does not answer leaves it for `settle`). Then everything owed to the
   * card is written, the card's own change with no PIN and change made for it under the PIN.
   *
   * `askPin` is required: a payment made under the PIN is found again only with the PIN given in this tap (it is asked for a
   * claim whose pieces are gone), a claim is closed as lost only by the card's own answer in a tap with the PIN, and change
   * made for the card is written only under it. A holder who
   * declines (null) closes nothing. A claim whose pieces are gone and whose signature the card no longer has, with the PIN
   * given, is `lost` for now (state `gone`, why `signature-lost`), named in `lost`, and asked again at later taps.
   */
  async giveBackToCard(nfc: CardTransport, listener: GiveBackListener): Promise<GiveBack> {
    if (!listener || typeof listener.askPin !== 'function') {
      throw new TypeError('giveBackToCard needs a listener with askPin: a payment made under the PIN, and change written under it, cannot be finished without asking for it.');
    }
    if (this.cardBusy) throw new CardError('busy', 'A card is being read already. One at a time.');
    this.cardBusy = true;
    try { await this.fence(); } catch (e) { this.cardBusy = false; throw e; }
    const j = this.c.journal;
    const card = new CardSession(nfc, undefined, { signal: listener.signal, deadline: listener.deadline });
    try {
      if (nfc.begin) await nfc.begin('Hold the card to the phone.');
      const read = await card.read(null, { whole: false });
      let pin = '';
      let pinAsked = false;
      const pinOnce = async (why: 'leftover' | 'recover') => {
        if (!pin && !pinAsked) {
          pinAsked = true;
          pin = (await listener.askPin({ wrong: false, tries: read.info.owner ? read.info.tries : null, why })) || '';
          if (pin) await card.verifyPin(pin, (n) => { if (listener.onStage) listener.onStage('keep-holding', stageWords('keep-holding', { held: n }), { held: n }); });
        }
        return pin;
      };
      const claimPin: ClaimPin = { given: false, ask: async () => { claimPin.given = !!(await pinOnce('recover')); return claimPin.given; } };
      const claims = await askClaims(card, read.key, j, claimPin, true, this.now(), read.pieces);
      for (const e of claims.signed) await finishClaim(this, e, card);
      const recovered = claims.signed.map((e) => e.id);
      const recoverWaits = claims.waiting;
      const unrecovered = claims.unrecovered;
      const recoverPin = recoverWaits === 'pin-not-given';
      let entries = visitingCard(await j.list(), read.key);
      if (!entries.length) {
        if (nfc.end) await nfc.end({ message: recoverWaits ? 'Not finished: tap the card again.' : 'Nothing is owed to this card.' });
        return { written: 0, owed: 0, waiting: recoverWaits, pinNeeded: recoverPin, unrecovered, recovered };
      }
      // what this tap writes: every row of the card, before and after (change written at earlier taps is not counted).
      // what went on on the card's word only is looked for first: a piece not there and unspent is owed again (the PIN then asked)
      const look = { card, read, mint: this.mint(read.mint), journal: j, pinGiven: false, room: 0, log: (l: string) => this.log(l), looked: new Set<string>(), lookBudget: undefined as number | undefined };
      for (const e of entries) if (norm(e.card!.mint) === norm(read.mint)) await confirmPieces(e, look);
      entries = visitingCard(await j.list(), read.key);
      // what each row of the card had given back before this tap's writes, by id: an archive running meanwhile may take a row
      // out, and a row gone is not a negative write
      const before = new Map(paymentsOf(await j.list()).filter((e) => e.card && e.card.key === read.key).map((e) => [e.id, givenBackOf(e)]));
      if (read.info.paidList && !read.info.locked && entries.some((e) => (e.owed || []).some((l) => l.state === 'locked'))) await pinOnce('leftover');
      const cx = { card, read, mint: this.mint(read.mint), journal: j, pinGiven: !!pin, room: read.info.empty, log: (l: string) => this.log(l), looked: look.looked, lookBudget: look.lookBudget,
                   onStep: (i: number, n: number) => { if (listener.onStage) listener.onStage('writing-change', stageWords('writing-change', { i, n }), { i, n }); } };
      const results = await giveBackOthers(j, read.key, '', cx);
      const now = paymentsOf(await j.list()).filter((e) => e.card && e.card.key === read.key);
      const written = now.reduce((n, e) => n + (before.has(e.id) ? givenBackOf(e) - before.get(e.id)! : 0), 0);
      const owed = now.reduce((n, e) => n + owedAmount(e), 0);
      const first = results.find((r) => r.waiting);
      if (nfc.end) await nfc.end({ message: 'Done.' });
      return { written, owed, waiting: recoverWaits || (first ? first.waiting : ''), pinNeeded: recoverPin || results.some((r) => r.pinNeeded), unrecovered, recovered };
    } catch (e) {
      if (nfc.end) { try { await nfc.end({ error: e instanceof CardError ? e.message : 'The card could not be written.' }); } catch { /* closed */ } }
      throw typedError(e, false);
    } finally {
      this.cardBusy = false;
    }
  }

  /** @internal one card flow at a time */
  takeCardFlow(): void {
    if (this.cardBusy) throw new CardError('busy', 'A card is being read already. One at a time.');
    this.cardBusy = true;
  }
  /** @internal */ endCardFlow(): void { this.cardBusy = false; }
}

/** A row `CashuCard.archive` took out of the journal: its id, what it is, its sale, its state (a sale's: `paid`, `withdrawn` or
 * `open`), its time and the row as it was stored. */
export interface ArchivedRow { id: string; kind: 'payment' | 'delivery' | 'sale'; sale: string; state: string; at: number; text: string }

/** A piece owed to a card (`CashuCard.owedList`). */
export interface Owed {
  paymentId: string;
  sale: string;
  amount: number;
  reason: 'change' | 'leftover' | 'extra';
  /** a piece `owed`, `unproved` or `unconfirmed`; or an extra payment's own ecash not made back yet (`held`: `why` says what
   * it waits for, `date-too-near` among them) or being made back (`returning`), `export` taking either out by its payment id */
  state: 'owed' | 'unproved' | 'unconfirmed' | 'held' | 'returning';
  why?: string;
}

/** What one tap of `giveBackToCard` did. */
export interface GiveBack {
  /** what went onto the card in this tap, in its unit */
  written: number;
  /** what is still owed to it */
  owed: number;
  /** why something still waits ('' for none) */
  waiting: string;
  /** the card needs its PIN in a tap for what waits */
  pinNeeded: boolean;
  /** the sales of claims that became `unrecovered` in this tap (their pieces gone from the card, its signature not had: asked
   * again at its later taps) */
  unrecovered: string[];
  /** the payment ids of claims whose signature was had back in this tap (swapped at once, or left `signed` for `settle`) */
  recovered: string[];
}

/** One sale: its offer for a tap, and the two ways it is paid in the tap (a card, a phone's ecash). */
export class Sale {
  private readonly cashuCard: CashuCard;
  /** @internal */ readonly row: SaleRow;
  constructor(cashuCard: CashuCard, row: SaleRow) { this.cashuCard = cashuCard; this.row = row; }

  get id(): string { return this.row.sale.id; }

  /**
   * The offer text for `TapReceiver`: the wallet's invoice and, when a mint answered at `receive`, a request
   * for the same amount naming the mints that answered (random id, no lock, `up` true). When the two pass 2,044 bytes,
   * the request is left out. A sale closed by this handle names no request. Never what `buildOffer` would refuse.
   */
  offer(): string {
    const r = this.row;
    // a sale closed (by this handle's `close`) names no request: its invoice alone, as card-rust
    const request = r.mints.length > 0 && !r.closed ? writeRequest({ id: r.request, amount: r.amount, unit: r.unit, mints: r.mints, description: r.sale.memo }) : undefined;
    if (request) {
      try { return buildOffer({ invoice: r.sale.invoice, request, up: true }); } catch (e) {
        if (!(e instanceof OfferError && e.kind === 'TooLong') || !r.sale.invoice) throw e;
      }
    }
    if (!r.sale.invoice) throw new OfferError('NothingToPay', 'No mint answered at receive and the sale has no invoice: there is nothing to offer.');
    return buildOffer({ invoice: r.sale.invoice });
  }

  /** Whether the sale may take a payment now: not closed, and none of its payments taking, held, delivered, exported or
   * gone (a gone payment was the payer's money: the sale is not paid twice). An `unrecovered` payment (its pieces gone from
   * the card, its signature not had) holds nothing: should it be had back after another paid the sale, it is held as `extra`. */
  private async live(): Promise<boolean> {
    const rows = await this.cashuCard.c.journal.list();
    const me = rows.find((x) => x.id === this.row.id) as SaleRow | undefined;
    // a sale archived (or its row taken out) takes nothing more, as a closed one
    if (!me || me.closed || me.archived) return false;
    return !paymentsOf(rows).some((p) => p.sale === this.id && countsForSale(p));
  }

  /** A card is paying this sale: a claim of it the card signed (or may have) and not finished, or a card's swap not taken. */
  private async byCard(): Promise<boolean> {
    if (this.cashuCard.cardOn.has(this.id)) return true;
    return paymentsOf(await this.cashuCard.c.journal.list()).some((p) => p.sale === this.id && p.how === 'card' && p.state === 'taking'
      && (p.step === 'sign-asked' || p.step === 'signed' || p.step === 'planned'));
  }

  /** Why this sale takes nothing because of an archive: one running now holds it (`sale-busy`), or it was archived (`sale-archived`:
   * its row marked, or gone; a row kept but unreadable is neither). '' otherwise. */
  private async archived(): Promise<'' | 'sale-busy' | 'sale-archived' | 'sale-unreadable'> {
    if (this.cashuCard.archiving.has(this.id)) return 'sale-busy';
    const j = this.cashuCard.c.journal as ReadableJournal;
    const me = (await j.read(this.row.id)) as SaleRow | null;
    if (me) return me.archived ? 'sale-archived' : '';
    return (await j.unreadable(this.row.id)) ? 'sale-unreadable' : 'sale-archived';
  }

  private hold(): boolean {
    if (this.cashuCard.holding.has(this.id)) return false;
    this.cashuCard.holding.add(this.id);
    return true;
  }

  /** Take the ecash a phone sent down the tap (`TapReceiver.onEcash`). Answers before the payout is tried. */
  async ecash(text: string): Promise<Answer> {
    if (this.row.offline) return { status: 422, why: WHY.card };
    // R1: a sale a card is paying now (its take running, or a claim of it the card signed and not finished) says so
    if (this.cashuCard.archiving.has(this.id)) return { status: 422, why: WHY.busy, kind: 'sale-busy' };
    if (!this.hold()) return { status: 422, why: this.cashuCard.cardOn.has(this.id) ? WHY.card : WHY.paid };
    try {
      await this.cashuCard.fence();
      const archived = await this.archived();
      if (archived) return { status: 422, why: archived === 'sale-busy' ? WHY.busy : archived === 'sale-archived' ? WHY.archived : WHY.unreadable, kind: archived };
      return await takeEcash(this.cashuCard.ecashContext(), this.row, text, () => this.live(), () => this.byCard());
    } catch (e) {
      // the journal failing (or anything else): typed, and never an answer the payer would take as paid
      throw typedError(e, false);
    } finally {
      this.cashuCard.holding.delete(this.id);
    }
  }

  /**
   * Mark the sale paid by the wallet's own Lightning (`paid` true), so nothing more is taken for it, or withdraw it
   * (`false`). The first close wins (a later one changes nothing). Answers the sale's other payments: one there already means it was paid twice, which only the cashier can
   * mend.
   */
  async close(paid: boolean): Promise<Payment[]> {
    await this.cashuCard.fence();
    const j = this.cashuCard.c.journal;
    const kept = (await j.read(this.row.id)) as SaleRow | null;
    const me = kept || this.row;
    // the first close wins: a sale closed paid and then withdrawn stays paid. A sale archived (its row marked, or gone) is
    // over: nothing is written for it, and a row archive took out is never written again
    if (kept && !kept.closed && !kept.archived) {
      me.closed = paid ? 'paid' : 'withdrawn';
      me.closedAt = this.cashuCard.now();
      await j.write(me);
    }
    this.row.closed = me.closed;
    /* a phone's swap with no answer yet (the payer was told 504, and may pay another way): marked extra now, never sent again
     * (`settle` asks the mint only: landed after all, it is held for the payer; else it ends with nothing taken) */
    for (const p of paymentsOf(await j.list())) {
      if (p.sale !== this.id || p.how !== 'ecash' || p.step !== 'signed' || p.state !== 'taking' || this.cashuCard.working.has(p.id)) continue;
      if (p.extra) continue;
      p.extra = me.closed === 'withdrawn' ? EXTRA_LATE : EXTRA_PAID_TWICE; p.why = LATE_WHY;
      await j.write(p);
    }
    return paymentsOf(await j.list()).filter((p) => p.sale === this.id && p.state !== 'none' && p.state !== 'gone').map(paymentOf);
  }

  /** Take the card for this sale (two taps). Answers at `held`: PAID to the holder. */
  async card(nfc: CardTransport, listener: CardListener): Promise<Payment> {
    if (!!this.row.offline !== !!listener.offline) throw new CardError('refused', 'Start a sale in the selected payment mode before scanning a card.');
    this.cashuCard.takeCardFlow();
    try {
      if (this.cashuCard.archiving.has(this.id)) throw saleBusy();
      if (!this.hold()) throw new CardError('same-sale', 'This sale is being paid already. Nothing was taken.');
      try {
        try { await this.cashuCard.fence(); } catch (e) { throw typedError(e, false); }
        const archived = await this.archived();
        if (archived) throw archived === 'sale-busy' ? saleBusy() : archived === 'sale-archived' ? saleArchived() : saleUnreadableError();
        this.cashuCard.cardOn.add(this.id);
        // one read of the journal for the take, kept as this instance writes (`snapshot`), as a settle's
        return await (this.cashuCard.c.journal as ReadableJournal).snapshot(() => takeCard(this.cashuCard, this.row, nfc, listener, () => this.live()));
      } finally {
        this.cashuCard.cardOn.delete(this.id);
        this.cashuCard.holding.delete(this.id);
      }
    } finally {
      this.cashuCard.endCardFlow();
    }
  }
}

/* ---- the card's take ---- */

/** Whatever a card's take or `giveBackToCard` throws is a `CardError` (X1): the journal failing is `journal`, the mint not
 * answering or answering with an error `mint`, anything else `internal` (its words in `details.cause`); `signed` says whether
 * the card's SIGN had gone out. */
export function typedError(e: unknown, signed: boolean, inSettle = false): CardError {
  if (e instanceof CardError) return e;
  const cause = String((e as Error)?.message || e);
  if (inSettle) return new CardError(e instanceof JournalError ? 'journal' : 'internal', 'Settle stopped here (' + (e instanceof JournalError ? 'the journal could not be written or read' : 'something unexpected went wrong') + '); what it left is taken up by the next settle.', { cause });
  if (e instanceof JournalError) return new CardError('journal', 'The journal could not be written or read, so this stopped here.' + (signed ? ' The card had signed: the payment is finished at its next tap or by settle once the journal works.' : ' Nothing was taken.'), { signed, cause });
  if (e instanceof MintUnreachableError || e instanceof MintHttpError) return new CardError('mint', 'The card’s mint could not be reached or answered with an error.' + (signed ? ' The card had signed: settle finishes the payment.' : ' Nothing was taken.'), { signed, cause });
  return new CardError('internal', 'Something unexpected went wrong.' + (signed ? ' The card had signed: settle and the card’s next tap finish the payment.' : ' Nothing was taken.'), { signed, cause });
}

/** A piece of a card whose mint proof was checked, and how it can be used here. */
export interface CheckedPiece extends ProvenPiece { check: 'ok' | 'fake' | 'unproven' }

/** The usable pieces in `unit` at this mint: proven ('ok'), of a keyset the mint lists in the unit, of the unit in the card's
 * table, and with no date or a date at least a day after the reader's own time. */
export function usablePieces(card: CardRead, pieces: CheckedPiece[], unit: Unit, keysets: KeysetInfo[], nowSec: number):
  { usable: Usable[]; foreign: number; stale: number; unchecked: number; checked: number } {
  const ofUnit = keysets.filter((k) => k.unit === unit);
  const ids = ofUnit.map((k) => k.id);
  const out = { usable: [] as Usable[], foreign: 0, stale: 0, unchecked: 0, checked: 0 };
  for (const x of pieces) {
    if (pieceUnit(card, x.keyset) !== unit) { out.foreign += x.amount; continue; }
    const id = fullId(ids, x.keyset);
    if (!id) { out.foreign += x.amount; continue; }
    if (x.check !== 'ok') { out.unchecked += x.amount; continue; }
    out.checked += x.amount;
    if (x.date && x.date < nowSec + ONLINE_MARGIN) { out.stale += x.amount; continue; }
    const ks = ofUnit.find((k) => k.id.toLowerCase() === id)!;
    // a keyset asking more than one unit an input is not paid with here (PPK_MOST)
    if ((ks.inputFeePpk || 0) > PPK_MOST) { out.foreign += x.amount; continue; }
    out.usable.push(Object.assign({}, x, { id: ks.id, ppk: ks.inputFeePpk || 0 }));
  }
  return out;
}

export { chooseChange, shapeFor, PPK_MOST, type ChangeChoice, type ChangeMode, type ChooseOptions } from './choose.js';

/** Whether two mint URLs name the same mint: both parse, with the same scheme, the same host (and port) exactly, the same path
 * (a trailing / aside), and neither carries a user, a query or a fragment. */
export function sameMint(a: string, b: string): boolean {
  let x: URL, y: URL;
  try { x = new URL(String(a)); y = new URL(String(b)); } catch { return false; }
  if (x.username || x.password || y.username || y.password || x.search || y.search || x.hash || y.hash) return false;
  return x.protocol === y.protocol && x.host === y.host && x.pathname.replace(/\/+$/, '') === y.pathname.replace(/\/+$/, '');
}

/** A mint's info says it supports NUT `n`. */
const supports = (info: { nuts: Record<string, unknown> }, n: string) => !!(info.nuts && (info.nuts[n] as { supported?: boolean } | undefined)?.supported);

async function takeCard(cashuCard: CashuCard, sale: SaleRow, t: CardTransport, l: CardListener, live: () => Promise<boolean>): Promise<Payment> {
  const j = cashuCard.c.journal;
  const log = (line: string) => cashuCard.log(line);
  const nowSec = () => Math.floor(cashuCard.now() / 1000);
  let contactAt = 0;
  const card = new CardSession(t, undefined, { signal: l.signal, deadline: l.deadline, offlineAuth: !!l.offline });
  const stage = (s: Stage, info: StageInfo = {}) => {
    const withSecs = Object.assign({ seconds: contactAt ? Math.floor((Date.now() - contactAt) / 1000) : 0,
      waitMs: card.timing.waitMs, workMs: card.timing.workMs }, info);
    const words = stageWords(s, withSecs);
    if (t.setMessage && words.sheet) { try { t.setMessage(words.sheet); } catch { /* a sheet line is not worth a payment */ } }
    if (l.onStage) { try { l.onStage(s, words, withSecs); } catch { /* the screen's own trouble */ } }
  };
  let signSent = false;
  const fail = (e: unknown): never => { const t = typedError(e, signSent); stage('failed', { error: t }); throw t; };
  const endTap = async (how?: { error?: string; message?: string }) => { if (t.end) { try { await t.end(how); } catch { /* closed already */ } } };
  const timing = { workMs: 0, waitMs: 0, waits: 0 };
  const addTiming = () => { timing.workMs += card.timing.workMs; timing.waitMs += card.timing.waitMs; timing.waits += card.timing.waits; };

  /* A sale already paid, closed or held by another payment is not refused before the card is read: this card's own claims are
   * asked first, and one of this sale had back is this sale's payment. Only a take running on this sale now (`Sale.card`'s
   * hold) is refused before. */
  let recovered: Payment | null = null;

  /* ---- tap 1: read, and every piece made ready to be proven (whole, its date's keys, the mint's proof) ---- */
  stage('reading');
  let first: CardRead;
  let proven: { pieces: ProvenPiece[]; dates: Map<number, DateKeys> };
  let owedOpenings = 0;
  try {
    if (t.begin) await t.begin('Hold the card behind the phone.');
    contactAt = Date.now();
    card.newTap();
    first = await card.read(cashuCard.c.clock ?? null, { whole: false });
    if (!first.pinSet) throw new CardError('pin-first', 'This card has no PIN: it takes and pays nothing until it is set up with one. Nothing was taken.', { sw: '6a97' });
    /* This card's open claims first (payments whose SIGN went out and whose signature is not had): each asked by its pieces
     * and its digest. One had back is swapped and its change written in this tap, and this payment is begun afresh at the
     * next. The PIN is asked (once) only for a claim whose pieces are gone. */
    let pinAt1 = false;
    const claimPin: ClaimPin = { given: false, ask: async () => {
      if (pinAt1 || !l.askPin) return false;
      pinAt1 = true;
      stage('pin');
      const p = (await l.askPin({ wrong: false, tries: first.info.owner ? first.info.tries : null, why: 'recover' })) || '';
      if (p) { await card.verifyPin(p, (n) => stage('keep-holding', { held: n })); claimPin.given = true; }
      return claimPin.given;
    } };
    if (l.offline && ((await cashuCard.damagedRows()).length || (await cashuCard.olderRows()).length)) {
      throw new CardError('refused', 'Offline payments are unavailable while the till has unreadable payment records.');
    }
    if (l.offline && claimsOf(await j.list(), first.key).length) {
      throw new CardError('unfinished', 'Reconnect to resolve the earlier payment for this card before another offline sale.');
    }
    const claims = l.offline ? { signed: [] } : await askClaims(card, first.key, j, claimPin, false, cashuCard.now(), first.pieces);
    if (claims.signed.length) {
      for (const c of claims.signed) await finishClaim(cashuCard, c, card);
      const mine = claims.signed.find((c) => c.sale === sale.sale.id);
      if (mine) {
        // this sale's own claim had back: it is this sale's payment
        const row = (await j.read(mine.id)) as PaymentRow | null;
        if (row && !row.extra && row.state === 'held') recovered = paymentOf(row);
        else if (row && row.state === 'lost') throw new CardError('payment-lost', 'NOT PAID: this card had signed this sale’s payment earlier; it was had back, and its mint cannot take it now. It is kept, reported, and asked of the mint again at each settle.', { signed: true, paymentId: row.id, why: row.why, amount: row.plan ? row.plan.sum : row.amount });
        else if (row && row.step === 'spent-not-restored') throw new CardError('payment-lost', 'NOT PAID: this card had signed this sale’s payment earlier, and its mint says the pieces are spent but gives nothing back for it. It is kept, reported, and asked of the mint again at each settle.', { signed: true, paymentId: row.id, why: SPENT_NOT_RESTORED, amount: row.plan ? row.plan.sum : row.amount });
        else if (row && !row.extra) throw new CardError('swap-lost', 'This card had signed this sale’s payment earlier; it was had back, and its mint has not taken it yet. It is kept and finished by settle; do not take another payment for this sale.', { signed: true, entry: mine.id });
        else throw new CardError('same-sale', 'An earlier payment of yours was finished; this sale was already paid; it will be returned to your card. Nothing more was taken.', { paymentId: mine.id, extra: row ? row.extra : undefined });
      } else {
        throw new CardError('unfinished', 'An earlier payment of this card was finished first. Tap the card again for this one. Nothing was taken for it.', { sales: claims.signed.map((c) => c.sale) });
      }
    }
    if (!recovered) {
      if (!(await live())) throw new CardError('same-sale', 'This sale has been paid already, or waits for a payment that may have been signed. Nothing was taken.');
      // a claim of this sale by this card whose pieces are gone from it: this card may have paid the sale already
      if (await openClaimOfSale(card, j, sale.sale.id, first.key, first.pieces)) throw new CardError('same-sale', 'This card may have paid this sale already (a payment it may have signed is not had yet). Nothing was taken.');
      proven = await card.prove(first.pieces);
      owedOpenings = first.info.changeDue ? (await card.readOpenings()).length : 0;
    }
  } catch (e) {
    addTiming();
    await endTap({ error: e instanceof CardError ? e.message : 'The card could not be read.' });
    return fail(e);
  }
  addTiming();
  await endTap({ message: 'Done.' });
  if (recovered) { stage('paid'); return recovered; }
  proven = proven!;
  log('read: software ' + first.version + ', format ' + first.format + ', ' + first.pieces.length + ' piece(s)');

  try {
    if (/\.onion$/i.test(hostOf(first.mint)) && !cashuCard.c.allowOnion) {
      throw new CardError('onion', 'This card’s money is at a mint reached only over Tor (' + hostOf(first.mint) + '). Nothing was taken.');
    }
    stage('confirming');
    const accepts = await cashuCard.accepts();
    if (!accepts) throw new CardError('payout-silent', 'The payout has not answered for ten minutes, so nothing can be placed. Nothing was asked of the card.');
    const cardMint = norm(first.mint);
    /* The card names its mint; nothing is fetched from it before the payout's list of mints has it, and only over https (an
     * .onion over http where the integrator allows onions: Tor carries it). */
    const acceptedAs = accepts.mints.find((m) => sameMint(m, cardMint));
    if (!acceptedAs) {
      throw new CardError('mint-not-accepted', 'This card’s money is at ' + hostOf(first.mint) + ', which this receiver does not take. Nothing was taken.');
    }
    if (!mintReachable(cardMint, !!cashuCard.c.allowOnion)) {
      throw new CardError('mint-not-accepted', 'This card names its mint without https (' + hostOf(first.mint) + '), so this receiver does not reach it. Nothing was taken.');
    }
    const mint = cashuCard.mint(first.mint);
    const kit = l.offline ? currentOfflineKit(await l.offline(cardMint), cardMint, cashuCard.now()) : null;
    const keys = async (id: string): Promise<KeysetKeys> => {
      if (!kit) return mint.keys(id);
      const key = kit.keysets.find(k => k.id === id);
      if (!key) throw new CardError('refused', 'Refresh offline payments for this mint before accepting this card.');
      return key;
    };
    let keysets: KeysetInfo[], info: { nuts: Record<string, unknown> };
    try {
      if (kit) { keysets = kit.keysets; info = { nuts: { '12': { supported: true }, '9': { supported: true } } }; }
      else [keysets, info] = await Promise.all([mint.keysets(true), mint.info()]);
    } catch (e) {
      throw new CardError('mint', 'Could not reach ' + hostOf(first.mint) + ', where this card’s money is. Nothing was taken.', { cause: String((e as Error).message) });
    }
    if (!supports(info, '12')) {
      throw new CardError('mint-not-accepted', hostOf(first.mint) + ' does not prove its signatures (NUT-12), so this receiver does not take its money. Nothing was taken.');
    }
    // the mint's proof kept with each piece, checked before any piece is counted or paid with
    const ids = keysets.map((k) => k.id);
    const wanted = Array.from(new Set(proven.pieces.map((p) => fullId(ids, p.keyset)).filter(Boolean)));
    // a keyset's keys the mint could not be asked for is the mint unreachable, never "not enough" (card-rust's distinction);
    // one the mint refuses (unknown to it) leaves its pieces unchecked
    // keys that do not match their keyset id (ts-card-2) are the mint refused by name, never the mint unreachable
    const mismatched = () => new CardError('mint-not-accepted', hostOf(first.mint) + ' gives keys that do not match their keyset id, so this receiver does not take its money. Nothing was taken.');
    const keysOf = await Promise.all(wanted.map((id) => keys(id).catch((err) => {
      if (err instanceof KeysetMismatchError) throw mismatched();
      if (err instanceof MintHttpError && err.refused) return null;
      throw new CardError('mint', 'Could not reach ' + hostOf(first.mint) + ', where this card’s money is, for its keys. Nothing was taken.', { cause: String((err as Error).message) });
    })));
    const checks = checkDleqs(proven.pieces, keysOf.filter((k): k is KeysetKeys => !!k));
    const checked: CheckedPiece[] = proven.pieces.map((p, k) => Object.assign({}, p, { check: checks[k] }));
    const bad = checked.filter((p) => p.check !== 'ok');
    if (bad.length) log(bad.length + ' piece(s) on the card have no mint proof that holds; they are left out and not counted');
    const balanceOf = (u: Unit) => usablePieces(first, checked, u, keysets, nowSec());
    let unit: Unit = first.unit;
    const both = balanceOf('sat').checked > 0 && balanceOf('usd').checked > 0;
    if (both && l.chooseUnit) unit = await l.chooseUnit({ sat: balanceOf('sat').checked, usd: balanceOf('usd').checked });
    else if (!(balanceOf(unit).checked > 0) && balanceOf(unit === 'sat' ? 'usd' : 'sat').checked > 0) unit = unit === 'sat' ? 'usd' : 'sat';
    if (!(accepts.units[acceptedAs] || []).includes(unit)) {
      throw new CardError('mint-not-accepted', 'This card’s money is at ' + hostOf(first.mint) + ', which this receiver does not take. Nothing was taken.');
    }
    const price = unit === 'sat' ? sale.sale.sats : sale.sale.cents;
    if (!price) throw new CardError('unit-not-priced', 'This sale has no price in ' + unitWord(unit) + ', the currency on this card. Nothing was taken.');
    // a keyset of the paying unit asking more than one unit an input (PPK_MOST): the mint is refused by name, as card-rust does
    const dear = keysets.find((k) => k.unit === unit && (k.inputFeePpk || 0) > PPK_MOST);
    if (dear) {
      throw new CardError('mint-fee', hostOf(first.mint) + ' asks a fee of ' + dear.inputFeePpk + ' ppk, over the 1000 this receiver takes. Nothing was taken.', { ppk: dear.inputFeePpk });
    }
    const active = keysets.filter((k) => k.unit === unit && k.active).sort((a, b) => (a.inputFeePpk || 0) - (b.inputFeePpk || 0))[0];
    if (!active) throw new CardError('mint-lacks-unit', hostOf(first.mint) + ' does not issue ' + (unit === 'usd' ? 'dollar' : 'bitcoin') + ' ecash now, so this card cannot pay here.');
    const activeKeys = await keys(active.id).catch((err) => {
      if (err instanceof KeysetMismatchError) throw mismatched();
      throw err;
    });
    const top = Math.max(...Object.keys(activeKeys.keys).map(Number).filter((n) => n > 0));
    if (await cashuCard.overMost(cardMint, unit, price, binary(price, top).length)) {
      throw new CardError('over-most', 'More would wait to be delivered than this receiver lets wait. Nothing was taken.');
    }
    if (!(await live())) throw new CardError('same-sale', 'This sale has been paid already, or its payment is still being finished. Nothing was taken.');
    const want = price;
    // the card's own change only at a mint that proves its signatures and answers again by B_ (NUT-12 and NUT-09), in a
    // keyset the card was taught, with every amount's key known
    const mintMayChange = !kit && supports(info, '12') && supports(info, '9');
    const options = (read: CardRead, owed: number) => ({
      canChange: mintMayChange && changeKeyset(read, active.id, unit),
      free: Math.max(0, CARD_OPENINGS - owed), maxCardChange: Math.max(0, Math.min(cashuCard.c.maxCardChange ?? CARD_OPENINGS, CARD_OPENINGS)), top,
      leftoverOk: !kit && cashuCard.c.leftoverByPin !== false && read.pinSet && read.info.paidList && !read.info.locked,
      room: read.info.empty, ppk: active.inputFeePpk || 0,
    });
    /* The mint's word that each piece is unspent (NUT-07), asked here, between the taps, so that the confirmation is right: a
     * piece spent or pending is left out, never counted and never signed for in a group with good ones. Asked again at tap 2
     * just before BEGIN. */
    const bal = balanceOf(unit);
    const freshAt1 = kit ? await offlinePieces(bal.usable, await j.list(), cardMint, l) : await unspentAtMint(mint, bal.usable, null, log);
    if (kit) checkOfflineCapacity(await j.list(), want);
    const spentAt1 = sumOf(bal.usable) - sumOf(freshAt1);
    const balance = bal.checked - spentAt1;
    const choice = chooseChange(freshAt1, want, options(first, owedOpenings));
    const minFee = choice ? choice.pick.fee : 0;
    if (!choice) {
      const pick = choosePieces(freshAt1, want);
      // pieces that would pay, but more than one signature takes: too many pieces (X2), never needs-exact or not-enough
      if (pick && pick.pieces.length > CHANGE_PIECES_MOST) {
        throw new CardError('too-many', 'The card holds enough, but in more pieces than one payment can take. Nothing was taken.', { balance, total: want, unit, pieces: pick.pieces.length });
      }
      if (pick) {
        throw new CardError('needs-exact', 'The card holds no pieces that pay this exactly, cannot make this change itself, and what is left over cannot be written back to it. Nothing was taken.', { unit });
      }
      // the balance of one date covers the price, but no choice of pieces one signature takes does: too many pieces (X2)
      const byDate = new Map<number, number>();
      for (const x of freshAt1) byDate.set(x.date || 0, (byDate.get(x.date || 0) || 0) + x.amount);
      if (Math.max(0, ...byDate.values()) >= want) {
        throw new CardError('too-many', 'The card holds enough, but in more pieces than one payment can take. Nothing was taken.', { balance, total: want, unit });
      }
      throw new CardError('not-enough', 'The card holds ' + balance + ' ' + unitWord(unit) + ' that this reader could check'
        + (bal.unchecked + spentAt1 ? ' (and ' + (bal.unchecked + spentAt1) + ' it could not, or the mint says are spent)' : '') + ', and this needs ' + want + ' with its fee.', { balance, unchecked: bal.unchecked + spentAt1, total: want, unit });
    }
    // THE CARD PAYS: the price, the mint's fee on the card's pieces, and what is kept (named on its own as well)
    const total = want + minFee + choice.kept;
    /* What the holder is shown of a choice, and what tap 2 is held to: how the overpay goes back, what goes back, what is
     * kept, and why the PIN is wanted. */
    const shownOf = (c: ChangeChoice, read: CardRead) => {
      const forLeftover = c.leftover > 0;
      const pinFor: CardConfirmation['pinFor'] = forLeftover ? 'leftover' : needsPin(read, c.pick.sum, unit) ? 'allowance' : null;
      const change: CardConfirmation['change'] = c.mode === 'exact' || c.mode === 'kept' ? 'none' : c.mode;
      return { mode: c.mode, change, changeAmount: c.cardChange + c.leftover, cardChange: c.cardChange, leftover: c.leftover, kept: c.kept, pinFor };
    };
    if (kit && choice.mode !== 'exact') throw new CardError('needs-exact', 'Offline sales need exact pieces including the mint fee. Try another amount or take this payment online.');
    const shown = shownOf(choice, first);
    const forLeftover = shown.pinFor === 'leftover';
    const pinNeeded = shown.pinFor !== null;

    /* ---- the confirmation between the taps ---- */
    const decision = await l.confirm({
      price, unit, inputFees: minFee, total, balance, unchecked: bal.unchecked + spentAt1, mint: first.mint,
      pinNeeded, pinFor: shown.pinFor, change: shown.change, changeAmount: shown.changeAmount, cardChange: shown.cardChange,
      leftover: shown.leftover, kept: shown.kept, version: first.version, design: first.design,
    });
    if (!decision || !decision.pay) throw new CardError('declined', 'The payer did not accept. Nothing was taken.');
    let pin = decision.pin || '';
    if (pinNeeded && !pin && l.askPin) { stage('pin'); pin = (await l.askPin({ wrong: false, tries: first.info.owner ? first.info.tries : null, why: forLeftover ? 'leftover' : 'allowance' })) || ''; }
    if (pinNeeded && !pin) {
      if (forLeftover) throw new CardError('declined', 'The PIN was not given for the change to go back onto the card, so nothing was taken.');
      throw new CardError('pin-needed', 'Card needs PIN entered.');
    }
    // the sale may have been paid by the wallet's own Lightning while the holder decided
    if (!(await live())) throw new CardError('same-sale', 'This sale has been paid already, or its payment is still being finished. Nothing was taken.');

    /* Tap 2, again on a wrong PIN, a PIN the card wants after all (asked before BEGIN where only the allowance changed, or
     * after a SIGN refused with nothing burned), or once more after a 6F00 (the card's signature failed its own check). A try
     * whose SIGN never went out is begun again in the same row; one whose SIGN went out keeps its row (its claim) and the next
     * try has a row of its own. */
    let e!: PaymentRow;
    const newRow = (): PaymentRow => ({
      kind: 'payment', id: 'pay:' + hexOf(randomBytes(16)), sale: sale.sale.id, how: 'card', state: 'none', step: 'planned',
      at: cashuCard.now(), mint: cardMint, unit, amount: price, fee: minFee,
      ...(kit ? { offline: true as const } : {}),
      card: { key: first.key, mint: first.mint, unit, version: first.version, format: first.format }, total,
    });
    let faults = 0;
    // the rows this payment's own tries made (a try whose SIGN went out keeps its row): only these may stand beside a new SIGN
    const ownTries = new Set<string>();
    for (let attempt = 0; ; attempt++) {
      // a try begun again (a PIN asked again, a 6F00) asks again whether the sale still takes a payment: closed meanwhile, no SIGN
      if (attempt > 0 && !(await live())) throw new CardError('same-sale', 'This sale has been paid already, or its payment is still being finished. Nothing was taken.');
      // a retry whose SIGN never went out takes the same row again; one whose SIGN went out keeps its row (its claim)
      const reuse = attempt > 0 && (e.step === 'planned' || e.step === 'abandoned');
      const id = reuse ? e.id : '';
      e = newRow();
      if (id) e.id = id;
      ownTries.add(e.id);
      cashuCard.working.add(e.id);
      try {
        await tapTwo(e, pin);
        break;
      } catch (err) {
        const ce = err instanceof CardError ? err : null;
        const freeAgain = (e.step as PaymentRow['step']) !== 'sign-asked' && (e.step as PaymentRow['step']) !== 'signed' && (e.step as PaymentRow['step']) !== 'swapped';
        /* L4: a SIGN refused for want of the PIN with the PIN given in this tap (a relay's word: the card had it), the pieces read
         * as before: stopped here, `pin-needed`, the claim kept (`released`), never a second SIGN for this sale (card-rust's) */
        const pinRefusedAtSign = !!(ce && ce.details.letGo && pin);
        if (ce && freeAgain && (ce.kind === 'pin-needed' || ce.kind === 'wrong-pin') && attempt < 4 && !pinRefusedAtSign) {
          await endTap({ message: 'Enter the card’s PIN' });
          stage('pin');
          // asked for what the holder confirmed it for (a leftover's PIN as such), or for the allowance
          const again = l.askPin ? await l.askPin({ wrong: ce.kind === 'wrong-pin', tries: (ce.details.tries as number) ?? null, why: shown.pinFor ?? 'allowance' }) : null;
          if (again) { pin = again; continue; }
          /* L6 (the caller table): a leftover's PIN not given is `declined`; the allowance's PIN not given is `pin-needed` */
          if (ce.kind === 'pin-needed' && l.askPin && shown.pinFor === 'leftover') err = new CardError('declined', 'The PIN was not given for the change to go back onto the card, so nothing was taken.', { sw: ce.sw });
        } else if (ce && freeAgain && ce.sw === '6f00' && ce.details.letGo && faults < 1) {
          faults += 1;
          await endTap({ error: 'Hold the card to the phone again.' });
          continue;
        }
        await endTap({ error: (err instanceof CardError && err.message) || 'The card could not pay.' });
        throw err;
      } finally {
        cashuCard.working.delete(e.id);
      }
    }

    async function tapTwo(e: PaymentRow, pinNow: string): Promise<void> {
      stage('reading');
      if (t.begin) await t.begin('Hold the card to the phone again.');
      contactAt = Date.now();
      card.newTap();
      try {
        const again = await card.read(cashuCard.c.clock ?? null, { whole: false });
        if (again.key !== first.key) throw new CardError('other-card', 'That is not the card read before. Nothing was taken from it.');
        if (await openClaimOfSale(card, j, sale.sale.id, first.key, again.pieces)) throw new CardError('same-sale', 'This card may have paid this sale already (a payment it may have signed is not had yet). Nothing was taken.');
        /* Round 8: no new SIGN for a sale while a claim of it by this card from an earlier tap stands (SIGN went out, the
         * signature not had), whatever this tap's reads say: a relay can replay reads from before the card signed. The claim is
         * asked again at the card's next tap and settled with the mint; until then the sale is paid another way. */
        if (claimsOf(await j.list(), first.key).some((x) => x.sale === sale.sale.id && isClaim(x) && !ownTries.has(x.id))) {
          throw new CardError('same-sale', 'This card has a payment of this sale it may have signed that is not had yet; no second one is begun until it is. Nothing was taken: pay this sale another way, or tap the card again later.');
        }
        const owedNow = again.info.changeDue ? (await card.readOpenings()).length : 0;
        // only the pieces proven in the first tap, still where they were and as they were listed
        const before = new Map(checked.map((p) => [p.i, p]));
        const still: CheckedPiece[] = again.pieces.map((p) => before.get(p.i))
          .filter((p): p is CheckedPiece => !!p && again.pieces.some((q) => q.i === p.i && q.keyset === p.keyset && q.amount === p.amount && q.date === p.date));
        const listedNow = usablePieces(again, still, unit, keysets, nowSec()).usable;
        /* NUT-07 again, just before BEGIN: a piece the mint says is spent (or pending) is left out, so that it never takes good
         * pieces down with it in one signature. Its time is the card's work in this tap. */
        const fresh = kit ? await offlinePieces(listedNow, await j.list(), cardMint, l) : await unspentAtMint(mint, listedNow, card, log);
        /* and the keyset the outputs are made in still active: the card's signature binds them, so a keyset retired between
         * SIGN and the swap would burn the payment for good (the window is narrowed to this tap's seconds) */
        if (kit) {
          currentOfflineKit(kit, cardMint, cashuCard.now());
          await card.authenticate();
        } else await stillActive(mint, active.id, card);
        const got = chooseChange(fresh, want, options(again, owedNow));
        if (!got) throw new CardError('card-changed', 'The card does not hold what pays this now (its pieces are not as they were, or the mint says one is spent now). Nothing was taken.');
        if (got.pick.fee > minFee) {
          throw new CardError('fee-changed', 'The card’s mint would charge more on these pieces than was shown. Nothing was taken.', { fee: got.pick.fee, shown: minFee });
        }
        /* held to what the holder confirmed: how the overpay goes back, what goes back, what is kept, and the PIN's reason; the
         * one change allowed is the allowance's PIN wanted now where none was (the amount and the shape the same): asked for
         * before BEGIN, and declining it takes nothing */
        const now = shownOf(got, again);
        const allowanceNow = shown.pinFor === null && now.pinFor === 'allowance';
        if (now.mode !== shown.mode || now.cardChange !== shown.cardChange || now.leftover !== shown.leftover || now.kept !== shown.kept
            || (now.pinFor !== shown.pinFor && !allowanceNow)) {
          throw new CardError('plan-changed', 'The card reads differently from when this payment was confirmed, so it would pay in another way than was shown. Nothing was taken: start again to confirm it.', { shown, now });
        }
        if (!pinNow && (got.leftover > 0 || needsPin(again, got.pick.sum, unit))) throw new CardError('pin-needed', 'Card needs PIN entered.', { reason: allowanceNow ? 'allowance' : undefined });
        const chosen = got.pick.pieces;
        // made whole again, and held to what was proven: the same nonce and C at the same place
        const whole = chosen.map((p) => Object.assign({}, p, { nonce: '', C: '', bare: true }));
        await card.fill(whole);
        if (whole.some((w, k) => w.nonce !== chosen[k].nonce || w.C !== chosen[k].C)) {
          throw new CardError('card-changed', 'The card’s pieces are not the ones checked before. Nothing was taken.');
        }
        if (pinNow) await card.verifyPin(pinNow, (n) => stage('keep-holding', { held: n }));
        const date = chosen[0].date || 0;
        const keys = proven.dates.get(date)!;
        e.card!.date = date;
        e.card!.refundKey = again.record.refundKey || '';
        e.card!.dateKey = keys.key;
        e.card!.dateRefund = keys.refund;
        e.card!.t = keys.t;
        e.card!.pinUsed = !!pinNow;
        e.card!.takesPieces = !!again.info.paidList && !again.info.locked;
        e.fee = got.pick.fee;
        const back = got.pick.net - want;

        /* The swap, set out before the card is asked: the receiver's own outputs (the price, and what is too small to be worth
         * its fee), then, for a leftover, the pieces locked to the card's keys of this date; then the card's own change. Every
         * amount the mint is to sign has a key in the keyset (a keyset lacking a power of two is refused here, before SIGN:
         * signed, the swap could only be refused and the card's pieces burned). */
        const makePlan = (choice: ChangeChoice): PlanJson => {
          const ownAmounts = binary(want + choice.kept, top);
          if (ownAmounts.concat(choice.leftoverPieces).some((a) => !/^0[23][0-9a-f]{64}$/.test(activeKeys.keys[String(a)] || ''))) {
            throw new CardError('refused', 'The mint lists no key for an amount of this payment. Nothing was taken.');
          }
          const ownOuts = ownAmounts.map((a) => freshOutput(a, active.id));
          const restOuts = choice.leftoverPieces.map((a) => cardOutput(a, active.id, e.card!));
          const inputs = choice.pick.pieces.map((p) => ({ id: p.id, amount: p.amount, C: p.C, slot: p.i, secret: (p as unknown as ProvenPiece).secret }));
          return { keyset: active.id, inputs, own: ownOuts.concat(restOuts), ownCount: ownOuts.length,
                   change: choice.changeAmts.map((a) => ({ amount: a, B_: '', K: activeKeys.keys[String(a)] || '' })),
                   sum: choice.pick.sum, fee: choice.pick.fee, net: choice.pick.net, want, digest: '' };
        };
        let choice = got;
        if (choice.changeAmts.some((a) => !/^0[23][0-9a-f]{64}$/.test(activeKeys.keys[String(a)] || ''))) {
          throw new CardError('refused', 'The mint lists no key for an amount of this change. Nothing was taken.');
        }
        let plan = makePlan(choice);
        e.plan = plan;
        e.step = 'planned';
        e.state = 'none';
        e.why = choice.mode;
        await j.write(e);

        stage('signing');
        const sign = async () => card.signPayment({
          places: plan.inputs.map((p) => p.slot), sum: plan.sum, t: keys.t, inputs: plan.inputs,
          outputs: plan.own.map((x) => ({ amount: x.amount, B_: x.B_ })), keyset: active.id,
          change: plan.change.map((c) => ({ amount: c.amount, K: c.K })),
          onChange: (i, n) => stage('making-change', { i, n }),
          afterChange: async (k, B_) => { plan.change[k].B_ = B_; await j.write(e); },
          beforeSign: async (digest) => {
            if (kit) {
              currentOfflineKit(kit, cardMint, cashuCard.now());
              checkOfflineCapacity(await j.list(), want);
            }
            signSent = true; plan.digest = digest; e.step = 'sign-asked'; e.state = 'taking'; e.claim = { misses: 0, since: cashuCard.now() }; await j.write(e); stage('signing'); },
          onWait: (polls, tm) => stage('waiting', { polls, waitMs: tm.waitMs, workMs: tm.workMs }),
        });
        let signed;
        try {
          signed = await sign();
          if ('noOpening' in signed) {
            // the card has no opening free, no keys for the keyset, or no loads left today: begun again without its change
            log('the card could not make its change; the payment is begun again without it');
            /* exact pieces instead: nothing goes back and nothing is kept, and the card pays no more than was shown (this
             * one change of plan after the confirmation is allowed, as it takes nothing the holder was not shown) */
            const exact = chooseChange(fresh, want, Object.assign(options(again, owedNow), { canChange: false, leftoverOk: false }));
            if (exact && exact.mode === 'exact' && exact.pick.fee <= minFee) choice = exact;
            else throw new CardError('needs-exact', 'The card could not make its change now, and holds no pieces that pay this exactly. Nothing was taken.');
            plan = makePlan(choice);
            e.plan = plan;
            e.why = choice.mode;
            await j.write(e);
            signed = await sign();
            if ('noOpening' in signed) throw new CardError('refused', 'The card would not make the payment.');
          }
        } catch (err) {
          /* After a SIGN went out: let go only where the card refused with nothing burned AND showed every piece unspent in
           * this tap (`letGo`), the claim kept; else kept at sign-asked, asked again at the card's next tap. Before SIGN:
           * nothing signed, abandoned. */
          const ce = err instanceof CardError ? err : null;
          if ((e.step as PaymentRow['step']) === 'sign-asked') {
            if (ce && ce.details.letGo) { e.step = 'released'; e.state = 'none'; e.why = ce.sw || ce.kind; }
            else e.why = ce ? String(ce.details.why || ce.kind) : 'interrupted';
          } else { e.step = 'abandoned'; e.state = 'none'; e.why = String((err as Error).message); }
          await j.write(e);
          throw err;
        }
        e.signature = signed.signature;
        e.step = 'signed';
        e.state = 'taking';
        delete e.why;
        { const gone = new Set(plan.inputs.map((p) => p.slot));
          e.card!.held = again.pieces.filter((p) => !gone.has(p.i)).map((p) => p.amount).concat(plan.change.map((c) => c.amount)); }
        await j.write(e);
        log('signed: ' + plan.inputs.length + ' piece(s), ' + plan.own.length + ' output(s) of ours, ' + plan.change.length + ' of the card’s');

        if (kit) {
          stage('remove');
          await endTap({ message: 'Saved for settlement.' });
          return;
        }
        /* ---- the swap, while the card is held for its change ---- */
        stage('verifying', { changeComing: plan.change.length > 0 || choice.leftover > 0 });
        await cardSwap(e, mint, activeKeys, cashuCard, log, true, choice.kept);
        /* landed after the sale was closed (paid another way, or withdrawn) while the card paid: the payer's, held as extra and
         * made back for the card, never paid out; its change and leftovers still go on below */
        await markExtra(e, j);
        /* The swap landed: the sale is paid. Nothing the card answers to the writes that follow (a 9000 that does not read, a
         * refusal, a relay's word) is thrown out of a paid sale: what was not written stays owed, for a later tap. */
        try {
          // the keys the change was signed with: the swap's keyset, moved where the mint retired the one the card signed for
          const changeKeys = e.plan!.keyset === activeKeys.id ? activeKeys : await mint.keys(e.plan!.keyset).catch(() => null);
          await writeChange(e, card, changeKeys, (i, n) => stage('writing-change', { i, n }), j, log);
          await j.write(e);
          const ownOn = (e.cardChange || []).filter((c) => c.written).length;
          const cx = { card, read: again, mint, journal: j, pinGiven: !!pinNow, room: Math.max(0, again.info.empty - ownOn),
                       onStep: (i: number, n: number) => stage('writing-change', { i, n }), log };
          const given = await giveBack(e, cx);
          if (back > 0 && choice.mode === 'leftover' && given.waiting) log('the leftover waits for a tap with the PIN: ' + given.waiting);
          // and what earlier payments here owe this card, at the same tap
          if (!given.gone) await giveBackOthers(j, e.card!.key, e.id, cx);
        } catch (err) {
          if (!(err instanceof CardError)) {
            // a journal that cannot be written is not the card's word: the caller must hear of it
            const fresh = (await j.read(e.id).catch(() => null)) as PaymentRow | null;
            if (!fresh) throw err;
          }
          log('what is owed to the card could not all be written in this tap; it stays owed for a later tap: ' + String((err as Error).message || err));
          const now = (await j.read(e.id)) as PaymentRow | null;
          if (now) Object.assign(e, now);
        }
        stage('remove');
        await endTap({ message: 'Done.' });
      } finally {
        addTiming();
        card.newTap();
      }
    }
    e.timing = Object.assign({}, timing);
    await j.write(e);
    if (e.extra) {
      throw new CardError('same-sale', e.extra === EXTRA_LATE ? 'This sale was withdrawn while the card paid; this payment will be returned to your card.'
        : 'This sale was already paid; this payment will be returned to your card.', { paymentId: e.id, extra: e.extra, signed: true });
    }
    if (kit && e.step === 'signed' && e.state === 'taking') return paymentOf(e);
    if (e.state !== 'held') {
      throw new CardError('bad-signature', 'The mint’s signature on what it gave for this payment could not be checked. It is kept, not counted as paid, and asked of the mint again at each settle; do not take another payment for this sale.', { signed: true, by: 'mint', paymentId: e.id });
    }
    stage('paid');
    return paymentOf(e);
  } catch (err) {
    return fail(err);
  }
}

/** Never accept an input this till already has a signed or potentially signed payment for. */
async function offlinePieces(pieces: Usable[], rows: Row[], mint: string, listener: CardListener): Promise<Usable[]> {
  const used = new Set<string>();
  for (const e of paymentsOf(rows)) {
    if (e.step === 'planned' || e.step === 'abandoned') continue;
    for (const input of e.plan?.inputs ?? []) used.add(input.secret);
  }
  const fresh = pieces.filter(p => !used.has((p as ProvenPiece & Usable).secret));
  if (!listener.archivedOfflineInputs || !fresh.length) return fresh;
  const candidates = fresh.map(p => offlineInputFingerprint((p as ProvenPiece & Usable).secret));
  const archived = new Set(await listener.archivedOfflineInputs(mint, candidates));
  return fresh.filter((_, i) => !archived.has(candidates[i]));
}

/** The pieces the mint says are unspent (NUT-07), in one call, its time counted as the card's work in this tap. A piece spent
 * or pending is left out. The mint not answering refuses the payment with nothing taken. */
async function unspentAtMint(mint: MintClient, pieces: Usable[], card: CardSession | null, log: (l: string) => void): Promise<Usable[]> {
  if (!pieces.length) return pieces;
  const ys = pieces.map((p) => hashToCurve(new TextEncoder().encode((p as unknown as ProvenPiece).secret)).toHex(true));
  const at = Date.now();
  let states: Array<{ Y: string; state: string }>;
  try {
    states = await mint.checkState(ys);
  } catch (e) {
    throw new CardError('mint', 'Could not ask ' + hostOf(mint.url) + ' whether the card’s pieces are unspent. Nothing was taken.', { cause: String((e as Error).message) });
  } finally {
    if (card) card.timing.workMs += Math.max(0, Date.now() - at);
  }
  const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), String(x.state)]));
  /* At tap 2 (`card` given) an answer that names no state for a piece asked is not known, not "spent": the payment is refused
   * with nothing taken (as card-rust's CardChanged), never paid from a choice made around a hole in the mint's answer. */
  if (card && ys.some((y) => !by.has(y))) {
    throw new CardError('plan-changed', 'The mint did not say whether every piece of the card is unspent, so this payment is not made. Nothing was taken: start again.', { missing: ys.filter((y) => !by.has(y)).length });
  }
  const out = pieces.filter((p, k) => by.get(ys[k]) === 'UNSPENT');
  if (out.length < pieces.length) log((pieces.length - out.length) + ' piece(s) the card lists are spent or pending at the mint; they are left out');
  return out;
}

/** The mint's keysets asked afresh just before BEGIN: the keyset the payment's outputs are made in must still be active. */
async function stillActive(mint: MintClient, id: string, card: CardSession): Promise<void> {
  const at = Date.now();
  let keysets: KeysetInfo[];
  try { keysets = await mint.keysets(true); } catch (e) {
    throw new CardError('mint', 'Could not ask ' + hostOf(mint.url) + ' for its keys just before the card signs. Nothing was taken.', { cause: String((e as Error).message) });
  } finally { card.timing.workMs += Math.max(0, Date.now() - at); }
  if (!keysets.some((k) => k.id === id && k.active)) {
    throw new CardError('keyset-changed', hostOf(mint.url) + ' changed its keys since the first tap. Nothing was taken: start the payment again.');
  }
}

/** The card's swap (resumable): sent, or its answer had back by restoring its outputs, never with other outputs. */
/** Why change owed to a card waits (`Owed.why`): the mint signed it in another keyset (named after it) than the one the card's
 * opening was made for; the holder's wallet moves the opening there (KEYSET_KEYS P1 = 3 with the key and the keyset, under the
 * PIN with the owner's grant or a held tap, in a tap that pays nothing), then a tap here writes it. */
export const CHANGE_MOVED = 'signed-in-another-keyset: ';

/** How many times one swap is moved to another keyset in one call (the mint retiring keysets twice while it is posted); past
 * it the payment waits for settle (`swap-lost`), never a loss. */
export const REKEY_MOST = 2;

/**
 * A card-signed swap whose output keyset the mint retired after SIGN, set out again in an active keyset of the unit with a key
 * for every amount (the cheapest by input fee; NUT-11's SIG_ALL message is the inputs' secrets and C and the outputs' amounts and
 * B_, no keyset, and B_ does not depend on the keyset: the card's signature holds). Every output keeps its amount and B_; the
 * receiver's and the leftover's take the new id, the card's own change its new key K (moved on the card before LOAD_CHANGE,
 * `writeChange`). The input fee is the inputs' keysets', so the swap still balances. Journalled before it is posted. `none`,
 * nothing changed, only on the mint's own answers: no other keyset of the unit is active, or none has a key for every amount.
 * `unknown`, nothing changed, where the mint did not answer for its keysets or for the keys of one that might do: never a loss
 * on that (the caller waits).
 */
async function rekeyPlan(e: PaymentRow, mint: MintClient, j: Journal, log: (l: string) => void): Promise<KeysetKeys | 'none' | 'unknown'> {
  const plan = e.plan!;
  const keysets = await mint.keysets(true).catch(() => null);
  if (!keysets) return 'unknown';
  const amounts = plan.own.map((o) => o.amount).concat(plan.change.map((c) => c.amount));
  let unknown = false;
  for (const k of keysets.filter((x) => x.unit === e.unit && x.active && x.id !== plan.keyset).sort((a, b) => (a.inputFeePpk || 0) - (b.inputFeePpk || 0))) {
    const keys = await mint.keys(k.id).catch(() => null);
    if (!keys) { unknown = true; continue; }
    if (amounts.some((a) => !keys.keys[String(a)])) continue;
    useKeyset(plan, k.id, keys);
    e.why = 'keyset-moved: ' + k.id;
    await j.write(e);
    log('the mint retired the keyset the card signed for; the same swap is posted again in its active keyset');
    return keys;
  }
  return unknown ? 'unknown' : 'none';
}

/** The plan's outputs set in keyset `id` (its `keys`): the ids of ours, the card change's K; the keyset kept in `keysets`. */
function useKeyset(plan: PlanJson, id: string, keys: KeysetKeys): void {
  const list = plan.keysets && plan.keysets.length ? plan.keysets.slice() : [plan.keyset];
  if (!list.includes(id)) list.push(id);
  plan.keysets = list;
  plan.keyset = id;
  for (const o of plan.own) o.id = id;
  for (const c of plan.change) c.K = keys.keys[String(c.amount)] || c.K;
}

async function cardSwap(e: PaymentRow, mint: MintClient, activeKeys: KeysetKeys, cashuCard: CashuCard, log: (l: string) => void, first: boolean, kept = -1, rekeyed = 0): Promise<void> {
  const plan = e.plan!;
  const j = cashuCard.c.journal;
  if (!e.signature) throw new Error('no signature');
  const inputs: ProofJson[] = plan.inputs.map((p, k) => {
    const x: ProofJson = { id: p.id, amount: p.amount, secret: p.secret, C: p.C };
    if (k === 0) x.witness = JSON.stringify({ signatures: [e.signature] });
    return x;
  });
  const outputs = plan.own.map((x) => ({ amount: x.amount, id: x.id, B_: x.B_ }))
    .concat(plan.change.map((c) => ({ amount: c.amount, id: plan.keyset, B_: c.B_ })));
  // held to the digest the card signed, before it is sent
  if (allDigest(plan.inputs, outputs) !== plan.digest) throw new CardError('refused', 'This payment’s swap could not be set out as the card signed for it, so it was not sent.', { signed: true });
  // a copy sent before may have landed: its outputs asked back first
  let sigs: BlindSignatureJson[] | null = first ? null : (e.sigs && e.sigs.length === outputs.length ? e.sigs : await restoreOutputs(mint, outputs).catch(() => null));
  /* After the card signed, no answer of the mint to the swap is final by itself (the card has burned its pieces): a refusal or a
   * lost answer is read against the mint's own word on the inputs (NUT-07) and our outputs (NUT-09) by `afterCardRefusal`. */
  const waitFor = async (why: string): Promise<never> => {
    const n = (e.retry ? e.retry.n : 0) + 1;
    e.retry = { n, last: cashuCard.now(), next: cashuCard.now() + retryWait(n) };
    e.why = 'swap-waiting: ' + why;
    await j.write(e);
    throw new CardError('swap-lost', 'The card’s mint has not taken the payment yet (' + why + '). It is kept, and tried again by settle; do not take another payment for this sale.', { signed: true, entry: e.id });
  };
  if (!sigs) {
    try {
      sigs = await mint.swap(inputs, outputs);
    } catch (err) {
      const detail = err instanceof MintHttpError ? (err.detail || 'HTTP ' + err.status) : String((err as Error).message || err);
      const after = await afterCardRefusal(mint, e, outputs, await j.list());
      if (after === 'wait') {
        /* no answer, a 5xx or a rate limit (429): the same swap again once, now, in the tap; then left for settle (card-rust
         * does the same). A refusal that names a reason is not sent again in the tap. */
        if (!(err instanceof MintHttpError) || err.status >= 500 || err.status === 429) {
          try { sigs = await mint.swap(inputs, outputs); } catch { /* left for settle */ }
        }
        if (!sigs) return waitFor(detail);
      } else if (after === 'unswappable') {
        // the outputs moved to the unit's active keyset and posted again: the card's signature names no keyset
        /* M1, M2: a mint that did not answer for its keys, or that retired its keysets again at every post (`REKEY_MOST` reposts
         * in this call), leaves the payment waiting (`swap-lost`, finished by settle), never lost: only the mint's own word that
         * no active keyset can take the outputs makes the reported loss */
        const moved = rekeyed < REKEY_MOST ? await rekeyPlan(e, mint, j, log) : 'again';
        if (typeof moved === 'object') return cardSwap(e, mint, moved, cashuCard, log, first, kept, rekeyed + 1);
        if (moved === 'unknown') return waitFor('the mint did not answer for its keysets after it retired the one signed for');
        if (moved === 'again') return waitFor('the mint retired its keysets again as the swap was posted');
        e.signedUnswapped = inputs;
        e.step = 'refused';
        e.state = 'lost';
        e.why = LOSS_UNSWAPPABLE;
        delete e.retry;
        await j.write(e);
        log('the card signed and the mint retired the keyset of the outputs it signed for: the payment cannot be swapped by anyone');
        throw new CardError('payment-lost', 'The card signed this payment, but its mint retired the keys the payment was made for while it signed, so it can never be taken: the card’s pieces (' + plan.sum + ') are lost. The signed swap is kept for support.', { signed: true, paymentId: e.id, why: LOSS_UNSWAPPABLE, amount: plan.sum });
      } else if (after === 'ours') {
        closeSpent(e, after);
        await j.write(e);
        throw new CardError('payment-lost', 'The card’s pieces of this payment were taken by another payment of this till. Nothing more is owed.', { signed: true, paymentId: e.id, why: e.why });
      } else if (after === 'elsewhere') {
        notRestored(e, cashuCard.now());
        await j.write(e);
        log('the mint says the card’s pieces are spent and gives nothing back for our outputs: reported, and asked again at settle');
        throw new CardError('payment-lost', 'NOT PAID: the card’s mint says the pieces of this payment are spent but gives back nothing for it. That is the mint’s fault (the card signed for this till’s outputs only): it is kept, reported, and asked of the mint again at each settle.', { signed: true, paymentId: e.id, why: SPENT_NOT_RESTORED, amount: plan.sum });
      } else if (after === 'signing') {
        return waitFor(detail);
      } else sigs = after;
    }
  }
  if (!sigs || sigs.length !== outputs.length) throw new CardError('mint', 'The mint did not sign every output.', { signed: true });
  await landCard(e, sigs, mint, activeKeys, cashuCard, log, kept);
}

/** A card payment's swap landed (its signatures in the outputs' order): journalled, the receiver's pieces checked, the
 * leftover and the card's own change set owed. */
async function landCard(e: PaymentRow, sigs: BlindSignatureJson[], mint: MintClient, activeKeys: KeysetKeys, cashuCard: CashuCard, log: (l: string) => void, kept: number): Promise<void> {
  const plan = e.plan!;
  const j = cashuCard.c.journal;
  /* signatures restored by B_ under another keyset the swap was set out in (an earlier post landed after all): the plan goes
   * back to that keyset, so every output is read and unblinded under the keys it was signed with */
  const signedIn = sigs.length && sigs.every((x) => x && x.id === sigs[0].id) ? sigs[0].id : '';
  if (signedIn && signedIn !== plan.keyset && (plan.keysets || []).includes(signedIn)) {
    const keys = await mint.keys(signedIn);
    useKeyset(plan, signedIn, keys);
    activeKeys = keys;
    log('the swap had landed in an earlier keyset it was set out in; read under that keyset');
  }
  const outputs = plan.own.map((x) => ({ amount: x.amount, id: x.id, B_: x.B_ }))
    .concat(plan.change.map((c) => ({ amount: c.amount, id: plan.keyset, B_: c.B_ })));
  /* The swap landed: its signatures are journalled at once, before anything is read from them, so that nothing that breaks
   * after (a signature that does not read, a crash) can lose what the mint gave. A signature with no DLEQ (the receiver's,
   * the leftover's or the card's own change) is asked for again by its B_ (NUT-09), all in one call, before it is called bad. */
  e.sigs = sigs;
  delete e.retry;
  await j.write(e);
  sigs = await withDleqs(mint, outputs, sigs);
  e.sigs = sigs;
  const ownOuts = plan.own.slice(0, plan.ownCount);
  const own = ownProofs(ownOuts, sigs.slice(0, plan.ownCount), activeKeys);
  /* A leftover came out of the swap locked to the card: its pieces, with the mint's proof (checked), owed to the card in the
   * same journal write as the swap itself, so nothing that breaks after the swap can lose it. */
  if (!(e.owed || []).some((l) => l.state !== 'kept')) {
    const rest = plan.own.slice(plan.ownCount) as Array<OutputSecret & { nonce: string; date: number }>;
    lockedLot(e, rest.map((x, k) => pieceOf(x, sigs![plan.ownCount + k], activeKeys)));
  }
  const keptNow = kept >= 0 ? kept : sumOf(ownOuts) - plan.want;
  if (keptNow > 0 && !(e.owed || []).some((l) => l.state === 'kept')) keptLot(e, keptNow);
  /* The card's own change: one that still does not read, or has no DLEQ for the card to check, is put apart, never sent. */
  const changeSigs = plan.change.map((c, k) => sigs![plan.own.length + k]);
  e.cardChange = plan.change.map((c, k) => {
    const read = readSig(changeSigs[k], c.amount, plan.keyset);
    return read && read.dleq ? { amount: c.amount, B_: c.B_, K: c.K, C_: changeSigs[k].C_, dleq: read.dleq, written: false }
      : { amount: c.amount, B_: c.B_, K: c.K, C_: '', dleq: null, written: false, bad: true as const };
  });
  e.step = 'swapped';
  if (!own) {
    /* The mint swapped, and its signature on the receiver's pieces cannot be checked (no DLEQ even asked again, or one that
     * does not hold): never PAID and never delivered, but never dropped. The row stays `taking`, why `bad-signature`, with
     * the pieces as unblinded (`unchecked`) and the signatures (`sigs`) kept; `settle` asks the mint again by B_ each time,
     * and the owner may take them out by hand (`export`). The sale is not paid twice meanwhile. */
    e.state = 'taking';
    e.why = 'bad-signature';
    e.unchecked = uncheckedOf(ownOuts, sigs.slice(0, plan.ownCount), activeKeys);
    log('the mint’s DLEQ is missing or does not hold on a piece it gave the receiver; the payment is kept, not held');
  } else {
    e.proofs = own;
    delete e.unchecked;
    e.state = 'held';
    e.heldAt = cashuCard.now();
    const accepts = await cashuCard.accepts();
    if (accepts && e.amount < (accepts.least[e.unit] || 0)) e.why = 'under-least';
    else delete e.why;
  }
  await j.write(e);
  // claims of this card whose pieces this swap spent can never be swapped: closed, silently (the journal's own evidence)
  const rows = await j.list();
  for (const c of claimsOf(rows, e.card!.key)) if (c.id !== e.id && spentByAnother(rows, c)) { closeSpent(c, 'ours'); await j.write(c); }
}

/** Why a card payment the mint can never take is a loss told to the caller: the card signed, and the keyset of the outputs it
 * signed for was retired before the swap (SIG_ALL binds those outputs): its pieces are spent on the card and nobody can swap
 * them. */
export const LOSS_UNSWAPPABLE = 'card-burned-unswappable';
/** Why a card payment or claim was closed, by an earlier version, because the mint showed its pieces spent by something this
 * journal did not do. Such a row is read as `spent-not-restored` now. */
export const SPENT_ELSEWHERE = 'spent-elsewhere';
/** Why a card payment or claim is kept as a loss told: the mint shows every input spent and gives nothing back for our outputs,
 * and no payment of this journal spent them. Never final: asked again at `settle`. */
export const SPENT_NOT_RESTORED = 'spent-not-restored';
/** Why a payment is `exported`: taken out by hand (card-rust's words). */
export const EXPORTED = 'taken out by hand';
/** Why a claim was closed because another payment of this journal spent its pieces (nothing was lost). */
export const SPENT_BY_ANOTHER = 'spent-by-another';

/** How long a signed swap the mint has not taken waits before `settle` tries it again after its `n`-th try: none after the
 * first (the next settle tries it), then 60 s, doubling, at most an hour (card-rust's). */
export function retryWait(n: number): number {
  return n <= 1 ? 0 : Math.min(60_000 * 2 ** (n - 2), RETRY_MOST_MS);
}
/** The longest any wait of this library lasts, in wall time as the clock reads now (an hour). */
export const RETRY_MOST_MS = 3_600_000;

/**
 * Whether a wait kept as `{ n, last }` (tries so far, when the last was) is over at `now`: `last + retryWait(n)`. A clock put
 * back (`now` before `last`) or a wait that would end more than `RETRY_MOST_MS` from now (a clock that ran fast when it was
 * set) is over at once: a wait never outlasts its cap in wall time as seen now. A row of an earlier version kept only `next`.
 */
export function retryDue(r: { n: number; last?: number; next?: number } | undefined, now: number): boolean {
  if (!r) return true;
  const until = typeof r.last === 'number' ? r.last + retryWait(r.n) : (r.next || 0);
  if (typeof r.last === 'number' && now < r.last) return true;
  return now >= until || until > now + RETRY_MOST_MS;
}

/** A card payment or claim closed because another payment of this journal spent its pieces (the till's own swap is the
 * evidence): nothing lost, silent. */
function closeSpent(e: PaymentRow, how: 'ours'): void {
  void how;
  delete e.retry;
  e.step = 'abandoned'; e.state = 'none'; e.why = SPENT_BY_ANOTHER;
}

/** A card payment or claim the mint shows spent with nothing restored for our outputs and nothing of this journal over them:
 * kept as a loss told (`spent-not-restored`), the step it was in kept (`prior`), asked again at `settle` (`recheckLoss`). */
function notRestored(e: PaymentRow, now: number, n = 1): void {
  delete e.retry;
  if (e.step === 'sign-asked' || e.step === 'released' || e.step === 'unrecovered' || e.step === 'signed') e.prior = e.step;
  else if (e.step !== 'spent-not-restored') e.prior = e.signature ? 'signed' : 'released';
  e.step = 'spent-not-restored';
  e.state = 'spent-not-restored';
  e.why = SPENT_NOT_RESTORED;
  delete e.signedUnswapped;
  e.recheck = { n, last: now };
}

/** How long a loss the mint's word left waits before it is asked again after its `n`-th ask: none after the first (the next
 * settle asks), then an hour, doubling, at most a day (card-rust's). */
export function recheckWait(n: number): number {
  return n <= 1 ? 0 : Math.min(3_600_000 * 2 ** (n - 2), RECHECK_MOST_MS);
}
export const RECHECK_MOST_MS = 86_400_000;
/** Whether such a loss is due to be asked again at `now`: as `retryDue`, with its own wait and cap. */
export function recheckDue(r: { n: number; last: number } | undefined, now: number): boolean {
  if (!r) return true;
  if (now < r.last) return true;
  const until = r.last + recheckWait(r.n);
  return now >= until || until > now + RECHECK_MOST_MS;
}

/**
 * A loss the mint's word left, asked again (`settle`). `card-burned-unswappable`: the keyset of our outputs listed active again,
 * the same signed swap is sent (`signed`). Then the inputs (NUT-07): every one spent, our outputs asked back (NUT-09): had, the
 * payment landed (`held`; its extra marked first); not had, closed silently where a completed payment of this journal spent
 * them, else (a burned payment) `spent-not-restored`. Every one unspent: a `spent-not-restored` row goes back to the step it was
 * in (a claim as it was; a signed swap sent again at once). Anything else: unchanged.
 */
async function recheckLoss(cashuCard: CashuCard, e: PaymentRow, burned: boolean): Promise<void> {
  const j = cashuCard.c.journal;
  const log = (l: string) => cashuCard.log(l);
  const mint = cashuCard.mint(e.mint);
  const plan = e.plan!;
  const resend = async () => {
    delete e.retry; delete e.recheck; delete e.prior; delete e.signedUnswapped;
    e.step = 'signed'; e.state = 'taking';
    await j.write(e);
    await markExtra(e, j);
    await cardSwap(e, mint, await mint.keys(plan.keyset), cashuCard, log, false);
    await markExtra(e, j);
  };
  if (burned) {
    const keysets = await mint.keysets(true);
    if (keysets.some((k) => k.id === plan.keyset && k.active)) { e.why = 'the mint lists the keyset again'; return resend(); }
    // another keyset of the unit active (one with a key for every amount): the same swap set out in it (`rekeyPlan`)
    const amounts = plan.own.map((o) => o.amount).concat(plan.change.map((c) => c.amount));
    for (const k of keysets.filter((x) => x.unit === e.unit && x.active && x.id !== plan.keyset)) {
      const keys = await mint.keys(k.id).catch(() => null);
      if (keys && amounts.every((a) => !!keys.keys[String(a)])) { e.why = 'the mint has an active keyset'; return resend(); }
    }
  }
  const ys = plan.inputs.map((p) => hashToCurve(new TextEncoder().encode(p.secret)).toHex(true));
  const states = await mint.checkState(ys);
  const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
  const of = ys.map((y) => by.get(y));
  if (of.every((x) => x === 'SPENT')) {
    const outputs = plan.own.map((x) => ({ amount: x.amount, id: x.id, B_: x.B_ })).concat(plan.change.map((c) => ({ amount: c.amount, id: plan.keyset, B_: c.B_ })));
    const sigs = outputs.every((o) => !!o.B_) ? await restoreOutputs(mint, outputs) : null;
    if (sigs) {
      delete e.recheck; delete e.prior; delete e.signedUnswapped;
      e.step = 'signed'; e.state = 'taking'; e.recovered = true; delete e.why;
      await markExtra(e, j);
      await landCard(e, sigs, mint, await mint.keys(plan.keyset), cashuCard, log, -1);
      await markExtra(e, j);
      return;
    }
    const rows = await j.list();
    if (spentByAnother(rows, e)) { closeSpent(e, 'ours'); await j.write(e); return; }
    if (burned && !signingOver(rows, e)) { notRestored(e, cashuCard.now(), e.recheck ? e.recheck.n : 1); await j.write(e); }
    return;
  }
  if (!burned && of.every((x) => x === 'UNSPENT')) {
    const prior = e.prior || (e.signature ? 'signed' : 'released');
    if (prior === 'signed' && e.signature) { e.why = 'the mint shows the pieces unspent again'; return resend(); }
    delete e.recheck; delete e.prior;
    e.step = prior === 'signed' ? 'released' : prior;
    e.state = e.step === 'sign-asked' ? 'taking' : e.step === 'unrecovered' ? 'unrecovered' : 'none';
    e.why = 'the mint shows the pieces unspent again';
    await j.write(e);
  }
}

/**
 * The mint's word on a card payment whose swap was refused or not answered, or on a claim: the inputs' states (NUT-07) and our
 * outputs (NUT-09). Our outputs' signatures: the swap landed. Every input spent and our outputs not had: spent by another
 * payment this journal swapped (`ours`) or `elsewhere`. Every input unspent: `unswappable` where the keyset of our outputs is
 * no longer active at the mint (the card's signature binds those outputs), else `wait`. Anything else, or the mint not
 * answering: `wait`.
 */
export async function afterCardRefusal(mint: MintClient, e: PaymentRow, outputs: Array<{ amount: number; id: string; B_: string }>, rows: Row[], signed = true):
  Promise<BlindSignatureJson[] | 'wait' | 'elsewhere' | 'ours' | 'signing' | 'unswappable'> {
  const plan = e.plan!;
  const ys = plan.inputs.map((p) => hashToCurve(new TextEncoder().encode(p.secret)).toHex(true));
  let states: Array<{ Y: string; state: string }>;
  try { states = await mint.checkState(ys); } catch { return 'wait'; }
  const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
  const of = ys.map((y) => by.get(y));
  if (of.every((x) => x === 'UNSPENT')) {
    if (!outputs.length || !signed) return 'wait';
    let keysets: KeysetInfo[];
    try { keysets = await mint.keysets(true); } catch { return 'wait'; }
    const ks = keysets.find((k) => k.id === plan.keyset);
    return !ks || !ks.active ? 'unswappable' : 'wait';
  }
  if (!of.every((x) => x === 'SPENT')) return 'wait';
  if (outputs.length) {
    let sigs: BlindSignatureJson[] | null;
    try { sigs = await restoreOutputs(mint, outputs); } catch { return 'wait'; }
    if (sigs) return sigs;
  }
  if (spentByAnother(rows, e)) return 'ours';
  // another payment of this journal signed over the same pieces and is not swapped yet: it may be the one that spent them
  if (signingOver(rows, e)) return 'signing';
  return 'elsewhere';
}

const saleBusy = () => new CardError('sale-busy', 'The till is putting this sale’s records away. Nothing was taken: try again in a moment.');
const saleArchived = () => new CardError('sale-archived', 'This sale was archived: it takes nothing more. Nothing was taken.');
const saleUnreadableError = () => new CardError('sale-unreadable', 'This sale’s record is kept but cannot be read (see damagedRows): it takes nothing until it is put right. Nothing was taken.');

/** How a sale is closed for a payment that lands for it: as its row says; a sale with no row was archived (its row is
 * written at `receive`, before any payment, and only `archive` takes it out), so it is over, as one withdrawn: a payment that
 * lands for it is the payer's (`late`), never the merchant's takings. */
export function closedOf(sale: SaleRow | null | undefined, unreadable = false): 'paid' | 'withdrawn' | undefined {
  // a row kept but not read by this version (damaged, or an earlier version's) is not a row archive took out: never read as over
  return sale ? sale.closed : unreadable ? undefined : 'withdrawn';
}

/** Whether a sale's row is kept but does not read (`ReadableJournal.unreadable`): its payments are left as they are, held,
 * never marked extra, delivered or made back, and told (why `SALE_UNREADABLE`). */
async function saleUnreadable(j: Journal, sale: string): Promise<boolean> {
  const u = (j as { unreadable?: (id: string) => Promise<boolean> }).unreadable;
  return typeof u === 'function' ? u.call(j, 'sale:' + sale) : false;
}
/** Why a held payment waits: its sale's row is kept but does not read (`damagedRows`, `olderRows` name it): never paid out,
 * marked or made back until the row reads again. */
export const SALE_UNREADABLE = 'sale-unreadable';

/** A claim's signature had again after its sale was paid another way (another payment holds it, or the wallet closed it paid:
 * `paid-twice`) or withdrawn (`late`): the payment is the receiver's to give back to the payer, so it is held and marked, and
 * `settle` does not pay it out; `export` takes it out. */
export const EXTRA_PAID_TWICE = 'paid-twice';
export const EXTRA_LATE = 'late';
async function markExtra(e: PaymentRow, j: Journal): Promise<void> {
  const rows = await j.list();
  const sale = rows.find((r) => r.id === 'sale:' + e.sale) as SaleRow | undefined;
  const others = paymentsOf(rows).some((p) => p.sale === e.sale && p.id !== e.id && countsForSale(p));
  const closed = closedOf(sale, !sale && await saleUnreadable(j, e.sale));
  const why = others || closed === 'paid' ? EXTRA_PAID_TWICE : closed ? EXTRA_LATE : '';
  if (!why) return;
  const now = (await j.read(e.id)) as PaymentRow | null;
  const row = now || e;
  if (row.state === 'held' || row.step === 'signed' || (row.state === 'taking' && row.why === 'bad-signature')) {
    row.extra = why; e.extra = why;
    await j.write(row);
  }
}

/**
 * An extra payment made back for the payer's card (`Config.returnExtras`): its own ecash swapped at its mint into pieces locked
 * to the card's keys of the payment's date (as a leftover is), the outputs journalled first (`returning`); the answer a lot
 * owed to the card, of reason `extra` (`returned`), written at its next tap with the PIN. A lost answer is had back by the same
 * outputs at the next settle. Only where the card takes pieces (a paid list, not locked) and the row knows its date's keys.
 *
 * Two ways it waits instead, `held` (extra) and listed by `owedList`, `export` taking it out meanwhile:
 * - the payment's date is near: pieces of a date are paid by no reader from a day before it (`ONLINE_MARGIN`: every reader
 *   leaves out a dated piece less than a day ahead of its own clock, and the card itself reads no dates), so pieces made for that
 *   date would reach the card stale. Not made back: why `date-too-near`, for `export`.
 * - the return swap refused for good (a refusal that cannot have landed, or the keyset of its outputs no longer listed active)
 *   with its inputs all unspent and nothing restored: its outputs are dropped and it is `held` again, made again (at the then
 *   active keyset) when next due (`returnTry`, `retryWait`).
 *
 * One return of a row at a time (`working`): a second one, of a copy read before the first wrote, does nothing.
 *
 * @internal settle's, exported for the tests.
 */
export async function returnExtra(cashuCard: CashuCard, e: PaymentRow): Promise<void> {
  if (cashuCard.working.has(e.id)) return;
  cashuCard.working.add(e.id);
  try {
    await returnExtraNow(cashuCard, e);
  } finally {
    cashuCard.working.delete(e.id);
  }
}

/** The row as the journal holds it now, where it is still `held` (no outputs set out) or, given `back`, still `returning` with
 * those same outputs: what the return read before its awaits is never written over a row that has moved on. */
async function stillReturning(j: Journal, id: string, back?: NonNullable<PaymentRow['back']>): Promise<PaymentRow | null> {
  const now = (await j.read(id)) as PaymentRow | null;
  if (!now || now.kind !== 'payment' || !now.extra) return null;
  if (!back) return now.state === 'held' && !now.back ? now : null;
  return now.state === 'returning' && !!now.back && JSON.stringify(now.back) === JSON.stringify(back) ? now : null;
}

async function returnExtraNow(cashuCard: CashuCard, e: PaymentRow): Promise<void> {
  const j = cashuCard.c.journal;
  const mint = cashuCard.mint(e.mint);
  if (e.state === 'held') {
    if (!e.card || !e.card.dateKey || !e.card.takesPieces || !e.proofs || !e.proofs.length) return;
    if (e.card.date && dateTooNear(e.card.date, cashuCard.now())) {
      if (e.why !== DATE_TOO_NEAR) { e.why = DATE_TOO_NEAR; await j.write(e); }
      return;
    }
    if (e.returnTry && !retryDue(e.returnTry, cashuCard.now())) return;
    const keysets = await mint.keysets(true);
    const active = keysets.filter((k) => k.unit === e.unit && k.active).sort((a, b) => (a.inputFeePpk || 0) - (b.inputFeePpk || 0))[0];
    if (!active) return;
    const keys = await mint.keys(active.id);
    // read again after the mint was asked: another return, an export or a settle may have moved the row meanwhile
    const now = await stillReturning(j, e.id);
    if (!now || !now.card || !now.card.dateKey || !now.card.takesPieces || !now.proofs || !now.proofs.length) return;
    e = now;
    const top = Math.max(...Object.keys(keys.keys).map(Number).filter((n) => n > 0));
    const fee = inputFee(e.proofs!.map((p) => p.id), keysets);
    const value = sumOf(e.proofs!) - fee;
    if (!(value > 0)) return;
    e.back = { keyset: active.id, outs: binary(value, top).map((a) => cardOutput(a, active.id, e.card!)), fee };
    e.state = 'returning';
    if (e.why === DATE_TOO_NEAR) delete e.why;
    await j.write(e);
  }
  const back = e.back!;
  const outputs = back.outs.map((o) => ({ amount: o.amount, id: o.id, B_: o.B_ }));
  let sigs = await restoreOutputs(mint, outputs).catch(() => null);
  if (!sigs) {
    const inputs = (e.proofs || []).map((p) => ({ id: p.id, amount: p.amount, secret: p.secret, C: p.C }));
    try { sigs = await mint.swap(inputs, outputs); } catch (err) {
      sigs = await restoreOutputs(mint, outputs).catch(() => null);
      if (!sigs) {
        const definite = err instanceof MintHttpError && err.refused && readRefusal(err) === 'final';
        const keysets = await mint.keysets(true).catch(() => null);
        const gone = !!keysets && !keysets.some((k) => k.id === back.keyset && k.active);
        if ((definite || gone) && await allUnspent(mint, inputs)) {
          const now = await stillReturning(j, e.id, back);
          if (!now) return;
          e = now;
          delete e.back;
          e.state = 'held';
          e.returnTry = { n: (e.returnTry ? e.returnTry.n : 0) + 1, last: cashuCard.now() };
          e.why = 'return-refused: ' + (err instanceof MintHttpError ? (err.detail || 'HTTP ' + err.status) : String((err as Error).message || err));
          await j.write(e);
          cashuCard.log('an extra payment’s return to its card was refused with its pieces unspent; it is made again later');
        }
        return;
      }
    }
  }
  if (sigs.length !== outputs.length) return;
  const keys = await mint.keys(back.keyset);
  // and again before it is written returned: only over the row that still waits on these outputs
  const now = await stillReturning(j, e.id, back);
  if (!now) return;
  e = now;
  const lot = lockedLot(e, back.outs.map((o, k) => pieceOf(o, sigs![k], keys)), cashuCard.now());
  if (lot) lot.reason = 'extra';
  e.state = 'returned';
  e.why = e.extra;
  delete e.proofs;
  delete e.returnTry;
  await j.write(e);
}

/** Why an extra payment is not made back for its card: its date (the pieces' locktime) is less than a day ahead. */
export const DATE_TOO_NEAR = 'date-too-near';
/** Whether pieces of `date` (seconds) made now would reach the card stale: less than `ONLINE_MARGIN` ahead of `now` (ms). */
export function dateTooNear(date: number, now: number): boolean {
  return date > 0 && date < Math.floor(now / 1000) + ONLINE_MARGIN;
}

/** Whether the mint shows every one of `inputs` unspent (NUT-07); false where it cannot be asked or names no state for one. */
async function allUnspent(mint: MintClient, inputs: Array<{ secret: string }>): Promise<boolean> {
  const ys = inputs.map((p) => hashToCurve(new TextEncoder().encode(p.secret)).toHex(true));
  try {
    const by = new Map((await mint.checkState(ys)).map((x) => [String(x.Y).toLowerCase(), x.state]));
    return ys.every((y) => by.get(y) === 'UNSPENT');
  } catch { return false; }
}

/** The card's own secret for a piece of its change, by its nonce, under the keys of the payment's date. */
function cardSecretOf(nonce: string, card: NonNullable<PaymentRow['card']>): string {
  return cardSecret(nonce, card.dateKey!, card.date || 0, card.dateRefund || '');
}

/** The receiver's pieces as far as they unblind, whatever their DLEQ: kept for a payment whose proof could not be checked. */
function uncheckedOf(outs: OutputSecret[], sigs: BlindSignatureJson[], keys: KeysetKeys): ProofJson[] {
  return outs.map((o, k) => unblind(o, sigs[k], keys).proof).filter((p) => !!p.C);
}

/** A card payment kept with `bad-signature` (the receiver's pieces' DLEQ missing or not holding): the mint asked again by B_;
 * every one now holding, it is `held`. */
async function recheckOwn(e: PaymentRow, mint: MintClient, keys: KeysetKeys, cashuCard: CashuCard): Promise<void> {
  const plan = e.plan!;
  if (!e.sigs) return;
  const ownOuts = plan.own.slice(0, plan.ownCount);
  const sigs = await withDleqs(mint, ownOuts.map((o) => ({ amount: o.amount, id: o.id, B_: o.B_ })), e.sigs.slice(0, plan.ownCount));
  const own = ownProofs(ownOuts, sigs, keys);
  if (!own) return;
  e.sigs = sigs.concat(e.sigs.slice(plan.ownCount));
  e.proofs = own;
  delete e.unchecked;
  e.state = 'held';
  e.heldAt = cashuCard.now();
  const accepts = await cashuCard.accepts();
  if (accepts && e.amount < (accepts.least[e.unit] || 0)) e.why = 'under-least';
  else delete e.why;
  await cashuCard.c.journal.write(e);
}

/** The card's own change, written back with no PIN: each opening's key shown to be its keyset's (KEYSET_KEYS P1 = 3), then
 * LOAD_CHANGE. `keys` are the mint's keys of the keyset the change was made in.
 *
 * Nothing the card answers lets the change go. An opening not listed, or "not owed" (6A88) to KEYSET_KEYS or LOAD_CHANGE: it
 * stays owed (`unlisted`) and is looked for on the card at later taps (`confirmPieces`). A 9000 or "on the card already"
 * (6A94): `written` on the card's word, `confirmed` only when a later tap shows the piece on the card or the mint shows it
 * spent; where the card lists its opening again (`relist`: the card says change is due), it is owed again and written.
 * `openingsOfTap` keeps the card's list for the tap (one GET_CHANGE). */
async function writeChange(e: PaymentRow, card: CardSession, keys: KeysetKeys | null, onStep: (i: number, n: number) => void, journal: Journal, log: (l: string) => void,
  relist = false, openingsOfTap?: { list: Opening[] | null }): Promise<void> {
  await journal.write(e);
  const all = (e.cardChange || []).filter((c) => !c.bad && !c.gone);
  const owed = all.filter((c) => !c.written);
  const again = relist ? all.filter((c) => c.written && !c.confirmed) : [];
  if (!owed.length && !again.length) return;
  try {
    const cache = openingsOfTap || { list: null };
    if (!cache.list) cache.list = await card.readOpenings();
    const openings = cache.list;
    for (const c of again) {
      if (openings.some((x) => x.B_ === c.B_.toLowerCase() && x.amount === c.amount)) {
        log('the card lists again an opening of its change written on its word: it is owed again');
        c.written = false;
        owed.push(c);
      }
    }
    if (!owed.length) return;
    await journal.write(e);
    let i = 0;
    for (const c of owed) {
      i += 1;
      onStep(i, owed.length);
      const op = openings.find((x) => x.B_ === c.B_.toLowerCase() && x.amount === c.amount);
      if (!op) { if (!c.unlisted) { c.unlisted = true; await journal.write(e); } continue; }
      // a row kept before signatures were read one at a time may hold one that does not read: put apart, the rest goes on.
      if (!c.dleq || !readSig({ id: '', amount: c.amount, C_: c.C_, dleq: c.dleq }, c.amount, '')) {
        log('the mint’s signature for a piece of the card’s change does not read; it is put apart and not written');
        c.bad = true;
        await journal.write(e);
        continue;
      }
      /* the mint signed this change in another keyset than the one the card was told at CHANGE (the keyset retired after SIGN,
       * the swap posted in the active one): the card unblinds it only under that keyset's key, and moves its opening there
       * only with the holder's say (KEYSET_KEYS P1 = 3 with the key and the keyset: the PIN, and the owner's grant or a held
       * tap, which a reader does not have). Kept owed until the holder's wallet has moved it; a tap here then writes it. */
      if (keys && op.K.toLowerCase() !== String(c.K).toLowerCase() && !keyPath(keys.keys, c.amount, op.K)) {
        log('the card’s change was signed in another keyset than its opening’s; it is written once the holder’s wallet has moved the opening there');
        continue;
      }
      const path = keys ? keyPath(keys.keys, c.amount, op.K) : null;
      if (!path) { log('the mint lists no key for this change as the card holds it; it is kept for a later tap'); continue; }
      const shown = await card.showKey(op.number, path);
      if (shown === 'gone') { c.unlisted = true; await journal.write(e); continue; }
      if (shown === 'refused') { log('the card did not take the key of its change as its keyset’s; it is kept for a later tap'); continue; }
      const got = await card.loadChange(op.number, c.C_, c.K, c.dleq.e, c.dleq.s);
      if (got.how === 'gone') c.unlisted = true;
      else if (got.how !== 'refused') {
        c.written = true;
        delete c.unlisted; delete c.confirmed;
        if (got.place !== undefined) { c.place = got.place; c.nonce = got.nonce; }
        cache.list = openings.filter((x) => x.number !== op.number);
      }
      await journal.write(e);
    }
  } catch (err) {
    if (err instanceof CardError && (err.kind === 'gone' || err.kind === 'stopped')) { log('the card left (or the caller stopped) before all its change was written back; it is kept for its next tap'); await journal.write(e); return; }
    throw err;
  }
}

/** What went back onto the card for a payment: its own change written, and the pieces made for it and written. */
function givenBackOf(e: PaymentRow): number {
  const own = (e.cardChange || []).filter((c) => c.written && !c.gone).reduce((n, c) => n + c.amount, 0);
  const made = (e.owed || []).reduce((n, l) => n + l.pieces.filter((p) => p.written && !p.spent).reduce((m, p) => m + p.amount, 0), 0);
  return own + made;
}

/** Earlier payments here that owe the same card, or whose change or pieces went onto it on its word only: their card change
 * and their lots, in this tap (`visitingCard`). */
async function giveBackOthers(journal: Journal, key: string, skip: string, cx: Parameters<typeof giveBack>[1]): Promise<GiveBackResult[]> {
  const out: GiveBackResult[] = [];
  const due = !!cx.read.info.changeDue;
  const openings = { list: null as Opening[] | null };
  for (const other of visitingCard(await journal.list(), key)) {
    if (other.id === skip || norm(other.card!.mint) !== norm(cx.read.mint)) continue;
    const before = (other.cardChange || []).filter((c) => c.written).length;
    const keys = other.plan ? await cx.mint.keys(other.plan.keyset).catch(() => null) : null;
    await writeChange(other, cx.card, keys, () => undefined, journal, cx.log || (() => undefined), due, openings);
    cx.room = Math.max(0, cx.room - ((other.cardChange || []).filter((c) => c.written).length - before));
    const r = await giveBack(other, cx);
    out.push(r);
    if (r.gone) break;
  }
  return out;
}

/** The most claims one tap asks the card about (`sign-asked` first, then the longest unasked): a tap stays a tap. The same as
 * card-rust's. */
export const CLAIMS_PER_TAP = 8;
/** Aging: at a paying tap a claim asked `n` times with no signature is asked again only at every 2^min(n, `CLAIM_AGING_MOST`)-th
 * tap of its card (one count per card, raised at every tap 1 and every give-back), so stale claims cost next to nothing;
 * `sign-asked` claims are always asked, and `giveBackToCard` asks its `CLAIMS_PER_TAP` longest unasked with no aging (it is
 * the call that recovers). The same as card-rust's. */
export const CLAIM_AGING_MOST = 6;

/** A payment whose SIGN went out and whose signature is still to be had: `sign-asked`, `released` or `unrecovered`. */
export const isClaim = (e: PaymentRow) => e.step === 'sign-asked' || e.step === 'released' || e.step === 'unrecovered';

/** A payment the card is asked about at its taps: a claim, or a `spent-not-restored` one whose signature is not had (its
 * signature from the card still finishes it). */
const askable = (e: PaymentRow) => isClaim(e) || (e.step === 'spent-not-restored' && !e.signature);

/** Every payment of the card `key` this journal asks the card about at its taps (`askable`). */
function claimsOf(rows: Row[], key: string): PaymentRow[] {
  return paymentsOf(rows).filter((e) => e.how === 'card' && !!e.card && e.card.key === key && !!e.plan && askable(e));
}

/** Whether the card's listing in this tap (no command of its own: the tap's read) shows every piece of a claim where it was:
 * the same place, keyset, amount and date, unspent. */
function listedAsBefore(e: PaymentRow, listing: Slot[] | null): boolean {
  if (!listing) return false;
  const date = (e.card && e.card.date) || 0;
  return e.plan!.inputs.every((p) => listing.some((x) => x.i === p.slot && x.state === 'unspent' && x.amount === p.amount
    && x.keyset === shortId(p.id) && (x.date || 0) === date));
}

/** Whether a claim is due by aging at its card's tap number `tap` (`CLAIM_AGING_MOST`). A `sign-asked` claim, and a
 * `spent-not-restored` one, are always due. */
function claimDue(e: PaymentRow, tap: number): boolean {
  if (e.step === 'sign-asked' || e.step === 'spent-not-restored' || !e.claim) return true;
  return tap >= (e.claim.tap || 0) + 2 ** Math.min(e.claim.asks || 0, CLAIM_AGING_MOST);
}

/**
 * The claims of the card `key` one tap asks about, at most `CLAIMS_PER_TAP`: `sign-asked` first, then those whose pieces this
 * tap's listing does not show unspent where they were (`listing`), then the longest unasked. At a paying tap (`aging`) only those
 * due by aging at the card's tap number `tap`, except that a claim whose pieces the listing shows gone is never aged: the card
 * burned them, so it holds the signature or its sixteen-receipt ring has rolled past it, and the library cannot read the
 * ring's count (GET_LOG needs the owner's grant), so it never assumes the ring rolled and asks at every tap of that card.
 */
export function claimsToAsk(rows: Row[], key: string, tap: number, aging: boolean, listing: Slot[] | null = null): PaymentRow[] {
  const gone = (e: PaymentRow) => !listedAsBefore(e, listing);
  return claimsOf(rows, key).filter((e) => !aging || claimDue(e, tap) || gone(e))
    .sort((a, b) => Number(a.step !== 'sign-asked') - Number(b.step !== 'sign-asked') || Number(!gone(a)) - Number(!gone(b))
      || ((a.claim && a.claim.asked) || 0) - ((b.claim && b.claim.asked) || 0) || a.at - b.at)
    .slice(0, CLAIMS_PER_TAP);
}

/** A claim as the integrator is told of it (`CashuCard.openClaims`): a card payment whose SIGN went out and whose signature is not
 * had. */
export interface Claim {
  /** the payment's id in the journal */
  id: string;
  /** the sale's id */
  sale: string;
  cardKey: string;
  mint: string;
  unit: Unit;
  /** what the card's pieces in it are worth, in `unit` */
  amount: number;
  /** the mint's input fee on them */
  fee: number;
  /** the sale's price (the claim's `amount` is what the card's pieces in it are worth: what the card may have burned) */
  price: number;
  step: 'sign-asked' | 'released' | 'unrecovered';
  why?: string;
  /** when it was set out (ms) */
  at: number;
  /** asks of the card with no signature, and how many of those the card answered "no such signature" */
  asks: number;
  misses: number;
}

/** The card's tap number for its claims, counted up in the journal. */
async function nextTap(j: Journal, key: string): Promise<number> {
  const had = (await j.read('card:' + key)) as CardRow | null;
  const row: CardRow = had && had.kind === 'card' ? had : { kind: 'card', id: 'card:' + key, key, taps: 0 };
  row.taps += 1;
  await j.write(row);
  return row.taps;
}

/** The PIN asked once in a tap that asks the card about its claims: `given` once the card took it in this tap. */
export interface ClaimPin { given: boolean; ask: () => Promise<boolean> }

/** Whether every piece of a payment reads on the card now, unspent, as it was (a named read in this tap). */
async function piecesUnspent(card: CardSession, e: PaymentRow): Promise<boolean> {
  return card.stillOnCard(e.plan!.inputs);
}

/** Whether another payment this journal swapped (its swap answered by the mint) spent any of a claim's pieces: the claim's
 * signature can then never be used, whatever the card says. */
function spentByAnother(rows: Row[], e: PaymentRow): boolean {
  const mine = new Set(e.plan!.inputs.map((i) => i.secret));
  return paymentsOf(rows).some((o) => o.id !== e.id && o.step === 'swapped' && o.how === 'card' && !!o.plan && o.plan.inputs.some((i) => mine.has(i.secret)));
}

/**
 * Which payments `archive` keeps because they may be the evidence that ends an open claim or a reported loss. The only
 * evidence that ends one is another payment this journal swapped that spent its own pieces (`spentByAnother`, read by
 * `checkClaims`, `recheckLoss`, `askClaims`, `openClaimOfSale`, the swap's own close of its card's claims, and
 * `afterCardRefusal` for a signed swap the mint refused). So a payment is kept while its pieces (`plan.inputs`, by secret)
 * share one with a payment that may still need that evidence: a claim (`sign-asked`, `released`, `unrecovered`), a reported
 * loss (`lost`, `spent-not-restored`), or a signed swap not taken yet (`signed`). Once that one is closed, the payment goes
 * at the next archive. As card-rust's `archive` should.
 */
function keptAsEvidence(pays: PaymentRow[]): (p: PaymentRow) => boolean {
  const open = (e: PaymentRow) => isClaim(e) || e.step === 'signed' || e.step === 'spent-not-restored' || e.state === 'spent-not-restored' || e.state === 'lost';
  const secrets = new Set(pays.filter((e) => !!e.plan && open(e)).flatMap((e) => e.plan!.inputs.map((i) => i.secret)));
  return (p) => !!p.plan && p.plan.inputs.some((i) => secrets.has(i.secret));
}

/**
 * One claim asked of the card in the field at a later tap of it (tap 1 of any payment of that card, or `giveBackToCard`):
 * its signature by the payment's own digest (SPEND_ALL_AGAIN P1 = 01), held to the digest and the date's key. LEFTOVER.md,
 * "After SIGN", has the table.
 *
 * Nothing the card answers ends a claim: only its signature (the swap follows), or, at `settle`, the mint (`checkClaims`).
 * - The signature: `signed`.
 * - Not given for want of the PIN (a payment signed under it, no PIN in this tap): at `giveBackToCard` (`prompt`) the PIN is
 *   asked once and the card asked again; else, its pieces read unspent, it is `released` (the sale may be paid another way;
 *   the claim kept); else the PIN is asked for a `sign-asked` one; declined or not asked, unchanged (why `pin-not-given`).
 * - "No such signature" where final (the PIN given in this tap, or a payment made with none): the card's last signature
 *   (P1 = 00), held to the digest and key, is this payment's only if it was the card's last. Not had: a miss counted; pieces
 *   unspent, `released`; spent, `unrecovered`. Never dropped.
 * - Any other answer: unchanged, its why noted.
 */
export async function askClaim(e: PaymentRow, card: CardSession, j: Journal, pin: ClaimPin, prompt: boolean, now: number, tap = 0): Promise<'signed' | 'released' | 'unrecovered' | string> {
  const plan = e.plan!;
  // a loss the mint's word left: only its signature moves it here (the mint asked again at settle decides the rest)
  const reported = e.step === 'spent-not-restored';
  const key = e.card && e.card.dateKey ? e.card.dateKey : '';
  const dueByAging = claimDue(e, tap);
  const claim = e.claim || { misses: 0, since: now };
  claim.asked = now;
  claim.tap = tap;
  e.claim = claim;
  const ask = async (digest: string | null) => {
    try { return await card.again(digest); } catch (err) {
      if (err instanceof CardError && err.kind === 'pin-needed') return { signature: null, sw: '6982' };
      throw err;
    }
  };
  const good = (x: string | null) => !!x && !!key && signatureGood(x, plan.digest, key);
  const noSignature = () => { claim.asks = (claim.asks || 0) + 1; };
  const keep = async (why: string) => { noSignature(); if (!reported) e.why = why; await j.write(e); return reported ? SPENT_NOT_RESTORED : why; };
  const release = async () => { if (reported) return keep('unspent'); noSignature(); e.step = 'released'; e.state = 'none'; e.why = 'unspent'; await j.write(e); return 'released'; };
  const pinUsed = !!(e.card && e.card.pinUsed);
  if (!/^[0-9a-f]{64}$/i.test(String(plan.digest || ''))) return keep('no-digest');
  let answer = await ask(plan.digest);
  const wantsPin = (a: { signature: string | null; sw: string }) => !a.signature && (a.sw === '6a88' || a.sw === '6982');
  if (wantsPin(answer) && pinUsed && !pin.given) {
    /* the PIN is asked (once a tap) where the pieces read spent: for a `sign-asked` payment at any tap, for any claim at
     * give-back; at give-back also where they read unspent but the claim is due by aging (a forged unspent read can then only
     * delay it) */
    const unspent = await piecesUnspent(card, e);
    /* at any tap, paying or give-back, where the pieces read spent (the card burned them: only its signature, under the PIN,
     * finishes it; the holder may decline); at give-back also where they read unspent but the claim is due by aging */
    const askIt = prompt ? (!unspent || dueByAging) : !unspent;
    if (askIt && await pin.ask()) answer = await ask(plan.digest);
    else if (unspent) return release();
    else return keep('pin-not-given');
  }
  let sig = answer.signature;
  if (sig && !good(sig)) return keep('bad-card-signature');
  if (!sig && answer.sw === '6a88' && (pin.given || !pinUsed)) {
    const last = await ask(null);
    if (good(last.signature)) sig = last.signature;
    else {
      // the card's "no such signature": counted and told, never a reason to drop; the claim moved by its pieces as shown now
      claim.misses += 1;
      if (reported) return keep('no-receipt');
      noSignature();
      const unspent = await piecesUnspent(card, e);
      const was = e.step;
      if (unspent) { e.step = 'released'; e.state = 'none'; e.why = 'unspent'; }
      else { e.step = 'unrecovered'; e.state = 'unrecovered'; e.why = 'signature-not-recovered'; }
      await j.write(e);
      return e.step === 'unrecovered' && was !== 'unrecovered' ? 'unrecovered' : e.why;
    }
  }
  if (!sig) return keep('no-receipt');
  e.signature = sig;
  e.step = 'signed';
  e.state = 'taking';
  e.recovered = true;
  delete e.why; delete e.prior; delete e.recheck;
  await j.write(e);
  return 'signed';
}

/** The card's open claims asked (`askClaim`) in this tap, at most `CLAIMS_PER_TAP` (`claimsToAsk`: aged at a paying tap, not at
 * give-back, `prompt`). The card's tap count is raised first. A claim whose pieces another payment of this journal swapped is
 * closed first, silently (the journal's own evidence). Answers the claims had back (signed: their swap is the caller's), the
 * sales of claims that became `unrecovered` in this tap, and why one still waits ('' for none). */
export async function askClaims(card: CardSession, key: string, j: Journal, pin: ClaimPin, prompt: boolean, now: number, listing: Slot[] | null = null):
  Promise<{ signed: PaymentRow[]; unrecovered: string[]; waiting: string }> {
  const out = { signed: [] as PaymentRow[], unrecovered: [] as string[], waiting: '' };
  const rows = await j.list();
  const tap = await nextTap(j, key);
  const mine = claimsOf(rows, key);
  if (!mine.length) return out;
  for (const e of mine) if (spentByAnother(rows, e)) { closeSpent(e, 'ours'); await j.write(e); }
  for (const e of claimsToAsk(await j.list(), key, tap, !prompt, listing)) {
    const how = await askClaim(e, card, j, pin, prompt, now, tap);
    if (how === 'signed') out.signed.push(e);
    else if (how === 'unrecovered') out.unrecovered.push(e.sale);
    else if (how !== 'released' && how !== 'unspent' && how !== 'signature-not-recovered' && how !== SPENT_NOT_RESTORED && !out.waiting) out.waiting = how;
  }
  return out;
}

/**
 * A claim of `sale` by the card `key`, released or unrecovered, whose pieces do not read unspent on the card now: that card may
 * have paid the sale already, so it may not pay it again. The tap's listing is looked at first (no command); then one named
 * read for each distinct set of places, at most `CLAIMS_PER_TAP` of them: past that the sale is refused for this card
 * (`too-many-claims`) rather than a tap of thousands of commands.
 */
async function openClaimOfSale(card: CardSession, j: Journal, sale: string, key: string, listing: Slot[] | null): Promise<string | null> {
  const rows = await j.list();
  const of: PaymentRow[] = [];
  for (const e of claimsOf(rows, key).filter((x) => x.sale === sale && isClaim(x) && x.step !== 'sign-asked')) {
    if (spentByAnother(rows, e)) { closeSpent(e, 'ours'); await j.write(e); } else of.push(e);
  }
  if (!of.length) return null;
  for (const e of of) if (!listedAsBefore(e, listing)) return e.id;
  const groups = new Map<string, PaymentRow[]>();
  for (const e of of) { const k = e.plan!.inputs.map((p) => p.slot).join(','); groups.set(k, (groups.get(k) || []).concat([e])); }
  if (groups.size > CLAIMS_PER_TAP) {
    throw new CardError('too-many-claims', 'This card has more open payments of this sale than one tap can check. Nothing was taken: pay this sale another way.', { claims: of.length });
  }
  for (const g of groups.values()) {
    const slots = g[0].plan!.inputs.map((p) => p.slot);
    const now = await card.named(slots);
    for (const e of g) {
      const still = e.plan!.inputs.every((p, k) => now[k].state === 'unspent' && now[k].C.toLowerCase() === p.C.toLowerCase() && now[k].nonce === nonceOf(p.secret));
      if (!still) return e.id;
    }
  }
  return null;
}

/**
 * `settle`'s part for claims: the mint asked about every claim's pieces (NUT-07), by mint, at most `YS_PER_ASK` a request.
 * Every piece spent: our outputs asked back (NUT-09); had, the payment landed (someone sent the swap the card signed: the money
 * is ours; its extra marked first); else closed, silently where a completed payment of this journal spent them, `lost` (why
 * `spent-elsewhere`, told once) where none did and none is still signing for them. Any piece unspent or pending, or the mint
 * silent: the claim stays (the card may have burned it; only its signature moves it).
 */
async function checkClaims(cashuCard: CashuCard): Promise<void> {
  const j = cashuCard.c.journal;
  const rows = await j.list();
  const all = paymentsOf(rows).filter((e) => e.how === 'card' && !!e.plan && isClaim(e) && !cashuCard.working.has(e.id));
  const byMint = new Map<string, PaymentRow[]>();
  for (const e of all) {
    if (spentByAnother(rows, e)) { closeSpent(e, 'ours'); await j.write(e); continue; }
    byMint.set(norm(e.mint), (byMint.get(norm(e.mint)) || []).concat([e]));
  }
  for (const [url, claims] of byMint) {
    const mint = cashuCard.mint(url);
    const yOf = (secret: string) => hashToCurve(new TextEncoder().encode(secret)).toHex(true);
    const ys = Array.from(new Set(claims.flatMap((e) => e.plan!.inputs.map((p) => yOf(p.secret)))));
    const state = new Map<string, string>();
    try {
      for (let at = 0; at < ys.length; at += YS_PER_ASK) {
        for (const x of await mint.checkState(ys.slice(at, at + YS_PER_ASK))) state.set(String(x.Y).toLowerCase(), String(x.state));
      }
    } catch { continue; }
    for (const e of claims) {
      if (!e.plan!.inputs.every((p) => state.get(yOf(p.secret)) === 'SPENT')) continue;
      const outputs = e.plan!.own.map((x) => ({ amount: x.amount, id: x.id, B_: x.B_ }))
        .concat(e.plan!.change.map((c) => ({ amount: c.amount, id: e.plan!.keyset, B_: c.B_ })));
      let sigs: BlindSignatureJson[] | null = null;
      if (outputs.every((o) => !!o.B_)) { try { sigs = await restoreOutputs(mint, outputs); } catch { continue; } }
      const now = await j.list();
      if (sigs) {
        // the swap the card signed was sent by someone: our outputs are signed, the money is ours
        e.step = 'signed'; e.state = 'taking'; e.recovered = true;
        await markExtra(e, j);
        await landCard(e, sigs, mint, await mint.keys(e.plan!.keyset), cashuCard, (l) => cashuCard.log(l), -1);
        await markExtra(e, j);
        continue;
      }
      if (spentByAnother(now, e)) closeSpent(e, 'ours');
      else if (signingOver(now, e)) continue;
      else notRestored(e, cashuCard.now());
      await j.write(e);
    }
  }
}
/** The most Ys asked of a mint in one NUT-07 request (card-rust's). */
export const YS_PER_ASK = 100;

/** Whether another payment of this journal signed over any of a claim's pieces and is not swapped yet. */
function signingOver(rows: Row[], e: PaymentRow): boolean {
  const mine = new Set(e.plan!.inputs.map((i) => i.secret));
  return paymentsOf(rows).some((o) => o.id !== e.id && o.step === 'signed' && !!o.plan && o.plan.inputs.some((i) => mine.has(i.secret)));
}

/** A claim had back: its swap (the same outputs only), and the card's own change written while the card is held. A mint that
 * does not answer leaves it `signed`, for `settle`. */
async function finishClaim(cashuCard: CashuCard, e: PaymentRow, card: CardSession): Promise<void> {
  const log = (l: string) => cashuCard.log(l);
  try {
    const mint = cashuCard.mint(e.mint);
    const keys = await mint.keys(e.plan!.keyset);
    await markExtra(e, cashuCard.c.journal);
    await cardSwap(e, mint, keys, cashuCard, log, false);
    await markExtra(e, cashuCard.c.journal);
    await writeChange(e, card, keys, () => undefined, cashuCard.c.journal, log);
  } catch (err) {
    log('a payment had back from the card could not be swapped now; settle finishes it: ' + String((err as Error).message || err));
  }
}

/** A payment that holds its sale: taking, held, delivered, exported or gone (an `unrecovered` one holds nothing: should its
 * signature be had after another paid the sale, it is held for the payer as `extra`). */
export function countsForSale(p: PaymentRow): boolean {
  return p.state === 'taking' || p.state === 'held' || p.state === 'delivered' || p.state === 'exported' || p.state === 'gone';
}

/** What a payment owes a card unproved (its mint proof missing or failed), of pieces asked again at least `asked` times. */
function unprovedOf(e: PaymentRow, asked: number): number {
  const lots = (e.owed || []).filter((l) => l.state === 'locked' || l.state === 'stuck')
    .reduce((n, l) => n + l.pieces.filter((p) => p.bad && !p.written && (p.asked || 0) >= asked).reduce((m, p) => m + p.amount, 0), 0);
  return lots + (e.cardChange || []).filter((c) => c.bad && !c.written && !c.gone && (c.asked || 0) >= asked).reduce((n, c) => n + c.amount, 0);
}

/**
 * The card's change and the leftover's pieces whose mint proof is missing or did not hold: asked of the mint again by their
 * B_ (NUT-09), all in one call. One that now comes with a proof that holds is owed as any other (written at the card's next
 * tap: its own change by any reader, a leftover's piece under the PIN); one still without is asked `CHANGE_PROOF_ASKS`
 * times, then no more (`Payment.unproved`), still owed. Nothing is dropped on a missing or failed proof.
 */
async function reproveChange(e: PaymentRow, mint: MintClient, j: Journal): Promise<void> {
  const plan = e.plan!;
  /* the plan's keyset's keys, for the card's change and the leftover (both at `plan.keyset`). A mint that has dropped that
   * keyset leaves those two unasked (and uncounted) this time, never the extra payment's pieces made back at another keyset */
  const keys = await mint.keys(plan.keyset).catch(() => null);
  const change = keys ? (e.cardChange || []).filter((c) => c.bad && !c.written && !c.gone && (c.asked || 0) < CHANGE_PROOF_ASKS) : [];
  const rest = plan.own.slice(plan.ownCount) as Array<OutputSecret & { nonce: string; date: number }>;
  const waits = (l: { state: string }) => l.state === 'locked' || l.state === 'stuck';
  const lot = (e.owed || []).find((l) => waits(l) && l.reason !== 'extra' && l.pieces.length === rest.length);
  const pieces = lot && keys ? lot.pieces.map((p, k) => ({ p, o: rest[k] })).filter((x) => x.p.bad && !x.p.written && (x.p.asked || 0) < CHANGE_PROOF_ASKS && x.o && x.o.nonce === x.p.nonce) : [];
  /* an extra payment made back (`returnExtraNow`): its pieces are the return's outputs (`e.back.outs`), at the return's
   * keyset, never the plan's (H6) */
  const back = e.back;
  const extraLot = back ? (e.owed || []).find((l) => waits(l) && l.reason === 'extra') : undefined;
  const extra = extraLot && back
    ? extraLot.pieces.map((p) => ({ p, o: back.outs.find((o) => o.nonce === p.nonce) }))
      .filter((x): x is { p: typeof x.p; o: NonNullable<typeof x.o> } => !!x.o && !!x.p.bad && !x.p.written && (x.p.asked || 0) < CHANGE_PROOF_ASKS)
    : [];
  const backKeys = extra.length ? (back!.keyset === plan.keyset ? keys : await mint.keys(back!.keyset).catch(() => null)) : null;
  const extraAsked = backKeys ? extra : [];
  const outs = change.map((c) => ({ amount: c.amount, id: plan.keyset, B_: c.B_ })).concat(pieces.map((x) => ({ amount: x.o.amount, id: x.o.id, B_: x.o.B_ })))
    .concat(extraAsked.map((x) => ({ amount: x.o.amount, id: back!.keyset, B_: x.o.B_ })));
  if (!outs.length) return;
  let got: { outputs: Array<{ B_: string }>; signatures: BlindSignatureJson[] };
  try { got = await mint.restore(outs); } catch { return; }
  const by = new Map(got.outputs.map((x, k) => [String(x.B_).toLowerCase(), got.signatures[k]]));
  for (const c of change) {
    c.asked = (c.asked || 0) + 1;
    const read = readSig(by.get(c.B_.toLowerCase()), c.amount, plan.keyset);
    if (read && read.dleq) { c.C_ = by.get(c.B_.toLowerCase())!.C_; c.dleq = read.dleq; c.bad = false; }
  }
  for (const x of pieces) {
    x.p.asked = (x.p.asked || 0) + 1;
    const sig = by.get(x.o.B_.toLowerCase());
    if (!sig) continue;
    const again = pieceOf(x.o, sig, keys!);
    if (!again.bad && again.dleq) { x.p.C = again.C; x.p.dleq = again.dleq; x.p.bad = false; }
  }
  for (const x of extraAsked) {
    x.p.asked = (x.p.asked || 0) + 1;
    const sig = by.get(x.o.B_.toLowerCase());
    if (!sig) continue;
    const again = pieceOf(x.o, sig, backKeys!);
    if (!again.bad && again.dleq) { x.p.C = again.C; x.p.dleq = again.dleq; x.p.bad = false; }
  }
  for (const l of [keys ? lot : undefined, extraAsked.length ? extraLot : undefined]) {
    if (l && !l.pieces.some((p) => p.bad && !p.written)) { if (l.state === 'stuck') l.state = 'locked'; delete l.why; }
  }
  await j.write(e);
}

/** A payment row as the integrator sees it. */
export function paymentOf(e: PaymentRow): Payment {
  const lots = e.owed || [];
  const p: Payment = {
    id: e.sale, paymentId: e.id, state: e.state as PaymentState, mint: e.mint, unit: e.unit, amount: e.amount, fee: e.fee,
    owedToCard: owedAmount(e), givenBack: givenBackOf(e), unconfirmed: unconfirmedAmount(e),
    kept: lots.filter((l) => l.state === 'kept').reduce((n, l) => n + l.amount, 0) + (e.kept || 0),
    stuck: unprovedOf(e, 0), unproved: unprovedOf(e, CHANGE_PROOF_ASKS), at: e.at,
  };
  if (e.offline) p.offline = true;
  if (e.why) p.why = e.why;
  if (((e.state === 'lost' && e.why === LOSS_UNSWAPPABLE) || e.state === 'spent-not-restored') && e.plan) p.lost = e.plan.sum;
  if (e.extra) p.extra = e.extra;
  if (e.card) p.cardKey = e.card.key;
  if (e.change) p.change = e.change;
  if (e.timing) p.timing = Object.assign({}, e.timing);
  if (e.delivery) p.delivery = e.ref ? { id: e.delivery, ref: e.ref } : { id: e.delivery };
  return p;
}

export type { Row, Answer };
