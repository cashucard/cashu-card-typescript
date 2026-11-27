/* The change leg: what a card payment leaves over is the card's ("Change is never the receiver's", LEFTOVER.md).
 *
 * - The card makes what change it can itself (SPEND_ALL_CHANGE, finished by LOAD_CHANGE with no PIN). What it cannot is a
 *   leftover, made only as a last resort, with the PIN given at the till (LEFTOVER.md's rule): it is locked in the very swap
 *   the card signs, to the card's keys of the payment's date (`cardOutput`: P + t·G and R + u·G), so it costs no extra swap
 *   and no extra fee, and the card's SIG_ALL covers it. Nothing of the card's is ever born unlocked.
 * - Locked pieces are kept in the journal with the mint's NUT-12 proof (checked: a piece whose proof fails is kept apart
 *   and never written) and written with LOAD_PROOF in the same tap, under the PIN given in it, or at a later tap with the
 *   PIN. A piece a write began on goes on again only once the mint says it is unspent. Change never written back stays the
 *   card's: nobody else can spend it.
 * - Change worth no more than the fee to spend it again is not made, and stays with the payment, said once. */
import { blindMessage, unblindSignature, pointFromHex, hasValidDleq, hashToCurve, type Proof } from '@cashu/cashu-ts';
import { cardSecret, shortId } from './apdu.js';
import { ascii, hexOf, randomBytes } from './bytes.js';
import type { CardRead, CardSession, Unit } from './card.js';
import { CardError } from './errors.js';
import type { CardChangeOwed, CardPiece, Journal, OwedLot, OutputSecret, PaymentRow } from './journal.js';
import type { BlindSignatureJson, KeysetKeys, MintClient, ProofJson } from './mint.js';
import { binary } from './pick.js';

/** The most pieces written to a card in one tap (a short tap: a payment's leftover at most 18). */
export const PIECES_PER_TAP = 18;

/** A fresh output: a random 32-byte secret (as hex text), blinded with a fresh r (NUT-00). */
export function freshOutput(amount: number, id: string): OutputSecret {
  return outputOf(hexOf(randomBytes(32)), amount, id);
}

/** An output for a secret given (NUT-00), blinded with a fresh r. */
export function outputOf(secret: string, amount: number, id: string): OutputSecret {
  const b = blindMessage(ascii(secret));
  return { amount, id, B_: b.B_.toHex(true), secret, r: b.r.toString(16).padStart(64, '0') };
}

/** A blinded output whose secret is the card's own for a piece of `amount`: locked to the card's keys of the payment's date
 * (P + t·G, and R + u·G for a dated payment), the only keys the card signs with. Never to the card key P. */
export function cardOutput(amount: number, id: string, card: NonNullable<PaymentRow['card']>): OutputSecret & { nonce: string; date: number } {
  const nonce = hexOf(randomBytes(32));
  const date = card.date || 0;
  if (!card.dateKey) throw new Error('a piece for the card is locked to its key of the payment’s date');
  return Object.assign(outputOf(cardSecret(nonce, card.dateKey, date, card.dateRefund || ''), amount, id), { nonce, date });
}

/**
 * A mint's signature read as NUT-00 writes it, against the output it answers (shared vector odd-signatures.json): `id` the
 * keyset asked, the same text; `amount` the amount asked; `C_` a point in its 33-byte form (66 hex digits, 02 or 03 first);
 * a `dleq`, when there is one, of hex. Null for anything else: a failed proof for that output, never a throw.
 */
export function readSig(sig: BlindSignatureJson | undefined, amount: number, id: string): { C_: ReturnType<typeof pointFromHex>; dleq: { e: string; s: string } | null } | null {
  if (!sig || sig.id !== id || sig.amount !== amount || typeof sig.C_ !== 'string' || !/^0[23][0-9a-fA-F]{64}$/.test(sig.C_)) return null;
  const d = sig.dleq;
  if (d && !(/^[0-9a-fA-F]{1,64}$/.test(d.e) && /^[0-9a-fA-F]{1,64}$/.test(d.s))) return null;
  try { return { C_: pointFromHex(sig.C_), dleq: d ? { e: d.e, s: d.s } : null }; } catch { return null; }
}

/** An output of ours, signed: the proof (NUT-00 unblinding), its DLEQ checked (NUT-12). A signature that does not read as
 * the answer to this output (`readSig`), or an amount whose key the keyset does not list, has not signed what was asked:
 * `dleqOk` is false. `dleqOk` is null when the mint gave no DLEQ. */
export function unblind(o: OutputSecret, sig: BlindSignatureJson, keys: KeysetKeys): { proof: ProofJson; dleqOk: boolean | null } {
  const K = keys.keys[String(o.amount)];
  const proof: ProofJson = { id: o.id, amount: o.amount, secret: o.secret, C: '' };
  const read = readSig(sig, o.amount, o.id);
  if (!K || !read) return { proof, dleqOk: false };
  try { proof.C = unblindSignature(read.C_, BigInt('0x' + o.r), pointFromHex(K)).toHex(true); } catch { return { proof, dleqOk: false }; }
  let dleqOk: boolean | null = null;
  if (read.dleq) {
    proof.dleq = { e: read.dleq.e, s: read.dleq.s, r: o.r };
    try { dleqOk = hasValidDleq(proof as unknown as Proof, { id: keys.id, keys: keys.keys }, { require: true }) === true; } catch { dleqOk = false; }
  }
  return { proof, dleqOk };
}

/** The receiver's own outputs, signed: every one must carry a DLEQ that holds (NUT-12), or the set is refused (null): a piece
 * the mint signed badly would surface days later at the payout, after the payer was told PAID. */
export function ownProofs(outs: OutputSecret[], sigs: BlindSignatureJson[], keys: KeysetKeys): ProofJson[] | null {
  const got = outs.map((o, k) => unblind(o, sigs[k], keys));
  return got.every((g) => g.dleqOk === true) ? got.map((g) => g.proof) : null;
}

/** A card output, signed, as the piece the card will hold: its proof kept, `bad` where the mint's DLEQ did not hold. */
export function pieceOf(o: OutputSecret & { nonce: string; date: number }, sig: BlindSignatureJson, keys: KeysetKeys): CardPiece {
  const { proof, dleqOk } = unblind(o, sig, keys);
  return { id: o.id, keyset: shortId(o.id), amount: o.amount, nonce: o.nonce, C: proof.C, date: o.date,
           dleq: proof.dleq && dleqOk ? { e: proof.dleq.e, s: proof.dleq.s, r: o.r } : null, written: false,
           bad: dleqOk === true ? undefined : true };
}

const sumOf = (list: Array<{ amount: number }>) => list.reduce((n, p) => n + p.amount, 0);

/** Why a lot waits on the mint's proof of a piece. */
export const UNPROVED = 'the mint’s proof of a piece of this change is missing or did not hold: it is asked again, and the piece is written only once it holds';

/** A lot of change locked to the card (the remainder, made in the signed swap). A piece whose proof is missing or failed stays
 * owed, unproved (`bad`): never written until the mint gives a proof that holds. */
export function lockedLot(e: PaymentRow, pieces: CardPiece[], now = Date.now()): OwedLot | null {
  if (!pieces.length) return null;
  const lot: OwedLot = { state: 'locked', since: now, amount: sumOf(pieces), pieces };
  if (pieces.some((p) => p.bad)) lot.why = UNPROVED;
  e.owed = (e.owed || []).concat([lot]);
  return lot;
}

/** A lot the payment keeps: change worth no more than the fee to spend it again. Told once. */
export function keptLot(e: PaymentRow, amount: number, now = Date.now()): OwedLot | null {
  if (!(amount > 0)) return null;
  const lot: OwedLot = { state: 'kept', since: now, amount, pieces: [], why: 'The change was worth less than its fee and stays with the payment.' };
  e.owed = (e.owed || []).concat([lot]);
  return lot;
}

/**
 * Change worth giving: `amount` cut in pieces (`cut`) is given whole, unless it is worth no more than the fee its holder
 * would pay to spend those pieces again; then none is given and it stays with the payment, said once.
 */
export function changeWorth(amount: number, ppk: number, cut: (x: number) => number[]): { give: number; pieces: number[] } {
  if (!(amount > 0)) return { give: 0, pieces: [] };
  const pieces = cut(amount);
  return amount > Math.ceil(pieces.length * ppk / 1000) ? { give: amount, pieces } : { give: 0, pieces: [] };
}

/** Whether a card in the field now will take pieces made by this phone (LOAD_PROOF), as far as the phone can tell: only under
 * the PIN given in this tap, never on a locked card, never on one refused its paid list (GET_INFO P1 = 4 byte 55 bit 7). */
export function cardTakesPieces(read: CardRead, pinGiven: boolean): boolean {
  if (read.info.locked || !read.info.paidList) return false;
  return pinGiven;
}

/**
 * The pieces change is cut in (the reference phone app's `cardChangeCut`): the sizes the card lacks filled first, the smallest first, then the
 * rest in powers of two, so the card's drawer keeps its small sizes; too many pieces, and the plain powers of two.
 */
export function drawerCut(amount: number, top: number, held: number[]): number[] {
  const have = new Set(held || []);
  const out: number[] = [];
  let rest = amount;
  for (let d = 1; d <= top && d <= rest; d *= 2) {
    if (!have.has(d)) { out.push(d); rest -= d; }
  }
  const cut = out.concat(binary(rest, top)).sort((a, b) => b - a);
  return cut.length <= PIECES_PER_TAP ? cut : binary(amount, top);
}

export interface GiveBackContext {
  card: CardSession;
  /** the card as read in this tap */
  read: CardRead;
  mint: MintClient;
  journal: Journal;
  /** the PIN was given to the card in this tap */
  pinGiven: boolean;
  /** places the card has free now (its read, less what this tap has written since) */
  room: number;
  /** pieces this tap may still write (`PIECES_PER_TAP` to begin with) */
  budget?: number;
  onStep?: (i: number, n: number) => void;
  log?: (line: string) => void;
  /** payments whose writes on the card's word were looked for in this tap already, and how many more may be (one budget a
   * tap, `CONFIRM_PER_TAP`) */
  looked?: Set<string>;
  lookBudget?: number;
}

export interface GiveBackResult {
  /** what went onto the card, in its unit */
  written: number;
  /** pieces written */
  pieces: number;
  /** the card left part way (what is left is kept for its next tap) */
  gone: boolean;
  /** why something is still waiting, the first reason met ('' for nothing) */
  waiting: string;
  /** the card needs its PIN in a tap for what is waiting */
  pinNeeded: boolean;
}

/**
 * Write to the card, in this tap, the pieces a payment's lots hold for it (the reference phone app's `cardWriteOwed`). Every step is
 * journalled before the next. A piece is marked `tried` before its LOAD_PROOF; one tried before is written again only
 * once the mint says it is unspent (NUT-07: the card may have paid with it since and freed its place). A refusal of the
 * card or the card leaving stops the writing and keeps what is left.
 */
export async function giveBack(e: PaymentRow, cx: GiveBackContext): Promise<GiveBackResult> {
  const out: GiveBackResult = { written: 0, pieces: 0, gone: false, waiting: '', pinNeeded: false };
  const log = (l: string) => { if (cx.log) cx.log(l); };
  const wait = (why: string, pin = false) => { if (!out.waiting) out.waiting = why; if (pin) out.pinNeeded = true; };
  if (e.card && cx.read.key === e.card.key) {
    try { await confirmPieces(e, cx); } catch (err) {
      if (err instanceof CardError && (err.kind === 'gone' || err.kind === 'stopped')) { out.gone = true; await cx.journal.write(e); return out; }
      log('pieces written on the card’s word could not be looked for now: ' + String((err as Error).message || err));
    }
  }
  const lots = (e.owed || []).filter((l) => l.state === 'locked' || l.state === 'stuck');
  if (!lots.length || !e.card) return out;
  if (cx.read.key !== e.card.key) throw new CardError('other-card', 'That is not the card this change is for.');
  // change journalled for card software before 3.0 is locked to the card key P, which no 3.0 card signs for
  if (!e.card.dateKey) { wait('this change was made for card software before 3.0 and cannot be written by this version'); return out; }
  if (cx.read.mint.replace(/\/+$/, '') !== e.card.mint.replace(/\/+$/, '')) { wait('the card is at another mint now'); return out; }
  const takes = cardTakesPieces(cx.read, cx.pinGiven);
  if (cx.budget === undefined) cx.budget = PIECES_PER_TAP;
  const n = lots.reduce((m, l) => m + l.pieces.filter((p) => !p.written).length, 0);
  let i = 0;
  for (const lot of lots) {
    if (!takes) {
      lot.why = cx.read.info.locked ? 'the card is locked' : !cx.read.info.paidList ? 'the card keeps no paid list and takes no piece'
        : 'the card takes change made for it only under its PIN';
      wait(lot.why, !cx.read.info.locked && cx.read.info.paidList);
      continue;
    }
    if (lot.state === 'stuck') lot.state = 'locked';
    const todo = lot.pieces.filter((p) => !p.written && !p.bad);
    if (lot.pieces.some((p) => !p.written && p.bad)) { lot.why = UNPROVED; wait(lot.why); }
    if (!todo.length) continue;
    if (todo.length > cx.room) { lot.why = 'the card has no room for ' + todo.length + ' more pieces'; wait(lot.why); continue; }
    // pieces a write began on before: only once the mint says they are unspent (`cardOwedPrune`)
    const doubted = todo.filter((p) => p.tried);
    if (doubted.length) {
      let states: Array<{ Y: string; state: string }> = [];
      try { states = await cx.mint.checkState(doubted.map((p) => yOfPiece(p, e))); } catch {
        lot.why = 'the mint has not been asked about this change yet'; wait(lot.why); continue;
      }
      // each state read by its Y, never by its place in the answer (a mint may order or leave out states)
      const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
      const stateOf = (p: (typeof doubted)[number]) => by.get(yOfPiece(p, e).toLowerCase());
      doubted.forEach((p) => { if (stateOf(p) === 'SPENT') { p.written = true; p.spent = true; } });
      if (doubted.some((p) => stateOf(p) !== 'UNSPENT' && stateOf(p) !== 'SPENT')) {
        lot.why = 'the mint could not say whether this change is spent'; wait(lot.why); await cx.journal.write(e); continue;
      }
      await cx.journal.write(e);
    }
    try {
      for (const p of lot.pieces) {
        if (p.written || p.bad || !p.dleq) continue;
        if (!(cx.budget! > 0)) { wait('the rest goes on at the next tap'); break; }
        i += 1;
        if (cx.onStep) cx.onStep(i, Math.max(n, i));
        p.tried = true;
        await cx.journal.write(e);
        const got = await cx.card.loadPiece(Object.assign({}, p, { dleq: p.dleq }), e.card.unit);
        // the card's word: confirmed only by a later tap's named read, or the mint showing it spent (`confirmPieces`)
        p.written = true;
        p.place = got.place;
        delete p.confirmed;
        cx.budget! -= 1;
        if (got.how === 'written') { out.written += p.amount; out.pieces += 1; cx.room = Math.max(0, cx.room - 1); }
        await cx.journal.write(e);
      }
      if (lot.pieces.every((p) => p.written)) { lot.state = 'written'; delete lot.why; }
      await cx.journal.write(e);
    } catch (err) {
      // the card gone, or the caller's stop: what is left is kept for the card's next tap
      if (err instanceof CardError && (err.kind === 'gone' || err.kind === 'stopped')) {
        out.gone = true;
        lot.why = 'the card left before all its change was written';
        await cx.journal.write(e);
        log('the card left before all its change was written back; it is kept for its next tap');
        return out;
      }
      if (err instanceof CardError) {
        lot.why = 'the card refused its change: ' + err.message;
        wait(lot.why, err.kind === 'pin-needed' || err.kind === 'pin-first');
        await cx.journal.write(e);
        log('the card refused change made for it (' + err.kind + '); it is kept for a later tap');
        return out;
      }
      throw err;
    }
  }
  return out;
}

/** The most pieces and change written on the card's word looked for in one tap. */
export const CONFIRM_PER_TAP = 8;

/**
 * What went onto the card on its word only, looked for on it in this tap: pieces made for it (a 9000 or "on the card already"
 * to LOAD_PROOF) and its own change (a 9000 or 6A94 to LOAD_CHANGE, or an opening it no longer lists, or a 6A88). Each is
 * looked for by a named read where the card said it put it, else at the places its listing shows of the same keyset and amount
 * (at most six); the card's change is known by its nonce and the mint's proof the card keeps (GET_DLEQ's r): Y + r·G is our
 * B_, and seen is `confirmed`.
 *
 * A piece made for the card (a leftover, an extra made back) is never confirmed by a read: a relay, or a device holding the
 * card's key, can answer any read with the nonce and C it saw go by in LOAD_PROOF. Found where it was written, it is a hint
 * only (not owed again in this tap, its place kept). Every such piece looked for, found or not, is asked of the mint (NUT-07):
 * - SPENT: confirmed (the card had it, and paid with it since);
 * - UNSPENT, and not found on the card: owed again (written at a tap with the PIN);
 * - UNSPENT, and found on the card: left as it is (still unconfirmed);
 * - no answer: left as it is.
 * A genuine leftover therefore stays unconfirmed until the card spends it (`settle` asks its mint again each time). At most
 * `CONFIRM_PER_TAP` a tap. Nothing here lets anything go.
 */
export async function confirmPieces(e: PaymentRow, cx: GiveBackContext): Promise<void> {
  if (!e.card || !e.card.dateKey) return;
  if (!cx.looked) cx.looked = new Set();
  if (cx.looked.has(e.id)) return;
  if (cx.lookBudget === undefined) cx.lookBudget = CONFIRM_PER_TAP;
  const card = e.card;
  const lots = (e.owed || []).filter((l) => l.state !== 'kept');
  const pieces = lots.flatMap((l) => l.pieces.filter((p) => p.written && !p.spent && !p.confirmed && !p.bad).map((p) => ({ l, p })));
  const change = (e.cardChange || []).filter((c) => !c.bad && !c.gone && !c.confirmed && (c.written || c.unlisted));
  if (!pieces.length && !change.length) return;
  cx.looked.add(e.id);
  const budget = { left: cx.lookBudget };
  const spend = () => { if (budget.left <= 0) return false; budget.left -= 1; cx.lookBudget = budget.left; return true; };
  const named = async (places: number[]) => {
    try { return await cx.card.named(places); } catch (err) {
      if (err instanceof CardError && (err.kind === 'gone' || err.kind === 'stopped')) throw err;
      return [];
    }
  };
  const near = (keyset: string, amount: number, date: number | null) => cx.read.pieces
    .filter((s) => s.keyset === keyset && s.amount === amount && (date === null || (s.date || 0) === date)).map((s) => s.i).slice(0, 6);
  // every piece looked for, and whether the card showed it (a hint only: it is not owed again in this tap)
  const looked: Array<{ l: OwedLot; p: CardPiece; seen: boolean }> = [];
  for (const x of pieces) {
    if (!spend()) break;
    const p = x.p;
    const places = p.place !== undefined && p.place >= 0 ? [p.place] : near(p.keyset, p.amount, p.date || 0);
    const hit = places.length ? (await named(places)).find((s) => s.state === 'unspent' && s.nonce === p.nonce && s.C.toLowerCase() === p.C.toLowerCase()) : undefined;
    if (hit) p.place = hit.i;
    looked.push({ l: x.l, p, seen: !!hit });
  }
  const changeUnseen: CardChangeOwed[] = [];
  const keyset = e.plan ? shortId(e.plan.keyset) : '';
  for (const c of change) {
    if (!spend()) break;
    const places = c.place !== undefined && c.place >= 0 ? [c.place] : near(keyset, c.amount, null);
    let seen = false;
    if (places.length) {
      const slots = (await named(places)).filter((s) => s.state === 'unspent' && s.amount === c.amount);
      const proofs = slots.length ? await cx.card.readDleq(slots.map((s) => s.i)).catch((err) => {
        if (err instanceof CardError && (err.kind === 'gone' || err.kind === 'stopped')) throw err;
        return [] as Array<{ r: string } | null>;
      }) : [];
      slots.forEach((s, k) => {
        const d = proofs[k];
        if (seen || !d || !/^[0-9a-f]{1,64}$/i.test(d.r) || (s.date || 0) !== (card.date || 0)) return;
        try {
          const B = blindMessage(ascii(cardSecret(s.nonce, card.dateKey!, s.date || 0, card.dateRefund || '')), BigInt('0x' + d.r)).B_.toHex(true);
          if (B === c.B_.toLowerCase()) { seen = true; c.written = true; c.confirmed = true; c.place = s.i; c.nonce = s.nonce; delete c.unlisted; }
        } catch { /* not this one */ }
      });
    }
    if (!seen && c.nonce) changeUnseen.push(c);
  }
  const ask: string[] = looked.map((x) => yOfPiece(x.p, e)).concat(changeUnseen.map((c) => yOf(cardSecret(c.nonce!, card.dateKey!, card.date || 0, card.dateRefund || ''))));
  if (ask.length) {
    let states: Array<{ Y: string; state: string }> | null = null;
    try { states = await cx.mint.checkState(ask); } catch { states = null; }
    if (states) {
      const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
      looked.forEach((x) => {
        const st = by.get(yOfPiece(x.p, e));
        if (st === 'SPENT') x.p.confirmed = true;
        else if (st === 'UNSPENT' && !x.seen) {
          (cx.log || (() => undefined))('a piece written on the card’s word is not on it and is unspent at the mint: it is owed again');
          x.p.written = false; x.p.tried = true; delete x.p.place;
          if (x.l.state === 'written') x.l.state = 'locked';
        }
      });
      for (const c of changeUnseen) if (by.get(yOf(cardSecret(c.nonce!, card.dateKey!, card.date || 0, card.dateRefund || ''))) === 'SPENT') { c.confirmed = true; c.written = true; delete c.unlisted; }
    }
  }
  await cx.journal.write(e);
}

const yOf = (secret: string) => hashToCurve(ascii(secret)).toHex(true);

/** The Y of a piece (NUT-07 checkstate), from the card's own secret for it (its date's keys). */
export function yOfPiece(p: CardPiece, e: PaymentRow): string {
  return hashToCurve(ascii(cardSecret(p.nonce, e.card!.dateKey!, p.date, e.card!.dateRefund || ''))).toHex(true);
}

export type { Unit };
