/* Which of a card's pieces pay.
 *
 * Usable: of a keyset the mint lists, of the payment's unit, with no date or a date at least a day ahead of the reader's own
 * time (a MUST on 3.0), and with the mint's proof checked. One signature covers pieces of one date only, and one unit. Up to
 * 32 pieces where that pays (the most a payment with the card's own change may have), and up to 128 only where nothing fewer
 * does. Of the sets that cover `want` and the mint's input fee on them, an exact one first (no change at all), else the
 * smallest overpay, fewer pieces breaking a tie; the earliest date that can pay goes first. */
import type { Slot } from './apdu.js';

export interface Usable extends Slot {
  /** the keyset's full id at the mint */
  id: string;
  /** the keyset's input_fee_ppk */
  ppk: number;
}

export const ONLINE_MARGIN = 24 * 3600;
/** The most pieces of a payment with the card's own change (6AA0 past it), tried first. */
export const ALL_EASY = 32;
/** The most places of any payment (6A96 past it). */
export const ALL_WIDE = 128;

export function setFee(set: Array<{ ppk: number }>): number {
  return Math.ceil(set.reduce((n, p) => n + (p.ppk || 0), 0) / 1000);
}

const sum = (set: Array<{ amount: number }>) => set.reduce((n, p) => n + p.amount, 0);

/** The most search steps for one date's pieces in one pass (each step a sum, and with `accept` one cut of the overpay in
 * powers of two). Past it, the best set found so far stands, and none found is none: the leftover rule then goes to its
 * next step. */
export const SEARCH_STEPS = 200000;

/**
 * The best set of at most `most` pieces from `pool` (one date) whose worth less the fee on it is at least `want`: the least
 * overpay, fewer pieces breaking a tie. With `accept`, only a set whose overpay it accepts counts (the card's own change: the
 * overpay must fit the free openings and the 16-output cap), and a set it refuses is grown further, since one more piece
 * can make an overpay that fits (13 from {16, 8, 8, 1} with one opening free: {16, 1}, overpay 4, one output). `budget`
 * counts the steps left.
 */
function bestIn(pool: Usable[], want: number, most: number, budget: { left: number }, accept?: (over: number) => boolean): Usable[] | null {
  const list = pool.slice().sort((a, b) => b.amount - a.amount);
  const n = list.length;
  const tail: number[] = new Array(n + 1).fill(0);
  for (let i = n - 1; i >= 0; i--) tail[i] = tail[i + 1] + list[i].amount;
  const maxPpk = list.reduce((m, p) => Math.max(m, p.ppk || 0), 0);
  let best: Usable[] | null = null, bestOver = Infinity;
  const chosen: Usable[] = [];
  const walk = (i: number, s: number, ppk: number) => {
    if (--budget.left < 0 || bestOver === 0) return;
    const net = s - Math.ceil(ppk / 1000);
    if (chosen.length && net >= want) {
      const over = net - want;
      if (!accept || accept(over)) {
        if (over < bestOver || (over === bestOver && best && chosen.length < best.length)) { bestOver = over; best = chosen.slice(); }
        return;   // more pieces only add worth
      }
    }
    if (chosen.length >= most || i >= n) return;
    // even every piece left (less the most fee they could add) does not reach it
    if (s + tail[i] - Math.ceil((ppk + maxPpk * Math.min(most - chosen.length, n - i)) / 1000) < want) return;
    // a set already over by more than the best overpay, before any fee, is no better
    if (s - want > bestOver + Math.ceil((ppk + maxPpk * most) / 1000)) return;
    for (let k = i; k < n; k++) {
      // the same amount twice in a row at the same depth is the same branch
      if (k > i && list[k].amount === list[k - 1].amount && list[k].date === list[k - 1].date && list[k].ppk === list[k - 1].ppk) continue;
      chosen.push(list[k]);
      walk(k + 1, s + list[k].amount, ppk + (list[k].ppk || 0));
      chosen.pop();
      if (bestOver === 0 || budget.left < 0) return;
    }
  };
  walk(0, 0, 0);
  return best;
}

export interface PickResult { pieces: Usable[]; sum: number; fee: number; net: number; over: number }

/** Pieces grouped by date, earliest first (`cardDateGroups`). */
export function dateGroups(pieces: Usable[]): Usable[][] {
  const by = new Map<number, Usable[]>();
  for (const p of pieces) { const d = p.date || 0; if (!by.has(d)) by.set(d, []); by.get(d)!.push(p); }
  return Array.from(by.keys()).sort((a, b) => a - b).map((d) => by.get(d)!);
}

/** The pieces to pay `want` with, or null when none do. `most`: no more pieces than this (32 where the card will make change).
 * `accept`: only a set whose overpay it accepts (see `bestIn`). At most `SEARCH_STEPS` steps a date in a pass. */
export function choosePieces(usable: Usable[], want: number, opts: { exactOnly?: boolean; most?: number; accept?: (over: number) => boolean } = {}): PickResult | null {
  if (!(want > 0)) return null;
  const groups = dateGroups(usable);
  const pass = (most: number): Usable[] | null => {
    let found: Usable[] | null = null, foundOver = Infinity;
    for (const g of groups) {
      const set = bestIn(g, want, most, { left: SEARCH_STEPS }, opts.accept);
      if (!set) continue;
      const over = sum(set) - setFee(set) - want;
      if (over === 0) return set;                 // the earliest date with an exact set
      if (over < foundOver) { found = set; foundOver = over; }
    }
    return opts.exactOnly ? null : found;
  };
  let pieces = pass(Math.min(opts.most ?? ALL_EASY, ALL_EASY));
  if (!pieces && (opts.most ?? ALL_WIDE) > ALL_EASY) pieces = pass(Math.min(opts.most ?? ALL_WIDE, ALL_WIDE));
  if (!pieces) return null;
  const s = sum(pieces), fee = setFee(pieces);
  return { pieces, sum: s, fee, net: s - fee, over: s - fee - want };
}

/** The powers of two an amount is, largest first, none above `top` (`cardBinary`). */
export function binary(n: number, top = 0): number[] {
  const out: number[] = [];
  const cap = top > 0 ? top : 1e15;
  let d = 1;
  while (d * 2 <= n && d * 2 <= cap) d *= 2;
  for (let rest = Math.max(0, Math.floor(Number(n) || 0)); d >= 1; d /= 2) {
    while (rest >= d) { out.push(d); rest -= d; }
  }
  return out;
}

/** How many powers of two `n` is (`piecesFor`). */
export function popcount(n: number): number {
  let v = Math.max(0, Math.round(Number(n) || 0)), bits = 0;
  while (v) { bits += v & 1; v = Math.floor(v / 2); }
  return bits;
}
