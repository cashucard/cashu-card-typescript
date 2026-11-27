/* The leftover rule as a choice of pieces, the same as card-rust's `plan::choose` (its vectors: LEFTOVER-CUT-VECTORS.json).
 *
 * A payment that the card's pieces cannot make exactly is made, in this order:
 * 1. exact pieces (no change at all);
 * 2. the card's own change (SPEND_ALL_CHANGE): the LARGEST parts of the overpay, in plain powers of two, as many as the card's
 *    free openings, the 16 outputs and the 32 pieces allow; no PIN;
 * 3. what is left after the card's own change, where it is worth no more than the fee to spend it again: kept with the payment
 *    (part of THE CARD PAYS, named on its own), no PIN;
 * 4. as a last resort, what is left written back under the PIN given at the till (LOAD_PROOF), in plain powers of two, the
 *    card making its largest parts itself as in 2;
 * 5. otherwise no payment. Nothing is ever overpaid silently.
 *
 * Of every set of at most `most` pieces of one date that covers the price and the mint's input fee on the set, the best by
 * SHAPE first (exact; the card's own change with nothing kept; anything else with no PIN; a leftover under the PIN), the
 * least overpay second, the fewest pieces third, the earliest date last. A set is searched past the first that covers, since
 * one more piece can turn change the card cannot make into change it can. Pieces of the same amount and fee are one choice
 * with a count, and one budget of `SEARCH_STEPS` sets serves every date of one call: past it, the best found so far stands. */
import { CARD_OPENINGS, CHANGE_OUTPUTS_MOST, CHANGE_PIECES_MOST } from './apdu.js';
import { PIECES_PER_TAP } from './change.js';
import { binary, setFee, type PickResult, type Usable } from './pick.js';

/** The most `input_fee_ppk` a keyset may ask for its pieces to be paid with here: one unit an input. A keyset that asks more is
 * not paid with (its pieces are counted as of another keyset) and a mint whose every active keyset of the unit asks more is
 * refused (`mint-fee`), so that no sum of fees can overflow and no piece is worth less than its own fee. */
export const PPK_MOST = 1000;

/** The sets one `chooseChange` call looks at, all dates together, each date an even share of what the dates before it left
 * (card-rust's SEARCH_STEPS and its sharing). */
export const SEARCH_STEPS = 60000;

/** How a payment leaves nothing over: exact pieces; the card's own change (`card-change`, possibly with something `kept`);
 * only something too small to be worth its fee, kept (`kept`); a leftover written back under the PIN (`leftover`). */
export type ChangeMode = 'exact' | 'card-change' | 'kept' | 'leftover';

export interface ChangeChoice {
  mode: ChangeMode;
  pick: PickResult;
  /** the card's own change outputs, its largest parts in powers of two (no PIN) */
  changeAmts: number[];
  /** what goes back as pieces written under the PIN, and those pieces (powers of two) */
  leftover: number;
  leftoverPieces: number[];
  /** what is worth no more than its fee to spend again: stays with the payment, in THE CARD PAYS and named on its own */
  kept: number;
  /** the card's own change, in all */
  cardChange: number;
}

export interface ChooseOptions {
  /** the card can make its own change here (its table has the mint's active keyset of the unit with its keys taught, and the
   * mint lists NUT-12 and NUT-09) */
  canChange: boolean;
  /** the openings the card has free */
  free: number;
  /** the integrator's most change outputs a card is asked to make */
  maxCardChange: number;
  /** the mint's largest amount in the paying keyset */
  top: number;
  /** the reader may ask for the PIN for a leftover (the card has a PIN and a paid list, is not locked, and the integrator allows it) */
  leftoverOk: boolean;
  /** the card's free places */
  room: number;
  /** the paying keyset's input_fee_ppk: the fee to spend a piece of change again */
  ppk: number;
  /** no longer used (the leftover is cut in plain powers of two); accepted for callers that still pass it */
  drawer?: number[];
  /** the most pieces of a payment; default 32 */
  most?: number;
}

type Shape = [ChangeMode, number, number, number];
const sumOf = (xs: number[]) => xs.reduce((n, x) => n + x, 0);

/** How an overpay `over` of a set of `n` pieces goes back: (mode, the card's own change, the leftover, what is kept), or null
 * where it cannot (a leftover that goes back neither as the card's change nor under the PIN). */
export function shapeFor(over: number, n: number, want: number, o: ChooseOptions): Shape | null {
  if (over === 0) return ['exact', 0, 0, 0];
  const changeRoom = o.canChange ? Math.max(0, Math.min(o.free, o.maxCardChange, CARD_OPENINGS)) : 0;
  const parts = binary(over, o.top);
  const worthItsFee = (x: number) => x > Math.ceil(binary(x, o.top).length * o.ppk / 1000);
  // with any change of the card's own, every output counts to 16: ours, the leftover's and the card's
  const k = n <= CHANGE_PIECES_MOST && binary(want, o.top).length + parts.length <= CHANGE_OUTPUTS_MOST ? Math.min(changeRoom, parts.length) : 0;
  const cc = sumOf(parts.slice(0, k));
  const rest = over - cc;
  if (rest === 0) return ['card-change', cc, 0, 0];
  if (!worthItsFee(rest)) {
    if (k === 0) return ['kept', 0, 0, rest];
    if (binary(want + rest, o.top).length + k <= CHANGE_OUTPUTS_MOST) return ['card-change', cc, 0, rest];
  }
  if (o.leftoverOk && binary(rest, o.top).length <= Math.min(PIECES_PER_TAP, o.room)) return ['leftover', cc, rest, 0];
  return null;
}

const rank = (mode: ChangeMode, kept: number) => (mode === 'exact' ? 0 : mode === 'card-change' && kept === 0 ? 1 : mode === 'leftover' ? 3 : 2);

type Found = { rank: number; over: number; n: number; set: Usable[]; shape: Shape };
const better = (a: Pick<Found, 'rank' | 'over' | 'n'>, b: Found | null) =>
  !b || a.rank < b.rank || (a.rank === b.rank && (a.over < b.over || (a.over === b.over && a.n < b.n)));

/** Why `chooseChangeWhy` found nothing: no set of at most 32 pieces covers the price and its fee (`no-cover`), or sets cover it
 * but each leaves change that can go back neither as the card's own nor under the PIN (`no-way`, `leftover` the least). */
export type NoChoice = { refused: 'no-cover' } | { refused: 'no-way'; leftover: number };

/** The leftover rule (above) for `want`: the pieces and how what is over goes back, or null where no set covers it or every
 * set that does leaves what can go back no way. */
export function chooseChange(usable: Usable[], want: number, o: ChooseOptions): ChangeChoice | null {
  const got = chooseChangeWhy(usable, want, o);
  return 'refused' in got ? null : got;
}

/** `chooseChange`, saying why where it finds nothing (card-rust's `NoChoice`). */
export function chooseChangeWhy(usable: Usable[], want: number, o: ChooseOptions): ChangeChoice | NoChoice {
  if (!(want > 0)) return { refused: 'no-cover' };
  let noWay = Infinity;
  const most = Math.min(o.most ?? CHANGE_PIECES_MOST, 128);
  let left = SEARCH_STEPS;
  const budget = { left: 0 };
  const dates = Array.from(new Set(usable.map((u) => u.date || 0))).sort((a, b) => a - b);
  let best: Found | null = null;
  for (let di = 0; di < dates.length; di++) {
    const d = dates[di];
    // this date's share of the steps left: the dates after it keep theirs
    const share = Math.floor(left / (dates.length - di));
    budget.left = share;
    const list = usable.filter((u) => (u.date || 0) === d).sort((a, b) => b.amount - a.amount || (a.ppk || 0) - (b.ppk || 0));
    const groups: Usable[][] = [];
    for (const u of list) {
      const g = groups[groups.length - 1];
      if (g && g[0].amount === u.amount && (g[0].ppk || 0) === (u.ppk || 0)) g.push(u); else groups.push([u]);
    }
    const suffix = new Array(groups.length + 1).fill(0);
    for (let g = groups.length - 1; g >= 0; g--) suffix[g] = suffix[g + 1] + groups[g].reduce((n, u) => n + u.amount, 0);
    let here: Found | null = null;
    const chosen: Usable[] = [];
    const visit = (g: number, sum: number, ppk: number) => {
      if (budget.left <= 0) return;
      budget.left -= 1;
      const n = chosen.length;
      const fee = Math.ceil(ppk / 1000);
      if (n > 0 && sum >= want + fee) {
        const over = sum - fee - want;
        const shape = shapeFor(over, n, want, o);
        if (shape) {
          const key = { rank: rank(shape[0], shape[3]), over, n };
          if (better(key, here)) here = Object.assign(key, { set: chosen.slice(), shape });
        } else noWay = Math.min(noWay, over);
        /* with every fee at most one unit a piece (PPK_MOST), a piece added never lowers the overpay: an exact set is never
         * bettered by more pieces, and once the best is exact or the card's own change, a set over by as much or more is not */
        if (over === 0) return;
        if (here && here.rank <= 1 && over >= here.over) return;
      }
      if (n >= most || g >= groups.length || sum + suffix[g] < want) return;
      for (let k = g; k < groups.length; k++) {
        let s = sum, p = ppk, added = 0;
        for (const u of groups[k]) {
          if (n + added >= most) break;
          chosen.push(u); added += 1;
          s += u.amount; p += u.ppk || 0;
          visit(k + 1, s, p);
          if (budget.left <= 0) break;
        }
        for (let x = 0; x < added; x++) chosen.pop();
        if (budget.left <= 0) return;
      }
    };
    visit(0, 0, 0);
    left -= share - Math.max(0, budget.left);
    if (here && better(here, best)) best = here;
  }
  if (!best) return noWay < Infinity ? { refused: 'no-way', leftover: noWay } : { refused: 'no-cover' };
  const b: Found = best;
  const s = sumOf(b.set.map((u) => u.amount)), fee = setFee(b.set);
  const [mode, cc, leftover, kept] = b.shape;
  return {
    mode, pick: { pieces: b.set, sum: s, fee, net: s - fee, over: s - fee - want },
    changeAmts: binary(cc, o.top), leftover, leftoverPieces: binary(leftover, o.top), kept, cardChange: cc,
  };
}
