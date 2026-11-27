/* sale.ecash: the ecash a phone sent down the tap, taken for a sale. Every check comes before anything is sent; then one
 * swap at the payer's mint makes the receiver's own fresh ecash (its DLEQ checked) and, for an overpayment, change locked
 * to the key the payer gave (`changeTo`). The journal holds the swap before it is sent and the signed pieces before 200 is
 * answered, since the reference phone app's payer forgets its copy on 200.
 *
 * The answers, as the reference phone app's payer reads them: 200, written down; 422, refused and nothing taken (the sale already paid or
 * closed included); 409 only when the mint says a piece was spent; 504 when the mint did not answer within 20 seconds,
 * the checks included (the journal knows, and `settle` finishes it). */
import { getEncodedToken, hasValidDleq, hashToCurve, pointFromHex, type Proof } from '@cashu/cashu-ts';
import { hexOf, randomBytes } from './bytes.js';
import type { Unit } from './card.js';
import { changeWorth, freshOutput, outputOf, ownProofs, readSig, unblind } from './change.js';
import type { Journal, OutputSecret, PaymentRow, SaleRow } from './journal.js';
import { readJson, JsonNumber, type JsonValue } from './payload.js';
import { KeysetMismatchError, MintClient, MintHttpError, inputFee, type BlindSignatureJson, type KeysetKeys, type ProofJson } from './mint.js';
import { binary } from './pick.js';
import { PPK_MOST } from './choose.js';

/** What `sale.ecash` answers: the status the payer is sent, `why` in words for the payer's screen, and the change token to
 * send it (locked to its `changeTo`). */
/** `kind`, for the till only, where the sale's records say why nothing was taken: an archive running now holds the sale
 * (`sale-busy`: try again), the sale was archived (`sale-archived`), or its row does not read (`sale-unreadable`). */
export interface Answer { status: 200 | 409 | 422 | 504; why?: string; change?: string; kind?: 'sale-busy' | 'sale-archived' | 'sale-unreadable' }

/** The most a phone's payment may hold. */
export const ECASH_MOST_PIECES = 300;
/** The time the payer is answered within, its checks included: under the payer's own 25 seconds. */
export const ECASH_ANSWER_MS = 20000;

export interface EcashContext {
  journal: Journal;
  /** a client for the mint, whose every call ends by `ms` from now */
  mint: (url: string, ms: number) => MintClient;
  now: () => number;
  log: (line: string) => void;
  /** the least of the payout for a unit (0 for none): a payment under it waits, `under-least` */
  least: (unit: Unit) => number;
  /** whether a payment of `amount` in `pieces` pieces at this mint would wait past the payout's most, or make a delivery
   * of more pieces than one holds */
  overMost: (mint: string, unit: Unit, amount: number, pieces: number) => Promise<boolean>;
  /** payment rows a take is still working on: `settle` leaves them alone */
  working: Set<string>;
  /** an .onion mint may be reached over http (`Config.allowOnion`) */
  allowOnion: boolean;
}

/** Whether a mint at `url` is reached at all: over https, or an .onion over http where the integrator allows onions (Tor
 * carries it). The one rule for a card's mint and a phone's. */
export function mintReachable(url: string, allowOnion: boolean): boolean {
  let u: URL;
  try { u = new URL(String(url)); } catch { return false; }
  if (u.protocol === 'https:') return true;
  return u.protocol === 'http:' && allowOnion && /\.onion$/.test(u.hostname.toLowerCase());
}

/** Whether a compressed key is a point on the curve: change locked to one that is not could never be spent. */
function onCurve(hex: string): boolean {
  try { pointFromHex(hex); return true; } catch { return false; }
}

const norm = (u: string) => String(u || '').replace(/\/+$/, '');
const sumOf = (list: Array<{ amount: number }>) => list.reduce((n, p) => n + p.amount, 0);

/** The words the payer is shown, by what was found (the shared vectors' own, ecash-take.json). */
export const WHY = {
  read: 'That payment does not read.',
  request: 'That payment is for another request.',
  mint: 'That payment is at a mint this request does not take.',
  unit: 'That payment is in another unit than the request.',
  count: 'That payment holds too few or too many pieces.',
  piece: 'That payment holds a piece that does not read.',
  keyset: 'That payment holds a piece of a keyset this mint does not list for its unit.',
  keys: 'The mint gives keys for this payment’s keyset that do not match its id, so this receiver does not take it.',
  twice: 'That payment names the same piece twice.',
  locked: 'That payment holds a locked piece.',
  dleq: 'That payment holds a piece whose mint proof does not hold.',
  short: 'That payment is short of the price after the mint’s fee.',
  key: 'That payment names a change key that is not a key.',
  fee: 'That payment is at a mint whose fee is over what this receiver takes.',
  nokey: 'That payment is over the price and names no key for its change.',
  paid: 'This sale is paid already.',
  busy: 'The till is putting this sale’s records away. Nothing was taken: try again in a moment.',
  archived: 'This sale is over: its records were put away. Nothing was taken.',
  unreadable: 'This sale’s record cannot be read on this till. Nothing was taken: ask the cashier.',
  card: 'This sale is being paid by a card. Wait for the cashier.',
  spent: 'The mint says a piece of that payment is spent.',
  kept: 'The change was worth less than its fee and stays with the payment.',
  most: 'This receiver cannot hold more for delivery now. Nothing was taken.',
  lightning: 'This receiver takes Lightning only now. Nothing was taken.',
  refused: 'The mint refused that payment. Nothing was taken.',
  signature: 'The mint’s signature on what it gave back could not be checked. Ask the cashier before paying again.',
  silent: 'The mint did not answer in time. The payment may have landed. Swap your pieces back to yourself before paying another way.',
  unreached: 'The mint could not be reached, so nothing was taken.',
} as const;

const answer = (status: Answer['status'], why: keyof typeof WHY): Answer => ({ status, why: WHY[why] });

/** NUT-11 P2PK secret locking change to the payer's key. */
export function p2pkSecret(key: string): string {
  return JSON.stringify(['P2PK', { nonce: hexOf(randomBytes(32)), data: key }]);
}

const isLocked = (secret: string) => {
  if (!secret.trimStart().startsWith('[')) return false;
  try { const s = JSON.parse(secret); return Array.isArray(s) && typeof s[0] === 'string'; } catch { return false; }
};

/** Ask for keys once per keyset in one take. */
const keysOf = (mint: MintClient) => { const got = new Map<string, Promise<KeysetKeys>>(); return (id: string) => { let k = got.get(id); if (!k) { k = mint.keys(id); got.set(id, k); } return k; }; };

/**
 * Take a phone's payment for a sale (API.md section 5, `sale.ecash`). `live` says whether the sale may take a payment now
 * (not closed, none `taking`, `held`, `delivered` or `exported`); the caller holds the sale while this runs.
 */
export async function takeEcash(cx: EcashContext, sale: SaleRow, text: string, live: () => Promise<boolean>, byCard: () => Promise<boolean> = async () => false): Promise<Answer> {
  const started = cx.now();
  const left = () => ECASH_ANSWER_MS - (cx.now() - started);
  let p: Record<string, JsonValue>;
  try { p = readJson(text); } catch { return answer(422, 'read'); }
  if (!(await live())) return answer(422, (await byCard()) ? 'card' : 'paid');
  if (!sale.mints.length) return answer(422, 'lightning');
  if (p.id !== sale.request) return answer(422, 'request');
  // a sale row stored before the scheme rule may name a mint without https: never reached
  if (typeof p.mint !== 'string' || !sale.mints.includes(norm(p.mint)) || !mintReachable(p.mint, cx.allowOnion)) return answer(422, 'mint');
  if (p.unit !== sale.unit) return answer(422, 'unit');
  if (!Array.isArray(p.proofs)) return answer(422, 'read');
  if (!p.proofs.length || p.proofs.length > ECASH_MOST_PIECES) return answer(422, 'count');
  if (p.changeTo !== undefined && (typeof p.changeTo !== 'string' || !/^0[23][0-9a-f]{64}$/.test(p.changeTo) || !onCurve(p.changeTo))) return answer(422, 'key');
  const proofs: ProofJson[] = [];
  for (const x of p.proofs) {
    const o = x as Record<string, JsonValue>;
    // a whole number under 2^53, so that every sum of the pieces is exact
    const amount = o && o.amount instanceof JsonNumber && /^[1-9][0-9]{0,15}$/.test(o.amount.raw) && Number.isSafeInteger(Number(o.amount.raw)) ? Number(o.amount.raw) : 0;
    if (!o || typeof o !== 'object' || Array.isArray(o) || !(amount > 0) || typeof o.id !== 'string' || !/^[0-9a-f]{16,66}$/i.test(o.id)
        || typeof o.secret !== 'string' || !o.secret || typeof o.C !== 'string' || !/^0[23][0-9a-f]{64}$/i.test(o.C)) return answer(422, 'piece');
    const proof: ProofJson = { id: o.id, amount, secret: o.secret, C: o.C };
    const d = o.dleq as Record<string, JsonValue> | undefined;
    if (d !== undefined) {
      if (!d || typeof d !== 'object' || typeof d.e !== 'string' || typeof d.s !== 'string' || typeof d.r !== 'string') return answer(422, 'dleq');
      proof.dleq = { e: d.e, s: d.s, r: d.r };
    }
    proofs.push(proof);
  }
  // their sum exact too: past 2^53 no sum, fee or change of them is
  if (!Number.isSafeInteger(sumOf(proofs))) return answer(422, 'read');
  if (new Set(proofs.map((x) => x.secret)).size !== proofs.length) return answer(422, 'twice');
  if (proofs.some((x) => isLocked(x.secret))) return answer(422, 'locked');

  const url = norm(p.mint);
  const unit = sale.unit;
  const timed = (fn: (m: MintClient) => Promise<unknown>) => (left() > 0 ? fn(cx.mint(url, left())) : Promise.reject(new Error('out of time')));
  let keysets, active, activeKeys: KeysetKeys;
  const keys = keysOf(cx.mint(url, Math.max(1, left())));
  try {
    keysets = (await timed((m) => m.keysets())) as Awaited<ReturnType<MintClient['keysets']>>;
    for (const x of proofs) {
      const ks = keysets.find((k) => k.id === x.id);
      if (!ks || ks.unit !== unit) return answer(422, 'keyset');
    }
    // a fee above one unit an input (PPK_MOST): the mint is refused, as a card's is
    if (keysets.some((k) => k.unit === unit && (k.inputFeePpk || 0) > PPK_MOST)) return answer(422, 'fee');
    active = keysets.filter((k) => k.unit === unit && k.active).sort((a, b) => (a.inputFeePpk || 0) - (b.inputFeePpk || 0))[0];
    if (!active) return answer(422, 'unit');
    activeKeys = await keys(active.id);
    for (const x of proofs) {
      if (!x.dleq) continue;
      const k = await keys(x.id);
      let good = false;
      try { good = hasValidDleq(x as unknown as Proof, { id: k.id, keys: k.keys }, { require: true }) === true; } catch { good = false; }
      if (!good) return answer(422, 'dleq');
    }
  } catch (err) {
    // keys that do not match their keyset id (ts-card-2): the mint answered, and its keys are refused, not taken for unreached
    if (err instanceof KeysetMismatchError) return answer(422, 'keys');
    // nothing is sent before this: a mint that cannot be reached took nothing
    return answer(422, 'unreached');
  }
  if (left() <= 0) return answer(422, 'unreached');

  const fee = inputFee(proofs.map((x) => x.id), keysets);
  const value = sumOf(proofs);
  if (value - fee < sale.amount) return answer(422, 'short');
  const top = Math.max(...Object.keys(activeKeys.keys).map(Number).filter((n) => n > 0));
  const over = value - fee - sale.amount;
  const changeTo = typeof p.changeTo === 'string' ? p.changeTo : '';
  const { give, pieces } = changeWorth(over, active.inputFeePpk || 0, (x) => binary(x, top));
  if (give > 0 && !changeTo) return answer(422, 'nokey');
  const kept = over - give;
  const row: PaymentRow = {
    kind: 'payment', id: 'pay:' + hexOf(randomBytes(16)), sale: sale.sale.id, how: 'ecash', state: 'taking', step: 'signed',
    at: cx.now(), mint: url, unit, amount: sale.amount, fee,
    swap: { keyset: active.id, inputs: proofs.map((x) => ({ id: x.id, amount: x.amount, secret: x.secret, C: x.C })),
            own: binary(sale.amount + kept, top).map((a) => freshOutput(a, active.id)),
            change: pieces.map((a) => outputOf(p2pkSecret(changeTo), a, active.id)) },
  };
  if (await cx.overMost(url, unit, sale.amount + kept, row.swap!.own.length)) return answer(422, 'most');
  if (changeTo) row.changeTo = changeTo;
  if (kept > 0) row.kept = kept;
  cx.working.add(row.id);
  try {
    await cx.journal.write(row);
    return await sendSwap(cx, row, left(), true);
  } finally {
    cx.working.delete(row.id);
  }
}

/** The signatures for `outputs` the mint signed before (NUT-09), in their order; null unless every one. Throws when the
 * mint could not be asked, which is never read as "it gave nothing". */
export async function restoreOutputs(mint: MintClient, outputs: Array<{ amount: number; id: string; B_: string }>): Promise<BlindSignatureJson[] | null> {
  const r = await mint.restore(outputs);
  const by = new Map(r.outputs.map((x, k) => [x.B_.toLowerCase(), r.signatures[k]]));
  const sigs = outputs.map((x) => by.get(x.B_.toLowerCase()));
  return sigs.every(Boolean) ? (sigs as BlindSignatureJson[]) : null;
}

/**
 * What a mint's refusal of a swap says, read against what the mints in the field truly send (Nutshell 0.16 to main, CDK 0.8 to
 * main, both numberings of the NUT error table), by its words first where the number alone does not say:
 * - `signed` (our outputs were signed before: the swap may have landed): "already signed" / "have already been signed"; 10002
 *   (old numbering), 11003 (new);
 * - `pending`: any "pending" ("proofs are pending", CDK's "Token Pending", "outputs are pending"); 11004 (new: outputs
 *   pending); 11012 (CDK up to 0.14: proofs pending); a bare 11002 (new numbering: proofs pending);
 * - `spent`: "already spent" ("Token already spent.", "proofs already spent", CDK's "Token Already Spent"); 11001;
 * - `final`, a refusal that cannot have landed: in words, not balanced (Nutshell's 11000 "... are not balanced.", "input amounts
 *   ... less than output", CDK's "Transaction inputs should equal outputs less fee" under 11002 in CDK up to 0.14, "Insufficient
 *   funds"), not verified ("proofs could not be verified", CDK's 9999 "Token not verified", "no secret in proofs", "Could not
 *   verify DLEQ proof"), a keyset unknown, inactive or expired (Nutshell's 11000 "keyset id unknown." / "keyset id inactive.",
 *   CDK's 9999 "Unknown Keyset" / "Inactive Keyset", "Keyset has expired", "No active keyset", "Keyset id not known"), a unit
 *   not supported or mixed ("unit 'x' not supported in any keyset.", "Unit unsupported", "inputs have different units.", "Input
 *   unit must match output"), duplicates, "Maximum inputs/outputs exceeded"; in numbers, 10000 (Nutshell's unit not supported
 *   up to 0.20), 10001 and 10003 (not verified), 11005 to 11011 and 11013 to 11017 (not balanced or unit, amount, duplicates,
 *   units, most inputs and outputs, batch), 12001 to 12003 (keyset unknown, inactive, expired);
 * - `unknown`: anything else (no number, 0, Nutshell's 11000 with other words, CDK's 9999 and 50000 with other words, a rate
 *   limit, a number not in the table): never final by itself, read against the mint's state.
 * The reading is used only for a phone's swap: a card's signed swap is read against the mint's state alone.
 */
export function readRefusal(err: { code: number | null; detail: string }): 'spent' | 'signed' | 'pending' | 'final' | 'unknown' {
  const said = String(err.detail || '').toLowerCase();
  const c = err.code;
  if (/already (been )?signed/.test(said)) return 'signed';
  if (/pending/.test(said)) return 'pending';
  if (/already spent/.test(said)) return 'spent';
  if (FINAL_WORDS.some((w) => w.test(said))) return 'final';
  if (c === 10002 || c === 11003) return 'signed';
  if (c === 11004 || c === 11012 || c === 11002) return 'pending';
  if (c === 11001) return 'spent';
  if (c === 10000 || c === 10001 || c === 10003 || (c !== null && ((c >= 11005 && c <= 11011) || (c >= 11013 && c <= 11017) || (c >= 12001 && c <= 12003)))) return 'final';
  return 'unknown';
}
/** Words that mean a refusal that cannot have landed, as Nutshell and CDK send them (errcodes table in the review's sources). */
const FINAL_WORDS: RegExp[] = [
  /are not balanced/, /less than output/, /inputs should equal outputs less fee/, /insufficient funds/,
  /could not be verified/, /token not verified/, /no secret in proofs/, /could not verify dleq/,
  /keyset id (unknown|inactive)/, /keyset is inactive/, /(unknown|inactive) keyset/, /keyset has expired/, /no active keyset/, /keyset id not known/, /keyset not found/,
  /not supported in any keyset/, /unit unsupported/, /different units/, /not of same unit/, /unit must match output/, /multiple units/,
  /duplicate (inputs|outputs)/, /maximum (inputs|outputs) exceeded/,
];

/** What a swap the mint refused came to: our outputs' signatures (it landed), `refused` (nothing of ours landed or will),
 * `replan` (the inputs unspent and the outputs' keyset no longer active: the outputs are made again in the active keyset and
 * the swap sent again), or `wait` (it may have landed, or may yet; the row stays waiting and `settle` asks again). */
export type AfterRefusal = BlindSignatureJson[] | { refused: true; spent: boolean } | 'wait' | 'replan';

/** How many separate answers of the mint, and over how long, end a phone's swap that had no definite answer: every input
 * unspent and nothing restored (the payer still holds its ecash: refused, the sale free again), or every input spent and
 * nothing restored (refused as spent), each time the same, `ECASH_SETTLES` times, the last at least `ECASH_SETTLE_MS` after
 * the first. One answer of the mint never ends it. */
export const ECASH_SETTLES = 3;
export const ECASH_SETTLE_MS = 60_000;

/**
 * A phone's swap that was refused or not answered, read so that a take is written refused only when nothing of ours can have
 * landed, and only on evidence that cannot be one wrong answer:
 * - a 4xx `spent` to the take's own first send: the mint's answer to it (refused, 409);
 * - otherwise the inputs are asked (NUT-07): any pending, or not every input named, or the mint silent: wait.
 * - every input unspent: the outputs' keyset no longer active, `replan`; a 4xx `final` to the take's own first send, refused;
 *   else counted (`checks`), refused once `ECASH_SETTLES` such answers came over `ECASH_SETTLE_MS`;
 * - every input spent: our outputs asked back (NUT-09), the current set and any set made before a `replan`: had back, the swap
 *   landed; else a 4xx `final` or `spent` to the first send, refused as spent; else counted as above.
 */
export async function afterRefusal(mint: MintClient, row: PaymentRow, err: unknown, first: boolean, now: number):
  Promise<AfterRefusal> {
  const s = row.swap!;
  const http4 = err instanceof MintHttpError && err.refused;
  // a 5xx that carries a number is read too (CDK 0.8 answers every refusal with 500), but never as a definite answer
  const r = err instanceof MintHttpError && (http4 || err.code !== null) ? readRefusal(err) : 'unknown';
  if (http4 && first && r === 'spent') return { refused: true, spent: true };
  const definite = http4 && first && r === 'final';
  const ys = s.inputs.map((x) => hashToCurve(new TextEncoder().encode(x.secret)).toHex(true));
  let states: Array<{ Y: string; state: string }>;
  try { states = await mint.checkState(ys); } catch { return definite ? { refused: true, spent: false } : 'wait'; }
  const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
  const of = ys.map((y) => by.get(y));
  if (of.some((x) => x !== 'SPENT' && x !== 'UNSPENT')) return 'wait';
  if (of.every((x) => x === 'UNSPENT')) {
    let keysets: Awaited<ReturnType<MintClient['keysets']>>;
    try { keysets = await mint.keysets(true); } catch { return 'wait'; }
    const ks = keysets.find((k) => k.id === s.keyset);
    if (!ks || !ks.active) return keysets.some((k) => k.unit === row.unit && k.active) ? 'replan' : 'wait';
    // nothing restored either (a mint that says unspent and signed our outputs is not believed on the first)
    let back: { plan: number; sigs: BlindSignatureJson[] } | null;
    try { back = await restoreAny(mint, row); } catch { return 'wait'; }
    if (back) { if (back.plan >= 0) usePlan(row, back.plan); return back.sigs; }
    if (definite) return { refused: true, spent: false };
    // "already signed", "pending" or "already spent" against inputs shown unspent: the two answers disagree, so neither counts
    if (r === 'signed' || r === 'pending' || r === 'spent') return 'wait';
    return seen(row, 'unspent', now) ? { refused: true, spent: false } : 'wait';
  }
  if (!of.every((x) => x === 'SPENT')) return 'wait';
  let sigs: { plan: number; sigs: BlindSignatureJson[] } | null;
  try { sigs = await restoreAny(mint, row); } catch { return 'wait'; }
  if (sigs) {
    if (sigs.plan >= 0) usePlan(row, sigs.plan);
    return sigs.sigs;
  }
  if (definite) return { refused: true, spent: true };
  if (r === 'signed' || r === 'pending') return 'wait';
  return seen(row, 'spent', now) ? { refused: true, spent: true } : 'wait';
}

/** One more answer of the mint of the same kind for a phone's swap with no definite answer; whether enough came to end it. A
 * different kind, or a clock put back, begins the count again. */
function seen(row: PaymentRow, kind: 'unspent' | 'spent', now: number): boolean {
  const c = row.checks;
  if (!c || c.kind !== kind || now < c.first) row.checks = { kind, n: 1, first: now };
  else c.n += 1;
  return row.checks!.n >= ECASH_SETTLES && now - row.checks!.first >= ECASH_SETTLE_MS;
}

const outsOf = (p: { own: OutputSecret[]; change: OutputSecret[] }) => p.own.concat(p.change).map((o) => ({ amount: o.amount, id: o.id, B_: o.B_ }));

/** Our outputs' signatures had back (NUT-09): the current set (`plan` -1), or a set made before a `replan` (its index). */
async function restoreAny(mint: MintClient, row: PaymentRow): Promise<{ plan: number; sigs: BlindSignatureJson[] } | null> {
  const s = row.swap!;
  const now = await restoreOutputs(mint, outsOf(s));
  if (now) return { plan: -1, sigs: now };
  const earlier = s.earlier || [];
  for (let k = earlier.length - 1; k >= 0; k--) {
    const got = await restoreOutputs(mint, outsOf(earlier[k]));
    if (got) return { plan: k, sigs: got };
  }
  return null;
}

/** An earlier set of outputs made current (its signatures were had back); the current one kept among the earlier. */
function usePlan(row: PaymentRow, k: number): void {
  const s = row.swap!;
  const earlier = s.earlier!.slice();
  const [was] = earlier.splice(k, 1);
  earlier.push({ keyset: s.keyset, own: s.own, change: s.change });
  s.keyset = was.keyset; s.own = was.own; s.change = was.change; s.earlier = earlier;
}

/** A phone's swap whose outputs' keyset the mint no longer lists active (its inputs unspent): the outputs made again in the
 * active keyset of the unit, the same amounts and the same lock on the change, journalled before the swap is sent again; the
 * set made before is kept (`swap.earlier`), asked back too should the inputs show spent. */
async function replanOutputs(cx: EcashContext, mint: MintClient, row: PaymentRow): Promise<boolean> {
  const s = row.swap!;
  const keysets = await mint.keysets(true).catch(() => null);
  const active = keysets && keysets.filter((k) => k.unit === row.unit && k.active).sort((a, b) => (a.inputFeePpk || 0) - (b.inputFeePpk || 0))[0];
  if (!active) return false;
  const keys = await mint.keys(active.id).catch(() => null);
  if (!keys) return false;
  const top = Math.max(...Object.keys(keys.keys).map(Number).filter((n) => n > 0));
  const own = binary(sumOf(s.own), top).map((a) => freshOutput(a, active.id));
  const change = s.change.length && row.changeTo ? binary(sumOf(s.change), top).map((a) => outputOf(p2pkSecret(row.changeTo!), a, active.id)) : [];
  s.earlier = (s.earlier || []).concat([{ keyset: s.keyset, own: s.own, change: s.change }]);
  s.keyset = active.id; s.own = own; s.change = change;
  delete row.checks;
  await cx.journal.write(row);
  cx.log('a phone’s payment was made again in the mint’s active keyset (the one it was set out in was retired)');
  return true;
}

/**
 * Send a payment's swap (the same outputs only), or have its answer back by restoring them (NUT-09). `first` is the
 * take's own try; `settle` sends it again with `first` false. A refusal or no answer is read by `afterRefusal`; outputs at a
 * retired keyset are made again (`replanOutputs`) and sent once more.
 */
export async function sendSwap(cx: EcashContext, row: PaymentRow, ms: number, first: boolean): Promise<Answer> {
  const mint = cx.mint(row.mint, Math.max(1, ms));
  let sigs: BlindSignatureJson[] | null = null;
  if (!first) {
    const got = await restoreAny(mint, row).catch(() => null);
    if (got) { if (got.plan >= 0) usePlan(row, got.plan); sigs = got.sigs; }
  }
  for (let round = 0; !sigs; round++) {
    const s = row.swap!;
    try {
      sigs = await mint.swap(s.inputs, outsOf(s));
    } catch (err) {
      const after = await afterRefusal(mint, row, err, first, cx.now());
      if (after === 'replan' && round < 1 && await replanOutputs(cx, mint, row)) { first = first && err instanceof MintHttpError && err.refused; continue; }
      if (after === 'wait' || after === 'replan') {
        await cx.journal.write(row);
        cx.log('the mint did not settle a phone’s payment; it is kept and finished by settle');
        return answer(504, 'silent');
      }
      if (!Array.isArray(after)) {
        const detail = err instanceof MintHttpError ? (err.detail || 'HTTP ' + err.status) : String((err as Error).message || err);
        row.step = 'refused';
        row.state = 'none';
        row.why = (after.spent ? 'spent: ' : 'refused: ') + detail;
        await cx.journal.write(row);
        cx.log('a phone’s payment was ' + (after.spent ? 'spent already' : 'refused') + ' at the mint: ' + detail);
        return answer(after.spent ? 409 : 422, after.spent ? 'spent' : 'refused');
      }
      sigs = after;
    }
  }
  // a signature without its DLEQ (the receiver's or the payer's change) asked again by B_ once, in this answer
  sigs = await withDleqs(mint, outsOf(row.swap!), sigs);
  return landed(cx, row, sigs);
}

/** What a phone's swap with no definite answer is marked once its sale is closed (`sale.close`): the payer was answered 504 and
 * may have paid another way (`paid-twice` for a sale closed paid, `late` for one withdrawn). */
export const LATE_WHY = 'sale-closed';

/**
 * `settle`'s part for a phone's swap with no definite answer whose sale was closed meanwhile (the payer, answered 504, paid
 * another way, or the sale was withdrawn). The swap is NEVER sent again: the payer still holds its ecash. The row is marked
 * `extra` (`paid-twice` or `late`) and the mint is asked only:
 * - our outputs restored (NUT-09: the first send had landed after all): the ecash is the payer's, held as `extra` (never paid
 *   out by `settle`, listed by `payments()`, `export(paymentId)` takes it out for the payer);
 * - every input unspent with nothing restored, or every input spent with nothing restored (the payer swapped its pieces back
 *   to itself), the same `ECASH_SETTLES` times over `ECASH_SETTLE_MS`: nothing of the payer's was taken here, the row ends
 *   (`refused`, why `sale-closed`, or `spent: sale-closed` for inputs spent);
 * - anything else: asked again at the next settle.
 */
export async function lateEcash(cx: EcashContext, row: PaymentRow, closed: 'paid' | 'withdrawn'): Promise<void> {
  const extra = closed === 'withdrawn' ? 'late' : 'paid-twice';
  if (row.extra !== extra || row.why !== LATE_WHY) {
    row.extra = extra; row.why = LATE_WHY;
    await cx.journal.write(row);
    cx.log('a phone’s payment with no answer from its mint belongs to a sale closed since: it is not sent again, only asked of the mint');
  }
  const mint = cx.mint(row.mint, 20000);
  let back: { plan: number; sigs: BlindSignatureJson[] } | null;
  try { back = await restoreAny(mint, row); } catch { return; }
  if (back) {
    if (back.plan >= 0) usePlan(row, back.plan);
    const sigs = await withDleqs(mint, outsOf(row.swap!), back.sigs);
    await landed(cx, row, sigs);
    if (row.state === 'held') { row.why = LATE_WHY; await cx.journal.write(row); }
    cx.log('a phone’s payment for a sale closed since had landed: it is the payer’s, held as extra, never paid out');
    return;
  }
  const ys = row.swap!.inputs.map((x) => hashToCurve(new TextEncoder().encode(x.secret)).toHex(true));
  let states: Array<{ Y: string; state: string }>;
  try { states = await mint.checkState(ys); } catch { return; }
  const by = new Map(states.map((x) => [String(x.Y).toLowerCase(), x.state]));
  const of = ys.map((y) => by.get(y));
  const kind = of.every((x) => x === 'UNSPENT') ? 'unspent' : of.every((x) => x === 'SPENT') ? 'spent' : null;
  if (!kind) { await cx.journal.write(row); return; }
  if (seen(row, kind, cx.now())) {
    row.step = 'refused'; row.state = 'none'; row.why = kind === 'spent' ? 'spent: ' + LATE_WHY : LATE_WHY;
    cx.log('a phone’s payment for a sale closed since was never taken here: ended, the payer holds its ecash');
  }
  await cx.journal.write(row);
}

/** Signatures with no DLEQ (or that do not read) asked again by their B_ (NUT-09), in one call; where the mint gives one back
 * with a DLEQ it replaces the first. A mint that cannot be asked leaves them as they were. */
export async function withDleqs(mint: MintClient, outs: Array<{ amount: number; id: string; B_: string }>, sigs: BlindSignatureJson[]): Promise<BlindSignatureJson[]> {
  const missing = outs.map((o, k) => (readSig(sigs[k], o.amount, o.id)?.dleq ? -1 : k)).filter((k) => k >= 0);
  if (!missing.length) return sigs;
  const again = await restoreOutputs(mint, missing.map((k) => outs[k])).catch(() => null);
  const out = sigs.slice();
  if (again) missing.forEach((k, n) => { if (readSig(again[n], outs[k].amount, outs[k].id)?.dleq) out[k] = again[n]; });
  return out;
}

/** `settle`'s part: a phone's payment the mint signed without a proof that holds (the receiver's pieces or the payer's change),
 * asked again by B_ (NUT-09); held, with the payer's change token made, once every proof holds. */
export async function reproveEcash(cx: EcashContext, row: PaymentRow): Promise<void> {
  const s = row.swap;
  if (!s) return;
  const outs = s.own.concat(s.change).map((o) => ({ amount: o.amount, id: o.id, B_: o.B_ }));
  const again = await restoreOutputs(cx.mint(row.mint, 20000), outs).catch(() => null);
  if (!again) return;
  await landed(cx, row, again);
}

async function landed(cx: EcashContext, row: PaymentRow, sigs: BlindSignatureJson[]): Promise<Answer> {
  const s = row.swap!;
  if (sigs.length !== s.own.length + s.change.length) return answer(504, 'silent');
  const keys = await cx.mint(row.mint, 20000).keys(s.keyset).catch(() => null);
  if (!keys) return answer(504, 'silent');
  const own = ownProofs(s.own, sigs.slice(0, s.own.length), keys);
  const change = s.change.map((o, k) => unblind(o, sigs[s.own.length + k], keys));
  row.step = 'swapped';
  if (!own || change.some((c) => c.dleqOk !== true)) {
    /* the mint swapped, and its proof on what it gave back (the receiver's pieces or the payer's change) is missing or does not
     * hold: never PAID and never delivered, never dropped. Kept `taking` with why `bad-signature`, the signatures and the
     * pieces as unblinded in the journal; settle asks again by B_, and it is held once every proof holds; `export` by hand. */
    row.state = 'taking';
    row.why = 'bad-signature';
    row.sigs = sigs;
    row.unchecked = s.own.map((o, k) => unblind(o, sigs[k], keys).proof).filter((p) => !!p.C);
    await cx.journal.write(row);
    cx.log('the mint’s DLEQ is missing or does not hold on a piece it gave for a phone’s payment; the payment is kept, not held');
    return answer(409, 'signature');
  }
  delete row.unchecked;
  delete row.sigs;
  row.proofs = own;
  if (change.length) row.change = getEncodedToken({ mint: row.mint, unit: row.unit, proofs: change.map((c) => c.proof) as never });
  row.state = 'held';
  row.heldAt = cx.now();
  if (row.amount < cx.least(row.unit)) row.why = 'under-least';
  else delete row.why;
  /* the sale closed while the swap went (paid another way, or withdrawn): read again at this write, the payment is the
   * payer's, held and never paid out (card-rust's). A close written after this read and before the write is found by
   * `settle` in the journal's own order (`heldGen` against `closedGen`). */
  if (!row.extra) {
    const sale = (await cx.journal.read('sale:' + row.sale)) as SaleRow | null;
    // a sale with no row was archived as this swap went: over, as one withdrawn (pay.ts `closedOf`); a row kept but unreadable
    // is not that: the payment is held, and settle keeps it from delivery
    const u = (cx.journal as { unreadable?: (id: string) => Promise<boolean> }).unreadable;
    const closed = sale ? sale.closed : typeof u === 'function' && await u.call(cx.journal, 'sale:' + row.sale) ? undefined : 'withdrawn';
    if (closed) { row.extra = closed === 'withdrawn' ? 'late' : 'paid-twice'; row.why = LATE_WHY; }
  }
  await cx.journal.write(row);
  return row.kept ? { status: 200, why: WHY.kept, change: row.change } : row.change ? { status: 200, change: row.change } : { status: 200 };
}
