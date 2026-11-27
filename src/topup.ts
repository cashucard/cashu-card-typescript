import { pointFromHex } from '@cashu/cashu-ts';
import { command, dateKey, shortId } from './apdu.js';
import { ascii, bytesOf, hexOf, isHex } from './bytes.js';
import { CardSession } from './card.js';
import { cardOutput, pieceOf } from './change.js';
import type { CardPiece, OutputSecret } from './journal.js';
import { MintClient, type BlindSignatureJson, type HttpFetch, type KeysetKeys } from './mint.js';
import type { CardTransport } from './transport.js';

export type TopupOutput = OutputSecret & { nonce: string; date: number };
export type TopupPiece = CardPiece & { dleq: NonNullable<CardPiece['dleq']> };
export interface TopupKeys extends KeysetKeys {
  fee: number;
  finalExpiry?: number;
}
export interface LoadCheckpoint {
  clock: number;
  remaining: number;
}

export async function topupKeys(mint: string, fetch: HttpFetch): Promise<TopupKeys> {
  const client = new MintClient(mint, { fetch });
  const sets = await client.keysets();
  const active = sets.filter((k) => k.active && k.unit === 'sat');
  if (active.length !== 1 || sets.filter((k) => shortId(k.id) === shortId(active[0].id)).length !== 1) {
    throw new Error('The mint needs one unambiguous active sat keyset for this card.');
  }
  const keyset = active[0];
  // keys() recomputes the NUT-02 id from the advertised public keys and fee metadata.
  const keys = await client.keys(keyset.id);
  if (keys.unit !== 'sat') throw new Error('This mint keyset is in a different unit.');
  return { ...keys, fee: keyset.inputFeePpk, finalExpiry: keyset.finalExpiry };
}

export function topupPieces(outputs: TopupOutput[], sigs: BlindSignatureJson[], keys: TopupKeys): TopupPiece[] {
  if (!Array.isArray(sigs) || sigs.length !== outputs.length)
    throw new Error('The mint has not returned all the top-up notes.');
  return outputs.map((out, i) => {
    const p = pieceOf(out, sigs[i], keys);
    if (!p.dleq || p.bad) throw new Error('The mint signature on a top-up note could not be verified.');
    return { ...p, dleq: p.dleq };
  });
}

export function topupCut(amount: number, keys: TopupKeys, limit: number, slots: number): number[] {
  if (!Number.isSafeInteger(amount) || amount <= 0) throw new Error('Enter a positive whole amount in sats.');
  let rest = amount;
  const result: number[] = [];
  const denoms = Object.keys(keys.keys)
    .map(Number)
    .filter((n) => Number.isSafeInteger(n) && n > 0 && n <= 0xffffffff && (!limit || n <= limit))
    .sort((a, b) => b - a);
  for (const n of denoms) {
    const count = Math.floor(rest / n);
    if (count > slots - result.length)
      throw new Error('This top-up needs more space than the card has available.');
    for (let i = 0; i < count; i++) result.push(n);
    rest %= n;
  }
  if (rest || !result.length) throw new Error('This mint cannot issue that exact amount for this card.');
  return result;
}

/** A holder funding tap. The receiver's general transport gate stays unchanged. The three
 * extra holder commands below are fixed to an undated group read and a checked sat keyset. */
export class TopupCard {
  private constructor(
    private transport: CardTransport,
    private session: CardSession,
    readonly key: string,
    readonly mint: string,
    readonly group: string,
  ) {}

  static async open(
    transport: CardTransport,
    pin: string,
    accepts: (mint: string) => boolean,
    expected?: { key?: string; mint?: string; group?: string },
  ): Promise<TopupCard> {
    const s = new CardSession(transport);
    const version = await s.select();
    const info = await s.readInfo();
    const key = await s.readKey();
    const record = await s.readRecord();
    if (expected?.key && expected.key !== key) throw new Error('Use the same card that started this top-up.');
    if ((expected?.mint && record.mint !== expected.mint) || !accepts(record.mint))
      throw new Error('This card uses a different mint.');
    if (
      version.major !== 3 ||
      version.minor > 1 ||
      !record.set ||
      record.factory ||
      record.unit !== 'sat' ||
      info.pin !== 'set' ||
      !info.keysPerLoad ||
      !info.paidList ||
      !info.hasTable ||
      info.locked ||
      info.changeDue
    ) {
      throw new Error('This card cannot accept a sat top-up now. Finish any outstanding change first.');
    }
    await s.verifyPin(pin);
    const groupReply = await TopupCard.holderCommand(transport, command('1d', 0, '00000000', 98));
    if (!isHex(groupReply, 98) || !/^0{66}$/.test(groupReply.slice(130)))
      throw new Error('The card returned an invalid undated funding key.');
    const group = dateKey(key, groupReply.slice(0, 64));
    if (group !== groupReply.slice(64, 130) || (expected?.group && group !== expected.group))
      throw new Error('The card funding key changed.');
    return new TopupCard(transport, s, key, record.mint, group);
  }

  private static async holderCommand(t: CardTransport, apdu: string): Promise<string> {
    const response = hexOf(await t.transceive(bytesOf(apdu)));
    if (!response.endsWith('9000'))
      throw new Error('The card refused the funding operation. Keep the original top-up.');
    return response.slice(0, -4);
  }

  async prepare(amount: number, keys: TopupKeys): Promise<TopupOutput[]> {
    const info = await this.session.readInfo();
    const sizes = topupCut(amount, keys, info.limit, Math.min(info.empty, info.loadsLeft ?? 0));
    await this.teach(keys);
    return sizes.map((size) =>
      cardOutput(size, keys.id, {
        key: this.key,
        mint: this.mint,
        dateKey: this.group,
        unit: 'sat',
        version: info.version,
        format: info.format,
      }),
    );
  }

  async teach(keys: TopupKeys): Promise<void> {
    const entries = await this.session.readTable();
    const current = entries.find((e) => e.keyset === shortId(keys.id));
    if (current?.unit === 'sat' && current.keysKnown) return;
    if (current && current.unit !== 'sat') throw new Error('The keyset unit on this card differs from the mint.');
    const pairs = Object.entries(keys.keys)
      .map(([n, k]) => {
        const a = BigInt(n);
        if (a <= 0n || a >= 1n << 64n || !isHex(k, 33))
          throw new Error('Invalid denomination in this mint keyset.');
        pointFromHex(k);
        return { a, k };
      })
      .sort((a, b) => (a.a < b.a ? -1 : 1));
    if (!pairs.length || pairs.length > 64) throw new Error('The card cannot hold this keyset.');
    const tail = keys.id.startsWith('01')
      ? '|unit:sat' +
        (keys.fee ? '|input_fee_ppk:' + keys.fee : '') +
        (keys.finalExpiry == null ? '' : '|final_expiry:' + keys.finalExpiry)
      : '';
    await TopupCard.holderCommand(this.transport, command('38', 0, shortId(keys.id) + hexOf(ascii(tail))));
    for (let i = 0; i < pairs.length; i += 6) {
      await TopupCard.holderCommand(
        this.transport,
        command(
          '38',
          1,
          pairs
            .slice(i, i + 6)
            .map(({ a, k }) => a.toString(16).padStart(16, '0') + k)
            .join(''),
        ),
      );
    }
    if ((await TopupCard.holderCommand(this.transport, command('38', 2, '', 0))) !== keys.id)
      throw new Error('The card could not verify this mint keyset.');
  }

  async hasPiece(piece: TopupPiece): Promise<boolean> {
    await this.session.readInfo();
    const pieces = await this.session.readPieces(true);
    const match = pieces.find((x) => x.nonce === piece.nonce);
    if (!match) return false;
    const [d] = await this.session.readDleq([match.i]);
    if (
      match.C !== piece.C ||
      match.keyset !== piece.keyset ||
      match.amount !== piece.amount ||
      match.date !== 0 ||
      !d ||
      ['e', 's', 'r'].some(
        (k) => d[k as keyof typeof d]?.padStart(64, '0') !== piece.dleq[k as keyof typeof d]?.padStart(64, '0'),
      )
    ) {
      throw new Error('The card note differs from the paid top-up. Its record has been kept.');
    }
    return true;
  }
  async checkpoint(): Promise<LoadCheckpoint> {
    const i = await this.session.readInfo();
    if (!i.empty || !i.loadsLeft)
      throw new Error('The top-up is paid. Make room on this card or try after its load limit resets.');
    return { clock: i.now, remaining: i.loadsLeft };
  }
  async write(piece: TopupPiece): Promise<void> {
    const result = await this.session.loadPiece(piece, 'sat');
    if (result.how !== 'already' && !result.proofKept)
      throw new Error('The card could not retain the mint proof. Keep the paid top-up.');
    if (!(await this.hasPiece(piece)))
      throw new Error('The write needs another tap to verify. Your paid top-up is saved.');
  }
}
