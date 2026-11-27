import { CARD_FORMAT_ALL, CARD_FORMAT_UNITS, CARD_SLOTS } from './apdu.js';
import { CardSession, pieceUnit, type CardStop, type Unit } from './card.js';
import { CardError } from './errors.js';
import { gated, type CardTransport } from './transport.js';

export interface CardBalance {
  /** Card-listed amounts, in sats and US cents. An actual payment must still verify its pieces at the mint. */
  amounts: Record<Unit, number>;
  unit: Unit;
  mint: string;
  /** Public card key used to match a later top-up tap. */
  cardKey: string;
}

// Only public reads, including the short listing so a sum over 2^32 does not wrap like GET_BALANCE.
const BALANCE_READS = new Set([0x01, 0x10, 0x16, 0x17]);

function isMintAddress(text: string): boolean {
  if (!/^https?:\/\/[!-~]+$/i.test(text) || /[?#\\]/.test(text)) return false;
  try {
    const url = new URL(text);
    return !!url.hostname && !url.username && !url.password;
  } catch { return false; }
}

/** Opens and closes one NFC session. No PIN, clock feed, signing operation, journal, or network request. */
export async function readCardBalance(transport: CardTransport, stop: CardStop = {}): Promise<CardBalance> {
  const card = new CardSession(gated(transport, BALANCE_READS), undefined, stop);
  let read = false;
  try {
    if (stop.signal?.aborted) throw new CardError('stopped', 'Card scan cancelled.');
    await card.t.begin?.('Hold the card to check its balance.');
    const version = await card.select();
    const info = await card.readInfo();
    if (info.major !== version.major || info.minor !== version.minor ||
        (info.format !== CARD_FORMAT_ALL && info.format !== CARD_FORMAT_UNITS)) {
      throw new CardError('not-a-card', 'This card format cannot be read.');
    }
    if (info.slots !== CARD_SLOTS || info.unspent + info.spent + info.empty !== info.slots) {
      throw new CardError('refused', 'The card returned inconsistent slot counts.');
    }
    if (!info.hasRecord) throw new CardError('not-set-up', 'This card has not been set up.');
    const record = await card.readRecord();
    if (!record.set || record.factory || !record.mint) throw new CardError('not-set-up', 'This card has not been set up.');
    if (record.format !== info.format || !isMintAddress(record.mint)) throw new CardError('refused', 'The card’s mint record could not be read.');
    if (record.unit !== 'sat' && record.unit !== 'usd') throw new CardError('unit', 'This card uses an unknown unit.');
    const cardKey = await card.readKey();
    const table = info.hasTable ? await card.readTable() : [];
    const pieces = await card.readPieces(false);
    if (pieces.length !== info.unspent) throw new CardError('refused', 'The card returned an incomplete list of its pieces.');
    const amounts = { sat: 0, usd: 0 };
    for (const piece of pieces) {
      const unit = pieceUnit({ table, unit: record.unit, info }, piece.keyset);
      if (!unit) throw new CardError('refused', 'The card has a piece whose unit could not be identified.');
      amounts[unit] += piece.amount;
    }
    read = true;
    return { mint: record.mint, unit: record.unit, amounts, cardKey };
  } finally {
    await card.t.end?.(read ? { message: 'Balance read.' } : { error: 'Balance check ended.' });
  }
}
