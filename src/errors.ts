/* What went wrong, in a shape a screen can tell apart: `kind` names it, `signed` says whether the card had signed anything when
 * it happened (false means nothing was taken from the card). The status words are the card's (spec/APDU.md, "Error Code
 * Summary", protocol 3.0). */

export type CardErrorKind =
  // the card and the tap
  | 'gone' | 'stopped' | 'not-a-card' | 'old-card' | 'not-set-up' | 'other-card' | 'busy' | 'no-reader'
  // the PIN
  | 'wrong-pin' | 'blocked' | 'pin-needed' | 'no-pin' | 'pin-first' | 'bad-pin'
  // the card's own rules
  | 'limit' | 'locked' | 'no-record' | 'too-many' | 'full' | 'no-rate' | 'two-units' | 'keep-holding'
  | 'keys-not-taught' | 'card-fault' | 'begun-again'
  | 'refused' | 'bad-signature' | 'interrupted'
  // the sale and the payment
  | 'bad-sale' | 'same-sale' | 'unfinished' | 'empty' | 'not-enough' | 'needs-exact' | 'fee-changed' | 'plan-changed' | 'declined' | 'unit' | 'onion'
  | 'unit-not-priced' | 'over-most' | 'keyset-changed' | 'too-many-claims' | 'ambiguous'
  // the sale's records: an archive running now holds the sale (try again), the sale was archived (it takes nothing more), or its
  // row is kept but does not read (the owner's to put right: `damagedRows`)
  | 'sale-busy' | 'sale-archived' | 'sale-unreadable'
  // the mint and the payout
  | 'mint' | 'mint-not-accepted' | 'mint-fee' | 'swap-lost' | 'payment-lost' | 'payout-silent' | 'delivery-unanswered' | 'journal'
  // the journal itself
  | 'journal-rolled-back' | 'journal-in-use'
  // round 5's shared table (ROUND5-CALLER-TABLE.md): the mint has no active keyset in the unit; the payout refused the sale's
  // terms; the card's pieces not as tap 1 checked them; nothing to offer
  | 'mint-lacks-unit' | 'payout-cannot-place' | 'card-changed' | 'nothing-to-offer'
  // none of the above (a fault of the library or of a callback): never untyped
  | 'internal';

export class CardError extends Error {
  readonly kind: CardErrorKind;
  readonly sw: string;
  readonly signed: boolean;
  readonly details: Record<string, unknown>;
  constructor(kind: CardErrorKind, message: string, extra?: { sw?: string; signed?: boolean } & Record<string, unknown>) {
    super(message);
    this.name = 'CardError';
    this.kind = kind;
    this.sw = String((extra && extra.sw) || '');
    this.signed = !!(extra && extra.signed);
    this.details = Object.assign({}, extra || {});
  }
}

/**
 * A card of software this package does not speak: its SELECT answered a major other than 3 (`version` says which), or it has
 * no 3.0 applet at all (`6A82`), where `version` is the 1.x applet's answer when the reader could select it, else null. Such a
 * card needs an update; nothing was asked of its money. `kind` is 'old-card'.
 */
export class OlderCardError extends CardError {
  readonly version: { major: number; minor: number } | null;
  constructor(version: { major: number; minor: number } | null, sw = '') {
    super('old-card', version
      ? 'This card runs software ' + version.major + '.' + version.minor + ', which this reader does not take (it takes 3.x). The card needs an update. Nothing was taken.'
      : 'This card has no software this reader takes (it takes 3.x): an older card that needs an update, or not a card for paying. Nothing was taken.',
    { sw, version });
    this.name = 'OlderCardError';
    this.version = version;
  }
}

/**
 * The journal was rolled back: its generation is lower than the one the integrator's `GenerationStore` keeps outside it (a
 * journal restored from a backup or copied from another device while the live one was in use). Nothing was read as money or
 * written. Taking it anyway (`Config.acceptRollback`) is the owner's call: what was done since the backup (payments taken,
 * deliveries made, change written to cards, claims the card signed) is unknown to it. `kind` is 'journal-rolled-back'.
 */
export class JournalRolledBackError extends CardError {
  readonly journalGeneration: number;
  readonly storedGeneration: number;
  constructor(journalGeneration: number, storedGeneration: number) {
    super('journal-rolled-back', 'This journal is older than the one last used here (generation ' + journalGeneration + ', last stored ' + storedGeneration
      + '): it was restored from a backup or copied from another device. Nothing was done. Open the live journal, or take this one on purpose.',
    { journalGeneration, storedGeneration });
    this.name = 'JournalRolledBackError';
    this.journalGeneration = journalGeneration;
    this.storedGeneration = storedGeneration;
  }
}

/**
 * Another instance holds the journal: it was opened after this one (its lease is the journal's now), or, with
 * `Config.exclusive`, another instance's lease is live at `open`. Nothing was written or sent. `kind` is 'journal-in-use'.
 */
export class JournalInUseError extends CardError {
  constructor(atOpen: boolean) {
    super('journal-in-use', atOpen
      ? 'Another instance is using this journal (its lease is less than a minute old). Nothing was done. Close it, or open without exclusive to take the journal over.'
      : 'Another instance opened this journal after this one; this one does nothing more. Nothing was written or sent.', { atOpen });
    this.name = 'JournalInUseError';
  }
}

/* A status word that is not 9000, as the person should hear it. `owner`: the card has an owner (63CX means tries left), or
 * not (63CX counts wrong tries in a row and the PIN never blocks). */
export function cardRefused(sw: string, doing?: string, owner = true): CardError {
  const w = String(sw || '').toLowerCase();
  if (/^63c[0-9a-f]$/.test(w)) {
    const x = parseInt(w.slice(3), 16);
    if (owner) return new CardError('wrong-pin', 'Wrong PIN. ' + x + (x === 1 ? ' try' : ' tries') + ' left.', { sw: w, tries: x });
    return new CardError('wrong-pin', 'Wrong PIN. The next try waits longer: keep the card held when asked.', { sw: w, tries: null, wrongInARow: x });
  }
  const table: Record<string, [CardErrorKind, string]> = {
    '6983': ['blocked', 'This card is blocked: its PIN was typed wrong too many times.'],
    '6984': ['no-pin', 'This card has no PIN yet.'],
    '6982': ['pin-needed', 'Card needs PIN entered.'],
    '6a8f': ['limit', 'This is over what the card may do today (its daily limit, or the day’s 300 pieces loaded).'],
    '6a84': ['full', 'The card has no room for more.'],
    '6986': ['locked', 'This card is locked: nothing more can be written to it.'],
    '6a8c': ['no-record', 'This card has not been set up.'],
    '6a96': ['too-many', 'That is more pieces than the card signs for at once.'],
    '6aa0': ['too-many', 'That payment is of a shape the card does not sign with its own change (over 32 pieces or 16 outputs). Nothing was taken.'],
    '6a97': ['pin-first', 'This card has no PIN: it takes and pays nothing until it is set up with one.'],
    '6a98': ['keep-holding', 'Keep holding the card to the phone.'],
    '6a99': ['no-rate', 'This card cannot pay in its other currency until its owner’s phone sets it again.'],
    '6a9a': ['two-units', 'The card was asked to pay from both currencies at once. Nothing was taken.'],
    '6a9b': ['unit', 'The card was asked for the other currency than its pieces are in. Nothing was taken.'],
    '6a9e': ['pin-needed', 'This is over what the card pays without its PIN. Enter the card’s PIN for the whole payment.'],
    '6a9f': ['keys-not-taught', 'The card has not been taught its mint’s keys for this. Nothing was taken.'],
    '6a82': ['old-card', 'This card has no software this reader takes.'],
    '6985': ['begun-again', 'The card gave this step up. Hold the card again to begin it afresh. Nothing was taken.'],
    '6f00': ['card-fault', 'The card could not sign as it should. Nothing was taken from it.'],
  };
  const hit = table[w];
  if (hit) {
    const extra: Record<string, unknown> = { sw: w };
    if (w === '6983') extra.tries = 0;
    if (w === '6a9e') extra.reason = 'over-allowance';
    if (w === '6aa0') extra.reason = 'shape';
    return new CardError(hit[0], hit[1], extra);
  }
  return new CardError('refused', 'The card refused ' + (doing || 'that') + ' (' + w + ').', { sw: w });
}

/* The sheet line when the card wants its PIN for a payment. */
export const CARD_PIN_SHEET = 'Enter the card’s PIN';
