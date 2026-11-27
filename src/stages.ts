/* The stage words, both ways: a title for the screen behind the system sheet and the sheet's line, and the short set
 * READING / VERIFYING / TRANSFERRING / PAID for an integrator's own screens. */

export type Stage = 'reading' | 'confirming' | 'pin' | 'keep-holding' | 'signing' | 'waiting' | 'making-change'
  | 'verifying' | 'writing-change' | 'remove' | 'paid' | 'failed';

export type ShortStage = 'READING' | 'VERIFYING' | 'TRANSFERRING' | 'PAID' | 'FAILED';

export interface StageInfo {
  /** whole seconds since the card made contact, for KEEP HOLDING · N s */
  seconds?: number;
  /** i of n, for making change and writing it back */
  i?: number;
  n?: number;
  /** SIGN answers of "not yet" so far: the card's own wait, which the card sets (never predicted here) */
  polls?: number;
  /** time the card has spent on its wait ("not yet" answers), and on everything else, in this tap (ms), apart */
  waitMs?: number;
  workMs?: number;
  /** keep holding: askings of a PIN's wait on a card with no owner */
  held?: number;
  /** a change is coming back to the card in this tap */
  changeComing?: boolean;
  /** the refusal, for 'failed' */
  error?: unknown;
}

export interface StageWords {
  /** The reference phone app's title on the screen behind the sheet */
  title: string;
  /** The reference phone app's line on the system sheet ('' for none) */
  sheet: string;
  /** the short name for the integrator's own screens */
  short: ShortStage;
}

/** The titles. */
export const CASHU_CARD_TITLES = {
  hold: 'TAP BEHIND PHONE', keep: 'KEEP HOLDING · ', verify: 'VERIFYING CARD', remove: 'REMOVE',
  change: 'TAP FOR CHANGE', again: 'PLEASE TAP AGAIN', pin: 'ENTER PIN',
  paid: 'PAYMENT RECEIVED', notPaid: 'NOT PAID', failed: 'PAYMENT FAILED', confirm: 'A CARD FROM ANOTHER MINT',
} as const;

/** The sheet's line while the card makes the holder wait: what has been waited, never a guess at what is to come (the card
 * never says how many "not yet" answers are left). */
export function waitLine(waitMs = 0): string {
  return 'Over per tap limit · ' + Math.max(0, Math.round(waitMs / 1000)) + ' s';
}

/**
 * The words for a stage. The document's short column is blank for the confirmation, the PIN and the card's signing; here those
 * carry the phase they fall in (READING until the card has signed, VERIFYING while it is held for the swap and its
 * change, TRANSFERRING once it is let go), so every stage has a short name.
 */
export function stageWords(stage: Stage, info: StageInfo = {}): StageWords {
  const keep = CASHU_CARD_TITLES.keep + Math.max(0, Math.round(info.seconds || 0)) + ' s';
  switch (stage) {
    case 'reading': return { title: keep, sheet: 'Reading the card', short: 'READING' };
    case 'confirming': return { title: CASHU_CARD_TITLES.confirm, sheet: '', short: 'READING' };
    case 'pin': return { title: CASHU_CARD_TITLES.pin, sheet: 'Enter the card’s PIN', short: 'READING' };
    case 'signing': return { title: keep, sheet: 'Signing', short: 'VERIFYING' };
    case 'waiting': return { title: keep, sheet: waitLine(info.waitMs || 0), short: 'VERIFYING' };
    case 'keep-holding': return { title: keep, sheet: 'Keep holding the card', short: 'READING' };
    case 'making-change': return { title: keep, sheet: 'Making change ' + (info.i || 1) + ' of ' + (info.n || 1) + '.', short: 'VERIFYING' };
    case 'verifying': return { title: CASHU_CARD_TITLES.verify, sheet: info.changeComing ? 'Hold for change.' : '', short: 'VERIFYING' };
    case 'writing-change': return { title: CASHU_CARD_TITLES.verify, sheet: 'Writing ' + (info.i || 1) + ' of ' + (info.n || 1), short: 'VERIFYING' };
    case 'remove': return { title: CASHU_CARD_TITLES.remove, sheet: 'Done.', short: 'TRANSFERRING' };
    case 'paid': return { title: CASHU_CARD_TITLES.paid, sheet: '', short: 'PAID' };
    case 'failed': default: return { title: CASHU_CARD_TITLES.notPaid, sheet: '', short: 'FAILED' };
  }
}

/** The other way: which stages a short name covers. */
export const STAGES_OF: Readonly<Record<ShortStage, readonly Stage[]>> = {
  READING: ['reading', 'confirming', 'pin', 'keep-holding'],
  VERIFYING: ['signing', 'waiting', 'making-change', 'verifying', 'writing-change'],
  TRANSFERRING: ['remove'],
  PAID: ['paid'],
  FAILED: ['failed'],
};

/** And from one of the reference phone app's titles or sheet lines back to the stage it names (a title with seconds is matched by its stem). */
export function stageOfCashuCardWords(words: string): Stage | null {
  const w = String(words || '').trim();
  if (w.startsWith(CASHU_CARD_TITLES.keep) || w === 'Reading the card') return w === 'Reading the card' ? 'reading' : 'signing';
  if (w === 'Signing') return 'signing';
  if (w.startsWith('Over per tap limit')) return 'waiting';
  if (/^Making change \d+ of \d+\.$/.test(w)) return 'making-change';
  if (w === CASHU_CARD_TITLES.verify || w === 'Hold for change.') return 'verifying';
  if (/^Writing \d+ of \d+$/.test(w)) return 'writing-change';
  if (w === CASHU_CARD_TITLES.remove || w === 'Done.') return 'remove';
  if (w === CASHU_CARD_TITLES.paid) return 'paid';
  if (w === CASHU_CARD_TITLES.pin || w === 'Enter the card’s PIN') return 'pin';
  if (w === 'Keep holding the card') return 'keep-holding';
  if (w === CASHU_CARD_TITLES.confirm) return 'confirming';
  if (w === CASHU_CARD_TITLES.notPaid || w === CASHU_CARD_TITLES.failed) return 'failed';
  return null;
}
