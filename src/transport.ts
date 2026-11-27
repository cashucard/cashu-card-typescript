/* The NFC transport: what the platform supplies, and the gate this package puts in front of it.
 *
 * The integrator's native side opens an NFC session and carries APDUs (ISO 7816-4, short form) to the card and back.
 * One `begin()` .. `end()` is one tap: one time in the field for the card. On iOS that is an NFCTagReaderSession polling
 * ISO 14443 with the ISO 7816 tag's send-command (never an NDEF session: the card's tag, selected mid-payment, drops the
 * payment); the React Native transport for react-native-nfc-manager is in the sibling package `react-native/`. */
import { bytesOf, hexOf } from './bytes.js';

/** The card's applet, protocol 3.0: "CASHUCARD" after the proprietary RID byte F0, and 01. A reader selects it whole. */
export const CARD_AID = 'F043415348554341524401';

/** The applet of the card software before 2.0 (1.x). Selected only to tell an older card's version: once it has answered, the
 * gate carries nothing else to it. */
export const LEGACY_AID = 'F0464F58594341524401';

/** iOS: the values for `com.apple.developer.nfc.readersession.iso7816.select-identifiers` in Info.plist. The card's AID; the
 * 1.x AID beside it lets the reader say which older software a card runs (without it such a card is "not a card"). */
export const IOS_SELECT_IDENTIFIERS: readonly string[] = [CARD_AID, LEGACY_AID];

/** iOS: the entitlement `com.apple.developer.nfc.readersession.formats`. */
export const IOS_READER_SESSION_FORMATS: readonly string[] = ['TAG'];

/** Android: the tech a reader-mode session must ask for (IsoDep over NFC-A). Keep FLAG_READER_SKIP_NDEF_CHECK set: the OS
 * reading the card's tag in the middle of a payment drops the payment (nothing spent). */
export const ANDROID_TECH: readonly string[] = ['android.nfc.tech.IsoDep'];

/** Android: an IsoDep timeout well above one card signature (about 0.5 to 0.7 s): every command, a wait's "not yet" among
 * them, is one signature of the card's work at the most. */
export const ANDROID_ISODEP_TIMEOUT_MS = 5000;

export interface CardTransport {
  /** Open a session and resolve once a card is in the field (one tap). `prompt` is the system sheet's line (iOS). Optional for a transport that is always connected (a test). */
  begin?(prompt: string): Promise<void>;
  /** Send one APDU and resolve its answer: data ‖ SW1 SW2. Reject when the card has gone from the field. */
  transceive(apdu: Uint8Array): Promise<Uint8Array>;
  /** The system sheet's line while the session is open (iOS alertMessage). */
  setMessage?(text: string): void;
  /** Close the session: `error` shows the sheet as failed (iOS invalidate(errorMessage:)), `message` as done. */
  end?(how?: { error?: string; message?: string }): Promise<void>;
}

/** The applet's class byte. */
export const APPLET_CLASS = 0xb0;

/** KEYSET_KEYS: carried with P1 = 03 only (showing an opening's key, which needs no PIN), its data held to the shape of one
 * opening's path (3 + 32 × depth bytes); teaching a keyset is the holder's. */
export const INS_KEYSET_KEYS = 0x38;

/** The instructions a receiver ever sends, and no others: reading the card (01, 10, 16, 17, 19, 1A), one payment (22 to 26),
 * its change finished (27, with 38 P1 = 03 before it), change written under the PIN (30), the clock (36, 37), the PIN (40,
 * 44). `53` is REFRESH on 3.0, an owner's command: never carried. Each is carried only with the P1, P2 and data length this
 * library sends it with (`SENT`). */
export const RECEIVER_INSTRUCTIONS: ReadonlySet<number> = new Set([
  0x01, 0x10, 0x16, 0x17, 0x19, 0x1a, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x36, 0x37, 0x38, 0x40, 0x44,
]);

/** The applet's major this gate opens for: a SELECT answered with another major opens nothing. */
export const GATE_MAJOR = 3;

/** For each instruction: the (P1, P2) it is sent with, the length of its data (and, for some, the data's own shape), and its
 * Le exactly (null: none sent). The same forms as card-rust's `gate_allows`, each difference named in the README. */
type Rule = { p: (p1: number, p2: number) => boolean; data: (n: number, d: Uint8Array, p2: number, p1: number) => boolean; le: number | null };
const none = (n: number) => n === 0;
const places = (d: Uint8Array) => d.every((x) => x < 128);
const SENT: Record<number, Rule> = {
  0x01: { p: (p1, p2) => p1 === 4 && p2 === 0, data: none, le: 0 },                                // GET_INFO P1 = 4
  0x10: { p: (p1, p2) => p1 === 0 && p2 === 0, data: none, le: 0x21 },                             // GET_PUBKEY
  0x15: { p: (p1, p2) => p1 === 0 && p2 === 0, data: n => n === 16, le: 80 }, // AUTH, offline sessions only
  0x16: { p: (p1, p2) => (p1 === 0 || p1 === 2) && p2 === 0, data: none, le: 0 },                  // GET_CARD, its table
  // GET_PIECES: the short listing from a place (P2 = 3), and named places whole (P2 = 2, one to three); never pages (P2 = 0)
  0x17: { p: (p1, p2) => (p1 < 128 && p2 === 3) || (p1 === 0 && p2 === 2),
          data: (n, d, p2) => (p2 === 2 ? n >= 1 && n <= 3 && places(d) : n === 0), le: 0 },
  0x19: { p: (p1, p2) => p1 <= 2 && p2 === 0, data: none, le: 0 },                                 // GET_CHANGE, three pages
  0x1a: { p: (p1, p2) => p1 < 128 && (p2 < 128 || p2 === 0xff), data: none, le: 0 },               // GET_DLEQ, two places
  0x22: { p: (p1, p2) => p1 === 3 && p2 === 0, data: (n, d) => n >= 1 && n <= 128 && places(d), le: 0x45 }, // SPEND_ALL_BEGIN P1 = 3
  0x23: { p: (p1, p2) => p1 === 1 && p2 === 0, data: (n) => n > 8 && (n - 8) % 37 === 0 && n <= 8 + 6 * 37, le: null }, // OUTPUTS
  0x24: { p: (p1, p2) => p1 === 0 && p2 === 0, data: none, le: 64 },                               // SIGN
  // AGAIN by digest (P1 = 1); P1 = 0, no data, only to close a payment whose receipt is lost
  0x25: { p: (p1, p2) => p1 <= 1 && p2 === 0, data: (n, _d, _p2, p1) => n === (p1 === 1 ? 32 : 0), le: 64 },
  0x26: { p: (p1, p2) => p1 === 0 && p2 === 0, data: (n) => n === 45, le: 0x21 },                  // CHANGE
  0x27: { p: (p1, p2) => p1 < 8 && p2 === 2, data: (n) => n === 194, le: 0x53 },                   // LOAD_CHANGE
  0x30: { p: (p1, p2) => p1 === 1 && p2 === 3, data: (n) => n === 178, le: 2 },                    // LOAD_PROOF with the mint's proof, its unit said
  0x36: { p: (p1, p2) => p1 === 0 && p2 === 0, data: (n) => n === 80, le: 4 },                     // SET_HEADER
  0x37: { p: (p1, p2) => p1 === 0 && p2 === 0, data: (n) => n === 4, le: null },                   // TELL_TIME
  // KEYSET_KEYS P1 = 3 only (an opening's key shown): opening (below 8), index, depth (to 6), then depth × 32 bytes
  0x38: { p: (p1, p2) => p1 === 3 && p2 === 0, data: (n, d) => n >= 3 && d[0] < 8 && d[2] <= 6 && n === 3 + 32 * d[2] && d[1] < (1 << d[2]), le: null },
  0x40: { p: (p1, p2) => p1 === 1 && p2 === 0, data: (n) => n === 90, le: null },                  // VERIFY_PIN, sealed
  0x44: { p: (p1, p2) => p1 === 1 && p2 === 0, data: none, le: 113 },                              // GET_NONCE P1 = 1
};

/** SELECT of the card's applet and of the 1.x applet, byte for byte as this library sends them. */
export const SELECT_CARD = '00a404000b' + CARD_AID.toLowerCase() + '00';
export const SELECT_LEGACY = '00a404000a' + LEGACY_AID.toLowerCase() + '00';

const LONGEST = 4 + 1 + 255 + 1;

export type GatedCommand = { kind: 'select'; legacy: boolean } | { kind: 'applet'; ins: number } | null;

/** What a command is, or null when it is not one a receiver sends, in the very form it sends it (P1, P2, data length and Le). */
export function readCommand(apdu: Uint8Array, allowed: ReadonlySet<number> = RECEIVER_INSTRUCTIONS): GatedCommand {
  const b = apdu;
  if (b.length < 4 || b.length > LONGEST) return null;
  if (b[0] === 0x00 && b[1] === 0xa4) {
    const whole = hexOf(b).toLowerCase();
    if (whole === SELECT_CARD) return { kind: 'select', legacy: false };
    if (whole === SELECT_LEGACY) return { kind: 'select', legacy: true };
    return null;
  }
  const after = b.length - 4;
  let data: Uint8Array = new Uint8Array(0);
  let le: number | null = null;
  if (after === 1) le = b[4];
  else if (after > 1) {
    const lc = b[4];
    if (!(lc > 0) || !(after === 1 + lc || after === 2 + lc)) return null;
    data = b.subarray(5, 5 + lc);
    if (after === 2 + lc) le = b[5 + lc];
  }
  if (b[0] !== APPLET_CLASS || !allowed.has(b[1])) return null;
  const rule = SENT[b[1]];
  if (!rule || !rule.p(b[2], b[3]) || !rule.data(data.length, data, b[3], b[2]) || rule.le !== le) return null;
  return { kind: 'applet', ins: b[1] };
}

export class GateRefused extends Error {
  constructor(message: string) { super(message); this.name = 'GateRefused'; }
}

/**
 * The transport as this package uses it: nothing but SELECT of the card's AID until the applet has answered 9000 to it, and
 * then only class-B0 instructions of the receiver's list. A SELECT of the 1.x AID is carried (to read an older card's
 * version) and opens nothing. A page or script that could make the reader send anything could talk to a bank card held to
 * the phone.
 */
export function gated(t: CardTransport, allowed: ReadonlySet<number> = RECEIVER_INSTRUCTIONS): CardTransport {
  let selected = false;
  return {
    begin: t.begin ? async (prompt: string) => { selected = false; await t.begin!(prompt); } : undefined,
    setMessage: t.setMessage ? (text: string) => t.setMessage!(line(text)) : undefined,
    end: t.end ? async (how) => { selected = false; await t.end!(how ? { error: how.error && line(how.error), message: how.message && line(how.message) } : undefined); } : undefined,
    async transceive(apdu: Uint8Array): Promise<Uint8Array> {
      const what = readCommand(apdu, allowed);
      if (!what) throw new GateRefused('The gate refused a command the receiver does not send: ' + hexOf(apdu.subarray(0, 4)));
      if (what.kind === 'applet' && !selected) throw new GateRefused('Nothing but SELECT is carried until the card’s applet has been chosen.');
      if (what.kind === 'select') selected = false;
      const answer = await t.transceive(apdu);
      /* the card's applet answers 9000 with its two version bytes, the major 3; anything else (the opener's bare 9000, an older
       * major) opens nothing */
      if (what.kind === 'select' && !what.legacy) selected = answer.length === 4 && answer[0] === GATE_MAJOR && answer[2] === 0x90 && answer[3] === 0x00;
      return answer;
    },
  };
}

/** A line for a system sheet: one line, printable, 120 characters at most. */
export function line(text: string | undefined): string {
  return String(text || '').replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, '').slice(0, 120);
}

/** Hex in, hex out: a convenience over a byte transport. */
export async function sendHex(t: CardTransport, apduHex: string): Promise<string> {
  const answer = await t.transceive(bytesOf(apduHex));
  return hexOf(answer);
}
