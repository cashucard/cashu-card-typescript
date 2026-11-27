/* The NFC transport for cashucard on React Native, over react-native-nfc-manager 3.17.5 (its published index.d.ts is
 * what this compiles against; a 4.x line exists, against which this is not built or tested).
 *
 * iOS: NFCTagReaderSession polling ISO 14443, the ISO 7816 tag's send-command (`sendCommandAPDUIOS`), which iOS hands only
 * for a card answering an AID in `com.apple.developer.nfc.readersession.iso7816.select-identifiers`. A session lasts about
 * 60 s; iOS refuses a new one while the last is closing, so `begin` retries (the reference phone app retries up to three times).
 * Android: reader mode with NFC-A and SKIP_NDEF_CHECK (so the card's NFC tag opens no browser, and is not selected in the middle
 * of a payment, which would drop it), IsoDep with its timeout raised well above one card signature (about 0.5 to 0.7 s). */
import NfcManager, { NfcTech, NfcAdapter, NfcError } from 'react-native-nfc-manager';
import { ANDROID_ISODEP_TIMEOUT_MS, CardError, type CardTransport } from 'cashucard';

export interface NfcTransportOptions {
  /** `Platform.OS` from react-native */
  platform: 'ios' | 'android';
  /** Android IsoDep timeout, ms (default 5000) */
  androidTimeoutMs?: number;
  /** iOS: tries to open a session while the last is still closing (default 3), and the pause between (default 600 ms) */
  iosRetries?: number;
  iosRetryMs?: number;
}

let started: Promise<void> | null = null;
const pause = (ms: number) => new Promise((ok) => setTimeout(ok, ms));
/** NFC started once; a start refused is not kept, so the next call asks again. */
const start = (): Promise<void> => {
  const p = started || NfcManager.start().catch((e: unknown) => { started = null; throw e; });
  started = p;
  return p;
};

/** Whether this phone can read the card at all (else say NO CARD READER and hide CARD). */
export async function cardReaderAvailable(): Promise<boolean> {
  try {
    if (!(await NfcManager.isSupported())) return false;
    await start();
    return await NfcManager.isEnabled();
  } catch { return false; }
}

/** A CardTransport: one `begin` .. `end` is one NFC session, one tap. Pass it to `sale.card` and `cashuCard.giveBackToCard`. */
export function nfcTransport(o: NfcTransportOptions): CardTransport {
  const ios = o.platform === 'ios';
  let open = false;
  return {
    async begin(prompt: string) {
      await start();
      const tries = ios ? (o.iosRetries ?? 3) : 1;
      for (let k = 0; ; k++) {
        try {
          await NfcManager.requestTechnology(NfcTech.IsoDep, {
            alertMessage: prompt,
            isReaderModeEnabled: true,
            readerModeFlags: NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
          });
          break;
        } catch (e) {
          // the person closed the sheet: their stop, never another sheet; no reader, or NFC off: no retry helps
          if (e instanceof NfcError.UserCancel) throw new CardError('stopped', 'The card reader was closed. Nothing more was asked of the card.');
          if (e instanceof NfcError.UnsupportedFeature || e instanceof NfcError.RadioDisabled) {
            throw new CardError('no-reader', 'This phone cannot read the card now (no card reader, or NFC is off).');
          }
          if (k + 1 >= tries) throw e;
          await pause(o.iosRetryMs ?? 600);
        }
      }
      open = true;
      if (!ios) await NfcManager.setTimeout(o.androidTimeoutMs ?? ANDROID_ISODEP_TIMEOUT_MS);
    },
    async transceive(apdu: Uint8Array): Promise<Uint8Array> {
      if (!open) throw new Error('no NFC session');
      if (ios) {
        const r = await NfcManager.sendCommandAPDUIOS(Array.from(apdu));
        return Uint8Array.from([...r.response, r.sw1, r.sw2]);
      }
      return Uint8Array.from(await NfcManager.isoDepHandler.transceive(Array.from(apdu)));
    },
    setMessage(text: string) {
      if (ios && open) void NfcManager.setAlertMessageIOS(text).catch(() => undefined);
    },
    async end(how) {
      if (!open) return;
      open = false;
      try {
        if (ios && how && how.error) { await NfcManager.invalidateSessionWithErrorIOS(how.error); return; }
        if (ios && how && how.message) await NfcManager.setAlertMessageIOS(how.message);
        await NfcManager.cancelTechnologyRequest();
      } catch { /* the session was closed already */ }
    },
  };
}
