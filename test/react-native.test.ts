/* The React Native transport (react-native/src/index.ts) against a stand-in react-native-nfc-manager: a refused start is
 * not kept, so NFC can start again (P2-M21); a reader sheet the person closes is the caller's stop, never retried (P2-M19). */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { existsSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { CardTransport } from '../src/index.js';

const nfc = vi.hoisted(() => {
  class NfcErrorBase extends Error {}
  class UserCancel extends NfcErrorBase {}
  class UnsupportedFeature extends NfcErrorBase {}
  class RadioDisabled extends NfcErrorBase {}
  const m = {
    starts: 0, requests: 0, failStart: false, requestError: null as Error | null,
    isSupported: async () => true,
    isEnabled: async () => true,
    start: async () => { m.starts += 1; if (m.failStart) throw new Error('not ready'); },
    requestTechnology: async () => { m.requests += 1; if (m.requestError) throw m.requestError; },
    setTimeout: async () => undefined,
    cancelTechnologyRequest: async () => undefined,
  };
  return { m, NfcError: { NfcErrorBase, UserCancel, UnsupportedFeature, RadioDisabled } };
});
const nfcModule = () => ({
  default: nfc.m, NfcTech: { IsoDep: 'IsoDep' }, NfcAdapter: { FLAG_READER_NFC_A: 1, FLAG_READER_SKIP_NDEF_CHECK: 128 }, NfcError: nfc.NfcError,
});
/** A module by its name, and by where react-native/ would find it once its own packages are installed (react-native/node_modules,
 * whose `cashucard` is this root): both are stood in for, so the test reads the same with or without that install. */
const where = (name: string, file: string): string[] => {
  const p = fileURLToPath(new URL('../react-native/node_modules/' + name + '/' + file, import.meta.url));
  return [name].concat(existsSync(p) ? [realpathSync(p)] : []);
};
for (const id of where('react-native-nfc-manager', 'src/index.js')) vi.doMock(id, nfcModule);
for (const id of where('cashucard', 'dist/index.js')) vi.doMock(id, async () => await import('../src/index.js'));

// imported by a path held in a variable: the package is type-checked by its own tsconfig (react-native/), under its own
// module resolution, not this one's
type Rn = {
  nfcTransport(o: { platform: 'ios' | 'android'; iosRetryMs?: number }): CardTransport;
  cardReaderAvailable(): Promise<boolean>;
};
const RN_SOURCE = '../react-native/src/index.js';
const rn = (await import(/* @vite-ignore */ RN_SOURCE)) as Rn;

beforeEach(() => { nfc.m.starts = 0; nfc.m.requests = 0; nfc.m.failStart = false; nfc.m.requestError = null; });

describe('the React Native transport', () => {
  it('a start NFC refused once is asked again at the next begin, never kept (P2-M21)', async () => {
    nfc.m.failStart = true;
    const t = rn.nfcTransport({ platform: 'android' });
    await expect(t.begin!('Hold the card')).rejects.toThrow(/not ready/);
    nfc.m.failStart = false;
    await expect(t.begin!('Hold the card')).resolves.toBeUndefined();
    expect(nfc.m.starts).toBe(2);
    expect(await rn.cardReaderAvailable()).toBe(true);
  });

  it('a sheet the person closes is CardError stopped at once, not three sheets (P2-M19)', async () => {
    nfc.m.requestError = new nfc.NfcError.UserCancel('cancelled');
    const t = rn.nfcTransport({ platform: 'ios', iosRetryMs: 1 });
    await expect(t.begin!('Hold the card')).rejects.toMatchObject({ name: 'CardError', kind: 'stopped' });
    expect(nfc.m.requests).toBe(1);
  });

  it('a phone with no reader, or NFC turned off, is CardError no-reader at once (P2-M19)', async () => {
    for (const e of [new nfc.NfcError.UnsupportedFeature('no'), new nfc.NfcError.RadioDisabled('off')]) {
      nfc.m.requests = 0;
      nfc.m.requestError = e;
      const t = rn.nfcTransport({ platform: 'ios', iosRetryMs: 1 });
      await expect(t.begin!('Hold the card')).rejects.toMatchObject({ name: 'CardError', kind: 'no-reader' });
      expect(nfc.m.requests).toBe(1);
    }
  });

  it('any other refusal to open a sheet on iOS (the last still closing) is tried again, three times in all', async () => {
    nfc.m.requestError = new Error('busy');
    const t = rn.nfcTransport({ platform: 'ios', iosRetryMs: 1 });
    await expect(t.begin!('Hold the card')).rejects.toThrow(/busy/);
    expect(nfc.m.requests).toBe(3);
  });
});
