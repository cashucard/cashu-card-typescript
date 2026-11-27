import { Keyset } from '@cashu/cashu-ts';
import { hexOf, sha256 } from './bytes.js';
import { CardError } from './errors.js';
import type { Row } from './journal.js';
import { MintClient, type HttpFetch, type KeysetInfo, type KeysetKeys } from './mint.js';

export const OFFLINE_LIMITS = { sale: 100, sats: 500, payments: 10, maxAgeMs: 86_400_000 } as const;

export interface OfflineKit {
  mint: string;
  prepared: number;
  keysets: (KeysetInfo & KeysetKeys)[];
}

/** Fetch only public metadata while online. Scoped to one merchant-selected HTTPS mint. */
export async function prepareOfflineKit(mint: string, fetch: HttpFetch, now: () => number = Date.now): Promise<OfflineKit> {
  const address = canonicalMint(mint);
  if (!address) throw new Error('Offline setup requires an HTTPS mint.');
  const client = new MintClient(address, { fetch });
  const [info, listed] = await Promise.all([client.info(), client.keysets(true)]);
  if (!['7', '9', '11', '12'].every(n => (info.nuts[n] as { supported?: boolean })?.supported === true)) {
    throw new Error('This mint does not support offline card verification and payment recovery.');
  }
  const active = listed.filter(k => k.active && k.unit === 'sat');
  if (!active.length || active.length > 32) throw new Error('This mint has no usable set of active sat keys.');
  const prepared = now();
  const keysets = await Promise.all(active.map(async k => ({ ...k, ...await client.keys(k.id) })));
  return currentOfflineKit({ mint: client.url, prepared, keysets }, client.url, now());
}

function canonicalMint(mint: string): string | null {
  try {
    const url = new URL(mint);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return null;
    return url.origin + url.pathname.replace(/\/+$/, '');
  } catch { return null; }
}

export function currentOfflineKit(kit: OfflineKit | null, mint: string, now: number): OfflineKit {
  const fail = () => { throw new CardError('refused', 'Refresh offline payments for this mint in Settings while online.'); };
  if (!kit || !canonicalMint(mint) || canonicalMint(kit.mint) !== canonicalMint(mint) || !Number.isSafeInteger(kit.prepared) || now < kit.prepared ||
      now - kit.prepared >= OFFLINE_LIMITS.maxAgeMs || !Array.isArray(kit.keysets) ||
      !kit.keysets.length || kit.keysets.length > 32) return fail();
  const ids = new Set<string>();
  for (const k of kit.keysets) {
    if (!k || !k.active || k.unit !== 'sat' || ids.has(k.id) || !Number.isSafeInteger(k.inputFeePpk) ||
        k.inputFeePpk < 0 || k.inputFeePpk > 1000 || !k.keys || typeof k.keys !== 'object' ||
        !Object.values(k.keys).length || (k.finalExpiry !== undefined &&
        (!Number.isSafeInteger(k.finalExpiry) || k.finalExpiry * 1000 <= now + OFFLINE_LIMITS.maxAgeMs)) ||
        !Keyset.verifyKeysetId({ id: k.id, unit: k.unit, keys: k.keys, input_fee_ppk: k.inputFeePpk, final_expiry: k.finalExpiry })) return fail();
    ids.add(k.id);
  }
  return kit;
}

/** A possibly signed request reserves exposure even if the app stopped before storing the reply.
 * Confirmed losses stay in the limit until reconciled, so a series of losses cannot reset the cap. */
export function offlineExposure(rows: Row[]): { sats: number; payments: number } {
  let sats = 0, payments = 0;
  for (const row of rows) {
    if (row.kind !== 'payment' || !row.offline || row.step === 'abandoned' || row.step === 'planned' ||
        row.step === 'swapped' && row.state !== 'taking') continue;
    sats += row.amount;
    payments++;
  }
  return { sats, payments };
}

export function checkOfflineCapacity(rows: Row[], amount: number): void {
  if (!Number.isSafeInteger(amount) || amount < 1 || amount > OFFLINE_LIMITS.sale) {
    throw new CardError('refused', 'An offline sale must be between 1 and 100 sats.');
  }
  const used = offlineExposure(rows);
  if (used.sats + amount > OFFLINE_LIMITS.sats || used.payments >= OFFLINE_LIMITS.payments) {
    throw new CardError('refused', 'The offline limit has been reached. Reconnect to settle pending payments.');
  }
}

/** Compact, non-bearer identifier for exclusion of redeemed inputs in a merchant's encrypted archive. */
export function offlineInputFingerprint(secret: string): string {
  return hexOf(sha256(new TextEncoder().encode(secret)));
}
