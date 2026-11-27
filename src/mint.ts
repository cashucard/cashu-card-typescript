/* A thin client for a mint, on cashu-ts 4.11.0's `Mint` (its HTTP layer and answer checks), with the HTTP fetch
 * injectable so the integrator chooses the route (clearnet, Tor, a test mint). Amounts come back as plain numbers.
 * Endpoints: NUT-01/02 keysets and keys, NUT-06 info, NUT-03 swap, NUT-07 checkstate, NUT-09 restore. */
import { Keyset, Mint, type RequestFn, type RequestOptions } from '@cashu/cashu-ts';

/** An HTTP fetch: `globalThis.fetch` fits it. The mint client and `enginePayout` ask `redirect: 'manual'` (never follow); a
 * fetch that cannot honour it should say where it ended in `url` (or `redirected`), which they compare with the address
 * asked (`answerMoved`). */
export type HttpFetch = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal; redirect?: 'manual' }) =>
  Promise<{ status: number; text(): Promise<string>; url?: string; redirected?: boolean; type?: string }>;

/** Whether an answer is a redirect, or came from another address than `asked` (the fetch followed one): a 3xx, an opaque
 * redirect (status 0), one marked `redirected`, or a `url` that is not `asked` (both read as URLs, so the same address
 * written in another case, or with its default port, is the same). A redirect is never followed: a 307 or 308 to another
 * address would send the request's body (a swap's proofs, a deposit's ecash) again. Used by the mint client and the
 * engine payout. */
export function answerMoved(asked: string, r: { status: number; url?: string; redirected?: boolean; type?: string }): boolean {
  if ((r.status >= 300 && r.status < 400) || r.status === 0 || r.redirected === true || r.type === 'opaqueredirect') return true;
  if (typeof r.url !== 'string' || r.url === '') return false;
  try { return new URL(r.url).href !== new URL(asked).href; } catch { return true; }
}

/** A mint's answer that was not a 2xx. One rule in every library (mint-status.json): a 4xx is the mint's refusal,
 * reasoned about; anything else (no answer, 1xx, a redirect, 5xx) is no answer, after which the call may or may not
 * have been done: restore and wait, never give up. */
export class MintHttpError extends Error {
  constructor(readonly status: number, readonly code: number | null, readonly detail: string, readonly endpoint: string) {
    super(detail || 'HTTP ' + status);
    this.name = 'MintHttpError';
  }

  /** The mint refused (a 4xx), as against giving no answer. */
  get refused(): boolean { return this.status >= 400 && this.status < 500; }
}

/** The mint could not be reached (no answer, a connection refused, a timeout): never a refusal. */
export class MintUnreachableError extends Error {
  constructor(readonly endpoint: string, cause: unknown) {
    super('The mint did not answer: ' + String((cause as Error)?.message || cause));
    this.name = 'MintUnreachableError';
  }
}

/** The mint answered, and the keys it gave are not the keyset asked (ts-card-2): keys under another id only, a unit, fee or
 * expiry that differs from the keyset's listing, or keys its id does not derive from. A mint that does this is refused, never
 * taken for unreachable. */
export class KeysetMismatchError extends Error {
  readonly kind = 'keyset-mismatch';
  constructor(message: string) {
    super(message);
    this.name = 'KeysetMismatchError';
  }
}

export interface KeysetInfo { id: string; unit: string; active: boolean; inputFeePpk: number; finalExpiry?: number }
export interface KeysetKeys { id: string; unit: string; keys: Record<string, string> }
export interface BlindMessageJson { amount: number; id: string; B_: string }
export interface BlindSignatureJson { amount: number; id: string; C_: string; dleq?: { e: string; s: string } }
export interface ProofJson { id: string; amount: number; secret: string; C: string; witness?: string; dleq?: { e: string; s: string; r?: string } }

const num = (a: unknown): number => {
  if (typeof a === 'number') return a;
  if (typeof a === 'bigint') return Number(a);
  if (a && typeof (a as { toNumber?: () => number }).toNumber === 'function') return (a as { toNumber: () => number }).toNumber();
  return Number(String(a));
};

export interface MintClientOptions {
  fetch?: HttpFetch;
  /** one request's limit, ms (default 25 s, as the reference phone app's mint asks) */
  timeoutMs?: number;
}

export class MintClient {
  readonly url: string;
  private readonly mint: Mint;
  private keysetCache: KeysetInfo[] | null = null;
  private keysCache = new Map<string, KeysetKeys>();

  constructor(url: string, private readonly o: MintClientOptions = {}) {
    this.url = String(url).replace(/\/+$/, '');
    const f = o.fetch || (globalThis.fetch as unknown as HttpFetch);
    const timeout = o.timeoutMs ?? 25000;
    const request = (async (args: RequestOptions) => {
      const body = args.requestBody === undefined ? undefined
        : JSON.stringify(args.requestBody, (_k, v) => (typeof v === 'bigint' ? Number(v) : v));
      const ctl = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = setTimeout(() => ctl && ctl.abort(), timeout);
      try {
        let r: Awaited<ReturnType<HttpFetch>>, text: string;
        try {
          r = await f(args.endpoint, {
            method: String(args.method || 'GET'),
            headers: Object.assign({ Accept: 'application/json' }, body ? { 'Content-Type': 'application/json' } : {}, args.headers || {}),
            body, signal: ctl ? ctl.signal : undefined, redirect: 'manual',
          });
          // a redirect is no answer: never followed, and an answer from another address never read (`answerMoved`)
          if (answerMoved(args.endpoint, r)) throw new Error('the mint answered with a redirect, which is never followed');
          text = await r.text();
        } catch (e) { throw new MintUnreachableError(args.endpoint, e); }
        let json: unknown = null;
        try { json = text ? JSON.parse(text) : null; } catch { json = null; }
        if (r.status < 200 || r.status >= 300) {
          const j = (json && typeof json === 'object' ? json : {}) as { code?: unknown; detail?: unknown; error?: unknown };
          /* the words are in `detail` (Nutshell, CDK from 0.14), in `error` with `detail` often null (CDK 0.8), or in both
           * (CDK 0.8's "not balanced": the numbers in `error`, the sentence in `detail`): both are read */
          const words = [j.detail, j.error].filter((x): x is string => typeof x === 'string' && x.length > 0);
          throw new MintHttpError(r.status, typeof j.code === 'number' ? j.code : null, words.length ? words.join(' | ') : (json ? '' : text || ''), args.endpoint);
        }
        return json;
      } finally { clearTimeout(timer); }
    }) as RequestFn;
    this.mint = new Mint(this.url, { customRequest: request });
  }

  async info(): Promise<{ nuts: Record<string, unknown>; name?: string; version?: string }> {
    const i = await this.mint.getInfo();
    return i as unknown as { nuts: Record<string, unknown>; name?: string; version?: string };
  }

  /** NUT-02 keysets (cached for this client). */
  async keysets(fresh = false): Promise<KeysetInfo[]> {
    if (this.keysetCache && !fresh) return this.keysetCache;
    const r = await this.mint.getKeySets();
    this.keysetCache = r.keysets.map((k) => {
      const o: KeysetInfo = { id: String(k.id), unit: String(k.unit), active: !!k.active, inputFeePpk: num(k.input_fee_ppk ?? 0) || 0 };
      if (k.final_expiry !== undefined && k.final_expiry !== null) o.finalExpiry = num(k.final_expiry);
      return o;
    });
    return this.keysetCache;
  }

  /**
   * NUT-01 keys of one keyset: amount → compressed public key. The keyset answered under the id asked, never another one the
   * mint put first; its id derived from its keys (NUT-02), and a v01 id, which binds its unit, its fee and its expiry, from
   * those too, taken from the keyset's listing (NUT-02 keysets) where its keys do not say them. Its unit, fee and expiry the
   * same in its keys and its listing. Anything else throws, and nothing is cached.
   */
  async keys(id: string): Promise<KeysetKeys> {
    const hit = this.keysCache.get(id);
    if (hit) return hit;
    const r = await this.mint.getKeys(id);
    const ks = r.keysets.find((k) => String(k.id) === id);
    if (!ks) throw new KeysetMismatchError('The mint gave no keys for keyset ' + id);
    const keys: Record<string, string> = {};
    for (const [a, k] of Object.entries(ks.keys as Record<string, string>)) keys[String(a)] = String(k).toLowerCase();
    const unit = String(ks.unit);
    const said = ks as { input_fee_ppk?: unknown; final_expiry?: unknown };
    const feeSaid = said.input_fee_ppk === undefined || said.input_fee_ppk === null ? undefined : num(said.input_fee_ppk);
    const expirySaid = said.final_expiry === undefined || said.final_expiry === null ? undefined : num(said.final_expiry);
    // the listing: the one had already, else asked for a v01 id (whose id is made from what the listing says)
    let listed = (this.keysetCache || []).find((k) => k.id === id);
    if (!listed && /^01[0-9a-f]{64}$/i.test(id)) listed = (await this.keysets(true)).find((k) => k.id === id);
    if (listed) {
      if (listed.unit !== unit) throw new KeysetMismatchError('The mint gives keyset ' + id + ' in another unit than it lists it in');
      if (feeSaid !== undefined && feeSaid !== listed.inputFeePpk) throw new KeysetMismatchError('The mint gives keyset ' + id + ' another fee than it lists it with');
      if (expirySaid !== undefined && listed.finalExpiry !== undefined && expirySaid !== listed.finalExpiry) throw new KeysetMismatchError('The mint gives keyset ' + id + ' another expiry than it lists it with');
    }
    const fee = listed ? listed.inputFeePpk : feeSaid;
    const expiry = listed && listed.finalExpiry !== undefined ? listed.finalExpiry : expirySaid;
    if (!Keyset.verifyKeysetId({ id, unit, keys, input_fee_ppk: fee, final_expiry: expiry })) {
      throw new KeysetMismatchError('The keys the mint gave for keyset ' + id + ' do not match its id');
    }
    const out = { id, unit, keys };
    this.keysCache.set(id, out);
    return out;
  }

  /** NUT-03 swap, sent exactly as given: nothing is sorted. */
  async swap(inputs: ProofJson[], outputs: BlindMessageJson[]): Promise<BlindSignatureJson[]> {
    const r = await this.mint.swap({ inputs: inputs as never, outputs: outputs as never });
    return (r.signatures as unknown as Array<Record<string, unknown>>).map(sigOf);
  }

  /** NUT-07: states by Y (hash_to_curve of the secret, compressed hex). */
  async checkState(Ys: string[]): Promise<Array<{ Y: string; state: string }>> {
    const r = await this.mint.check({ Ys });
    return r.states.map((s) => ({ Y: String(s.Y), state: String(s.state) }));
  }

  /** NUT-09 restore: the signatures the mint gave for these blinded messages, if any. */
  async restore(outputs: BlindMessageJson[]): Promise<{ outputs: BlindMessageJson[]; signatures: BlindSignatureJson[] }> {
    const r = await this.mint.restore({ outputs: outputs as never });
    return {
      outputs: (r.outputs as unknown as Array<Record<string, unknown>>).map((o) => ({ amount: num(o.amount), id: String(o.id), B_: String(o.B_) })),
      signatures: (r.signatures as unknown as Array<Record<string, unknown>>).map(sigOf),
    };
  }
}

function sigOf(s: Record<string, unknown>): BlindSignatureJson {
  const d = s.dleq as { e?: unknown; s?: unknown } | undefined;
  return { amount: num(s.amount), id: typeof s.id === 'string' ? s.id : '', C_: typeof s.C_ === 'string' ? s.C_ : '',
           dleq: d && typeof d.e === 'string' && typeof d.s === 'string' ? { e: d.e, s: d.s } : undefined };
}

/** Make a client per mint URL (the card names its mint; you cannot choose it). */
export type MintClientFactory = (url: string) => MintClient;

export function mintFactory(o: MintClientOptions = {}): MintClientFactory {
  const made = new Map<string, MintClient>();
  return (url: string) => {
    const key = String(url).replace(/\/+$/, '');
    let c = made.get(key);
    if (!c) { c = new MintClient(key, o); made.set(key, c); }
    return c;
  };
}

/** NUT-02 input fee: ceil(Σ input_fee_ppk / 1000) over the pieces' keysets. */
export function inputFee(ids: string[], keysets: KeysetInfo[]): number {
  const ppk = ids.reduce((n, id) => n + ((keysets.find((k) => k.id === id) || { inputFeePpk: 0 }).inputFeePpk || 0), 0);
  return Math.ceil(ppk / 1000);
}
