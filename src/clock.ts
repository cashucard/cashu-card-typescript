/* The card's clock: the newest Bitcoin block header it has been shown (the reference phone app's build/wallet/08b-block-headers.js).
 *
 * A card of software 1.15+ believes a header for its work, not for who brings it: it hashes the 80 bytes twice and the
 * hash must be at or under the target the header's own `bits` name, no easier than a floor built into the card and no
 * easier than four times the hardest header it has taken. So any reader may carry the clock forward and none is trusted
 * for it; the source of the header is not trusted either.
 *
 * The reference phone app asks two Esplora sources at once, each on its own Tor circuit, their onions first. This default asks the same two
 * by their clearnet names over plain HTTPS, with the fetch injectable: routing that over Tor (or anything else) is the
 * integrator's choice, made by the `fetch` they pass. A tap never waits on a fetch: `header()` answers what is kept. */
import { bytesOf, hexOf, sha256 } from './bytes.js';

export interface BlockHeader {
  /** the 80 bytes as the network carries them, as 160 lowercase hex */
  hex: string;
  /** the header's own time (seconds) */
  time: number;
  /** the block hash as Bitcoin shows it */
  hash: string;
  bits: number;
}

/** What a card's clock is fed from. `header()` must answer at once with what is kept; it is called during a tap. */
export interface ClockSource {
  header(): Promise<BlockHeader | null>;
}

/** The target a header's `bits` name, as 64 hex (`headerTarget`); null for a difficulty no header carries. */
export function headerTarget(bits: number): string | null {
  const b = Number(bits) >>> 0, exp = b >>> 24, man = b & 0xffffff;
  if (exp < 1 || exp > 32 || (man & 0x800000)) return null;
  const out = new Array<number>(32).fill(0);
  const parts = [(man >>> 16) & 255, (man >>> 8) & 255, man & 255];
  for (let k = 0; k < 3; k++) {
    const at = 32 - exp + k;
    if (at < 32) out[at] = parts[k];
  }
  return hexOf(out);
}

export interface ParsedHeader extends BlockHeader { target: string; worked: boolean }

/** An 80-byte header, read (`headerParse`). Throws when it is not one. */
export function parseHeader(hex: string): ParsedHeader {
  const h = String(hex ?? '').trim().toLowerCase();
  if (!/^[0-9a-f]{160}$/.test(h)) throw new Error('That is not a block header: it is not 80 bytes.');
  const bytes = bytesOf(h);
  const u32le = (at: number) => bytes[at] + bytes[at + 1] * 256 + bytes[at + 2] * 65536 + bytes[at + 3] * 16777216;
  const shown = Array.from(sha256(sha256(bytes))).reverse();
  const hash = hexOf(shown);
  const bits = u32le(72);
  const target = headerTarget(bits);
  return { hex: h, time: u32le(68), hash, bits, target: target || '', worked: !!target && hash <= target };
}

/** How far behind the phone's clock a header's time may be (a stale header is not worth showing). */
export const HEADER_SKEW = 3 * 3600;
/** How far ahead of the phone's clock a header's time may be: a reader MUST NOT give a card a header more than two hours ahead
 * of its own clock (spec/APDU.md, SET_HEADER, protocol 3.0). */
export const HEADER_AHEAD_MOST = 2 * 3600;

/** '' when a header read off the wire is one to believe at `nowSec`, else why not (`headerProblem`). */
export function headerProblem(h: ParsedHeader, nowSec: number): string {
  if (!h.target) return 'its difficulty is one no block carries';
  if (!h.worked) return 'its hash is over the target its own difficulty names';
  if (h.time - nowSec > HEADER_AHEAD_MOST) return 'its time is more than two hours ahead of this phone’s clock';
  if (nowSec - h.time > HEADER_SKEW) return 'its time is more than three hours behind this phone’s clock';
  return '';
}

/** A plain fetch: (url) → { status, text() }. `globalThis.fetch` fits it. */
export type TextFetch = (url: string, init?: { method?: string; signal?: AbortSignal }) => Promise<{ status: number; text(): Promise<string> }>;

export interface EsploraSource { name: string; url: string }

/** The two sources the reference phone app asks, by their clearnet names (it asks these through a Tor exit when neither onion answered). */
export const ESPLORA_SOURCES: readonly EsploraSource[] = [
  { name: 'mempool.space', url: 'https://mempool.space' },
  { name: 'blockstream.info', url: 'https://blockstream.info' },
];

/** Their onion addresses, for an integrator whose fetch goes over Tor (08b-block-headers.js `HEADER_SOURCES`). */
export const ESPLORA_ONIONS: readonly EsploraSource[] = [
  { name: 'mempool.space', url: 'http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion' },
  { name: 'blockstream.info', url: 'http://explorerzydxu5ecjrkwceayqybizmpjjznk5izmitf2modhcusuqlid.onion' },
];

export interface EsploraClockOptions {
  fetch?: TextFetch;
  sources?: readonly EsploraSource[];
  /** refreshed when older than this (ms); the reference phone app: 2 minutes */
  freshMs?: number;
  /** not asked again sooner than this after a try that kept nothing (ms); the reference phone app: 60 s */
  retryMs?: number;
  /** one request's limit (ms) */
  askMs?: number;
  /** the phone's clock, seconds (tests) */
  now?: () => number;
  /** where a kept header is stored between launches; optional */
  store?: { load(): Promise<string | null>; save(hex: string): Promise<void> };
  log?: (line: string) => void;
}

export interface RefreshResult { kept: BlockHeader | null; fetched: boolean; why: string }

/**
 * The default clock source: two Esplora explorers asked at once over HTTPS. A header is kept only if it is 160 hex, its
 * hash is the tip the source named, its work is real, and its time is within 3 hours of the phone's clock; if both
 * answer they must name the same tip; with one good answer it is used (and logged). `header()` answers what is kept
 * and starts a background refresh when it is stale; it never waits on the network.
 */
export class EsploraClock implements ClockSource {
  private kept: (BlockHeader & { at: number }) | null = null;
  private flight: Promise<RefreshResult> | null = null;
  private tried = 0;
  private loaded = false;
  constructor(private readonly o: EsploraClockOptions = {}) {}

  private nowSec(): number { return this.o.now ? this.o.now() : Math.floor(Date.now() / 1000); }
  private say(line: string): void { if (this.o.log) this.o.log('[card clock] ' + line); }

  private async load(): Promise<void> {
    if (this.loaded) return;
    this.loaded = true;
    if (!this.o.store) return;
    try {
      const hex = await this.o.store.load();
      if (hex) { const h = parseHeader(hex); if (h.worked) this.kept = { hex: h.hex, time: h.time, hash: h.hash, bits: h.bits, at: 0 }; }
    } catch { /* nothing kept */ }
  }

  /** What is kept, at once. A stale one sets off a refresh in the background. */
  async header(): Promise<BlockHeader | null> {
    await this.load();
    const k = this.kept;
    const age = k ? Date.now() - k.at : Infinity;
    if (!(age >= 0 && age < (this.o.freshMs ?? 120000))) void this.refresh().catch(() => undefined);
    return k ? { hex: k.hex, time: k.time, hash: k.hash, bits: k.bits } : null;
  }

  /** Ask both sources now (shared while in flight). Resolves; never rejects. */
  refresh(opts: { force?: boolean } = {}): Promise<RefreshResult> {
    if (this.flight) return this.flight;
    const now = Date.now();
    if (!opts.force && now - this.tried >= 0 && now - this.tried < (this.o.retryMs ?? 60000)) {
      return Promise.resolve({ kept: this.kept, fetched: false, why: 'tried lately' });
    }
    this.tried = now;
    const run = this.fetchBoth().catch((e) => {
      this.say('the fetch failed: ' + String((e && e.message) || e));
      return { kept: this.kept, fetched: false, why: 'failed' };
    });
    this.flight = run;
    void run.finally(() => { if (this.flight === run) this.flight = null; });
    return run;
  }

  private async ask(source: EsploraSource): Promise<{ source: string; tip: string; header: ParsedHeader }> {
    const f = this.o.fetch || (globalThis.fetch as unknown as TextFetch);
    if (typeof f !== 'function') throw new Error('no fetch');
    const get = async (path: string) => {
      const ctl = typeof AbortController === 'function' ? new AbortController() : null;
      const timer = setTimeout(() => ctl && ctl.abort(), this.o.askMs ?? 25000);
      try {
        const r = await f(source.url + path, { method: 'GET', signal: ctl ? ctl.signal : undefined });
        if (r.status !== 200) throw new Error(source.name + ' answered ' + r.status);
        return String(await r.text()).trim().replace(/^"([^"]*)"$/, '$1').trim();
      } finally { clearTimeout(timer); }
    };
    const tip = (await get('/api/blocks/tip/hash')).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(tip)) throw new Error('what it called the tip is not a block hash');
    const header = parseHeader(await get('/api/block/' + tip + '/header'));
    if (header.hash !== tip) throw new Error('the header it gave is not the block it named');
    return { source: source.name, tip, header };
  }

  private async fetchBoth(): Promise<RefreshResult> {
    await this.load();
    const sources = this.o.sources || ESPLORA_SOURCES;
    const results = await Promise.all(sources.map((s) => this.ask(s).then((got) => ({ name: s.name, got, why: '' }),
      (e) => ({ name: s.name, got: null, why: String((e && e.message) || e) }))));
    const at = this.nowSec();
    const notes: string[] = [];
    const usable = results.filter((r) => {
      if (!r.got) { notes.push(r.name + ': ' + r.why); return false; }
      const p = headerProblem(r.got.header, at);
      if (p) { notes.push(r.name + ': ' + p); return false; }
      return true;
    }).map((r) => r.got!);
    if (!usable.length) { this.say('no block header could be used: ' + notes.join('; ')); return { kept: this.kept, fetched: false, why: 'none' }; }
    const tips = Array.from(new Set(usable.map((u) => u.tip)));
    if (tips.length > 1) { this.say('the sources name different tips; nothing is kept'); return { kept: this.kept, fetched: false, why: 'disagree' }; }
    const chosen = usable[0].header;
    if (usable.length === 1) this.say('only ' + usable[0].source + ' gave a usable header (' + notes.join('; ') + '); taken on its word alone');
    if (this.kept && this.kept.time > chosen.time) return { kept: this.kept, fetched: false, why: 'older' };
    this.kept = { hex: chosen.hex, time: chosen.time, hash: chosen.hash, bits: chosen.bits, at: Date.now() };
    if (this.o.store) { try { await this.o.store.save(chosen.hex); } catch { /* kept in memory */ } }
    return { kept: this.kept, fetched: true, why: usable.length >= 2 ? 'agree' : 'one' };
  }
}

/** A clock source that always answers one header (tests, or an integrator with its own header feed). */
export function fixedClock(hex: string | null): ClockSource {
  return {
    async header() {
      if (!hex) return null;
      const h = parseHeader(hex);
      return { hex: h.hex, time: h.time, hash: h.hash, bits: h.bits };
    },
  };
}
