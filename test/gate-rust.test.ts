/* The gate against card-rust's `apdu::gate_allows`, rule for rule (ported below from card-rust's src/apdu.rs): over every
 * instruction, a spread of P1 and P2 and every shape of data and Le, the two allow the same forms but one, which card-ts never
 * sends and card-rust does: LOAD_PROOF P2 = 02 (a piece of the card's own unit, its unit not said; 177 bytes). */
import { describe, expect, it } from 'vitest';
import { readCommand } from '../src/transport.js';

const RECEIVER_INS = new Set([0x01, 0x10, 0x16, 0x17, 0x19, 0x1a, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x36, 0x37, 0x38, 0x40, 0x44]);
function rust(a: Uint8Array): boolean {
  if (a.length < 4 || a[0] !== 0xb0 || !RECEIVER_INS.has(a[1])) return false;
  let data: Uint8Array = new Uint8Array(0); let le: number | null = null;
  if (a.length === 5) le = a[4];
  else if (a.length > 5) {
    const lc = a[4]; if (lc === 0) return false;
    if (a.length === 5 + lc) data = a.subarray(5, 5 + lc);
    else if (a.length === 6 + lc) { data = a.subarray(5, 5 + lc); le = a[5 + lc]; } else return false;
  }
  const n = data.length, p1 = a[2], p2 = a[3];
  const places = () => data.every((x) => x < 128);
  switch (a[1]) {
    case 0x01: return p1 === 4 && p2 === 0 && n === 0 && le === 0;
    case 0x10: return p1 === 0 && p2 === 0 && n === 0 && le === 0x21;
    case 0x16: return (p1 === 0 || p1 === 2) && p2 === 0 && n === 0 && le === 0;
    case 0x17: return le === 0 && ((p2 === 3 && p1 < 128 && n === 0) || (p2 === 2 && p1 === 0 && n >= 1 && n <= 3 && places()));
    case 0x19: return p1 <= 2 && p2 === 0 && n === 0 && le === 0;
    case 0x1a: return p1 < 128 && (p2 < 128 || p2 === 0xff) && n === 0 && le === 0;
    case 0x22: return p1 === 3 && p2 === 0 && n >= 1 && n <= 128 && places() && le === 0x45;
    case 0x23: return p1 === 1 && p2 === 0 && n > 8 && (n - 8) % 37 === 0 && n <= 8 + 6 * 37 && le === null;
    case 0x24: return p1 === 0 && p2 === 0 && n === 0 && le === 64;
    case 0x25: return p2 === 0 && le === 64 && ((p1 === 1 && n === 32) || (p1 === 0 && n === 0));
    case 0x26: return p1 === 0 && p2 === 0 && n === 45 && le === 0x21;
    case 0x27: return p1 < 8 && p2 === 2 && n === 194 && le === 0x53;
    case 0x30: { const unit = p2 & 1; return (p2 === 2 || p2 === 3) && p1 === 1 && n === 81 + 96 + unit && le === 2; }
    case 0x36: return p1 === 0 && p2 === 0 && n === 80 && le === 4;
    case 0x37: return p1 === 0 && p2 === 0 && n === 4 && le === null;
    case 0x38: return p1 === 3 && p2 === 0 && le === null && n >= 3 && data[0] < 8 && data[2] <= 6 && n === 3 + 32 * data[2] && data[1] < (1 << data[2]);
    case 0x40: return p1 === 1 && p2 === 0 && n === 90 && le === null;
    case 0x44: return p1 === 1 && p2 === 0 && n === 0 && le === 113;
  }
  return false;
}

describe('the gate, form for form with card-rust', () => {
  it('allows what card-rust allows, but LOAD_PROOF P2 = 02', () => {
    const lens = [0, 1, 2, 3, 4, 32, 35, 45, 67, 80, 82, 90, 96, 128, 177, 178, 179, 194];
    const les: Array<number | null> = [null, 0x00, 0x02, 0x04, 0x21, 0x40, 0x45, 0x53, 0x71, 0xff];
    const ps = [0, 1, 2, 3, 4, 7, 8, 0x0b, 0x7f, 0x80, 0xff];
    const fill = [0x00, 0x01, 0x05, 0x7f, 0x80];
    const only: { ts: string[]; rs: string[] } = { ts: [], rs: [] };
    for (let ins = 0; ins < 256; ins++) for (const p1 of ps) for (const p2 of ps) for (const n of lens) for (const le of les) for (const f of n ? fill : [0]) {
      const a = new Uint8Array(4 + (n ? 1 + n : 0) + (le === null ? 0 : 1));
      a.set([0xb0, ins, p1, p2]);
      if (n) { a[4] = n; a.fill(f, 5, 5 + n); if (n >= 3 && f === 0x01) { a[5] = 0; a[6] = 1; a[7] = (n - 3) / 32; } }
      if (le !== null) a[a.length - 1] = le;
      const t = !!readCommand(a), r = rust(a);
      if (t && !r) only.ts.push(Buffer.from(a.subarray(0, 5)).toString('hex') + ' n' + n);
      if (r && !t) only.rs.push(Buffer.from(a.subarray(0, 5)).toString('hex') + ' n' + n);
    }
    expect(only.ts).toEqual([]);
    expect(new Set(only.rs.map((x) => x.slice(0, 8)))).toEqual(new Set(['b0300102']));
  });
});
