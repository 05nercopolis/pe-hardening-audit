import { describe, expect, test } from 'vitest';
import type { PeSummary, SectionInfo } from './engine';
import { labelLevels, segmentAt, segments } from './plateLayout';

const R = 0x40000000;
const W = 0x80000000;
const X = 0x20000000;
const sec = (name: string, raw_offset: number, raw_size: number, characteristics = R): SectionInfo => ({
  name,
  raw_offset,
  raw_size,
  characteristics,
  virtual_address: 0x1000,
  virtual_size: raw_size,
});
const pe = (sections: SectionInfo[], signature = 0) =>
  ({ sections, has_authenticode: signature > 0, authenticode_size: signature }) as PeSummary;

describe('segments', () => {
  test('orders headers, sections by file offset, then the signature', () => {
    const got = segments(
      0xa20,
      pe([sec('.data', 0x600, 0x400, (R | W) >>> 0), sec('.text', 0x400, 0x200, R | X), sec('.bss', 0, 0)], 32),
    );
    expect(got.map((s) => [s.label, s.offset, s.length])).toEqual([
      ['Headers', 0, 0x400],
      ['.text', 0x400, 0x200],
      ['.data', 0x600, 0x400],
      ['Signature', 0xa00, 32],
    ]);
    expect(got.map((s) => s.perms)).toEqual([null, 'x', 'w', null]);
    expect(got.map((s) => s.share).reduce((a, b) => a + b)).toBeCloseTo(1);
    expect(got[2]!.share).toBeGreaterThan(got[1]!.share);
  });

  test('numbers sections by header order and takes the signature offset from its field', () => {
    const summary = pe([sec('.data', 0x600, 0x200), sec('.text', 0x400, 0x200), sec('', 0x800, 0x100)], 32);
    const table = { part: 38, label: 'Certificate table', offset: 0x980, length: 32 };
    const got = segments(0x9a0, summary, [table]);
    expect(got.map((s) => [s.label, s.part])).toEqual([
      ['Headers', 10],
      ['.text', 42],
      ['.data', 40],
      ['(unnamed)', 44],
      ['Signature', 38],
    ]);
    expect(got.at(-1)!.offset).toBe(0x980);
  });

  test('clamps ranges that overlap or leave the file, and drops ones with no bytes in it', () => {
    const got = segments(0x800, pe([sec('a', 0x400, 0xffffffff), sec('b', 0x500, 0x100), sec('c', 0xfffffff0, 0x200)], 99999));
    expect(got.map((s) => s.label)).toEqual(['Headers', 'a', 'b']);
    for (const s of got) {
      expect(s.offset + s.length).toBeLessThanOrEqual(0x800);
      expect(s.share).toBeGreaterThan(0);
    }
  });

  test('a file with no raw sections is one header segment, and an empty file is none', () => {
    expect(segments(512, pe([]))).toMatchObject([{ label: 'Headers', offset: 0, length: 512, share: 1 }]);
    expect(segments(0, pe([]))).toEqual([]);
  });

  test('merges the smallest sections past 12 segments but keeps a W+X section on its own', () => {
    const many = Array.from({ length: 30 }, (_, i) => sec(`.s${i}`, 0x400 + i * 0x1000, 0x200 + i));
    many[0]!.characteristics = (R | W | X) >>> 0;
    const got = segments(0x40000, pe(many, 64));
    expect(got).toHaveLength(12);
    expect(got.find((s) => s.label === '.s0')?.perms).toBe('wx');
    const merged = got.find((s) => s.count > 1)!;
    expect(merged.label).toBe(`${merged.count} more`);
    expect(merged.count + got.filter((s) => s.label.startsWith('.s')).length).toBe(30);
    expect(Math.min(...got.map((s) => s.share))).toBeGreaterThan(0.03);
  });
});

test('segmentAt prefers an exact range, then the segment holding the offset', () => {
  const segs = segments(0x800, pe([sec('a', 0x400, 0x400), sec('b', 0x500, 0x100)]));
  expect(segmentAt(segs, { offset: 0x500, length: 0x100 })?.label).toBe('b');
  expect(segmentAt(segs, { offset: 0x98, length: 2 })?.label).toBe('Headers');
  expect(segmentAt(segs, { offset: 0x9999, length: 2 })).toBeUndefined();
  expect(segmentAt(segs, null)).toBeUndefined();
});

test('labelLevels lifts a label above every later leader it would cover', () => {
  // Labels start at x and run right: 0 covers the leaders at 30 and 60, 1 covers the one at 60.
  expect(labelLevels([{ x: 0, width: 80 }, { x: 30, width: 50 }, { x: 60, width: 50 }, { x: 200, width: 50 }])).toEqual([2, 1, 0, 0]);
});
