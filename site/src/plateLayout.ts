import type { ByteRange, Field } from './contract';
import type { PeSummary } from './engine';

/** `r` also covers a section with no permission bits. `null` marks file parts that are not sections. */
export type Perms = 'r' | 'w' | 'x' | 'wx' | null;

export interface Segment extends ByteRange {
  label: string;
  part: number;
  perms: Perms;
  /** Fraction of the bar's length, on a compressed scale. All shares add up to 1. */
  share: number;
  /** Sections drawn as this one segment. A merged segment's range is its first section. */
  count: number;
  /** Bytes in all merged sections together. */
  bytes: number;
}

const MAX_SEGMENTS = 12;
const PERM_ORDER: Perms[] = ['wx', 'x', 'w', 'r'];

function permsOf(characteristics: number): Perms {
  const w = (characteristics & 0x80000000) !== 0;
  const x = (characteristics & 0x20000000) !== 0;
  return w && x ? 'wx' : x ? 'x' : w ? 'w' : 'r';
}

function displayName(raw: string) {
  const name = raw.replace(/[\p{C}\s]+/gu, ' ').trim();
  return name || '(unnamed)';
}

export function segments(fileLength: number, summary: PeSummary, fields: Field[] = []): Segment[] {
  if (!(fileLength > 0)) return [];

  const sections = summary.sections
    .map((s, i) => ({
      label: displayName(s.name),
      part: 40 + i * 2, // Same numeral as this section's header field in specimen.ts.
      perms: permsOf(s.characteristics),
      offset: s.raw_offset,
      length: Math.min(s.raw_size, fileLength - s.raw_offset),
    }))
    .filter((s) => s.length > 0)
    .sort((a, b) => a.offset - b.offset);

  const headersEnd = sections.find((s) => s.offset > 0)?.offset ?? fileLength;
  const sectionsEnd = Math.max(headersEnd, ...sections.map((s) => s.offset + s.length));
  const table = fields.find((f) => f.part === 38 && f.offset >= headersEnd);
  const signatureAt = table?.offset ?? sectionsEnd;
  const signatureLength = Math.min(summary.authenticode_size, fileLength - signatureAt);
  const signed = summary.has_authenticode && signatureLength > 0;

  const single = (s: (typeof sections)[number]) => ({ ...s, count: 1, bytes: s.length });
  let drawn = sections.map(single);
  const room = MAX_SEGMENTS - 1 - (signed ? 1 : 0);
  if (drawn.length > room) {
    // A W+X section is the last thing to hide, so it only merges when nothing else is left.
    const bySize = [...drawn].sort(
      (a, b) => Number(b.perms === 'wx') - Number(a.perms === 'wx') || b.length - a.length,
    );
    const merged = new Set(bySize.slice(room - 1));
    const members = drawn.filter((s) => merged.has(s));
    const first = members[0]!;
    const group = {
      ...first,
      label: `${members.length} more`,
      perms: PERM_ORDER.find((p) => members.some((s) => s.perms === p)) ?? 'r',
      count: members.length,
      bytes: members.reduce((sum, s) => sum + s.length, 0),
    };
    drawn = drawn.flatMap((s) => (s === first ? [group] : merged.has(s) ? [] : [s]));
  }

  const all = [
    single({ label: 'Headers', part: 10, perms: null, offset: 0, length: Math.min(headersEnd, fileLength) }),
    ...drawn,
    ...(signed
      ? [single({ label: 'Signature', part: 38, perms: null, offset: signatureAt, length: signatureLength })]
      : []),
  ];

  // Half the bar is split evenly so a 32-byte part stays visible beside a 10 MB one.
  const weights = all.map((s) => Math.log2(1 + s.bytes / 256));
  const total = weights.reduce((a, b) => a + b);
  return all.map((s, i) => ({ ...s, share: 0.5 / all.length + (0.5 * weights[i]!) / total }));
}

export function segmentAt(segs: Segment[], range: ByteRange | null) {
  if (!range) return undefined;
  return (
    segs.find((s) => s.offset === range.offset && s.length === range.length) ??
    segs.find((s) => range.offset >= s.offset && range.offset < s.offset + s.length)
  );
}

/** Rows for labels that start at `x` and run right, so no label covers a neighbour or its leader. */
export function labelLevels(labels: { x: number; width: number }[]): number[] {
  const levels: number[] = labels.map(() => 0);
  for (let i = labels.length - 2; i >= 0; i--) {
    const end = labels[i]!.x + labels[i]!.width;
    for (let j = i + 1; j < labels.length && labels[j]!.x < end; j++) {
      levels[i] = Math.max(levels[i]!, levels[j]! + 1);
    }
  }
  return levels;
}
