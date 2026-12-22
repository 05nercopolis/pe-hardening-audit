import { type KeyboardEvent, useState, useSyncExternalStore } from 'react';
import type { ByteRange, Field } from './contract';

const ROWS = 16;
const narrow = matchMedia('(max-width: 720px)');
const subscribe = (notify: () => void) => {
  narrow.addEventListener('change', notify);
  return () => narrow.removeEventListener('change', notify);
};

export const hex = (value: number, digits: number) => value.toString(16).padStart(digits, '0');
const inside = (range: ByteRange, offset: number) => offset >= range.offset && offset < range.offset + range.length;

interface Props {
  bytes: Uint8Array;
  fields: Field[];
  range: ByteRange | null;
  onSelect: (range: ByteRange) => void;
}

export function HexSheet({ bytes, fields, range, onSelect }: Props) {
  const perRow = useSyncExternalStore(subscribe, () => narrow.matches) ? 8 : 16;
  const lastTop = Math.max(0, (Math.ceil(bytes.length / perRow) - ROWS) * perRow);
  const clampTop = (offset: number) => Math.min(lastTop, Math.max(0, Math.floor(offset / perRow) * perRow));

  // Paging moves the sheet by hand until something new is selected.
  const [paged, setPaged] = useState<{ top: number; from: ByteRange | null } | null>(null);
  const top = clampTop(paged && paged.from === range ? paged.top : (range?.offset ?? 0) - 4 * perRow);
  const page = (delta: number) => setPaged({ top: clampTop(top + delta * perRow), from: range });

  const onKeyDown = (event: KeyboardEvent) => {
    const step = { PageDown: ROWS, PageUp: -ROWS, ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!step) return;
    event.preventDefault();
    page(step);
  };

  const field = range && fields.find((f) => f.offset === range.offset && f.length === range.length);
  const value = range && range.length <= 8 ? [...bytes.subarray(range.offset, range.offset + range.length)] : null;
  const smallestFieldAt = (offset: number) =>
    fields.filter((f) => inside(f, offset)).sort((a, b) => a.length - b.length)[0];

  const rows = [];
  for (let start = top; start < Math.min(bytes.length, top + ROWS * perRow); start += perRow) {
    const row = [...bytes.subarray(start, start + perRow)];
    const marks = fields.filter((f) => f.offset >= start && f.offset < start + perRow);
    rows.push(
      <div className="hex-row" key={start}>
        <span className="hex-off">{hex(start, 8)}</span>
        <span className="hex-bytes">
          {row.map((byte, i) => (
            <span
              key={i}
              data-off={start + i}
              className={range && inside(range, start + i) ? 'on' : smallestFieldAt(start + i) ? 'known' : undefined}
            >
              {hex(byte, 2)}
            </span>
          ))}
        </span>
        <span className="hex-text">{row.map((b) => (b > 31 && b < 127 ? String.fromCharCode(b) : '.')).join('')}</span>
        <span className="hex-part">{marks.map((f) => f.part).join(' ')}</span>
      </div>,
    );
  }

  return (
    <div className="hex">
      <div className="hex-bar">
        <label htmlFor="field">Go to</label>
        <select
          id="field"
          disabled={fields.length === 0}
          value={field ? field.part : ''}
          onChange={(e) => {
            const next = fields.find((f) => f.part === Number(e.target.value));
            if (next) onSelect({ offset: next.offset, length: next.length });
          }}
        >
          <option value="" disabled>
            Choose a field
          </option>
          {fields.map((f) => (
            <option key={f.part} value={f.part}>
              {f.part} {f.label}
            </option>
          ))}
        </select>
        <button className="btn hex-page" onClick={() => page(-ROWS)} disabled={top === 0} aria-label="Up, previous bytes">
          Up
        </button>
        <button className="btn hex-page" onClick={() => page(ROWS)} disabled={top >= lastTop} aria-label="Down, next bytes">
          Down
        </button>
      </div>
      <div
        className="hex-sheet mono"
        role="region"
        aria-label="File bytes in hexadecimal. Arrow and page keys move through the file."
        tabIndex={0}
        onKeyDown={onKeyDown}
        onClick={(event) => {
          const offset = (event.target as HTMLElement).dataset.off;
          const hit = offset && smallestFieldAt(Number(offset));
          if (hit) onSelect({ offset: hit.offset, length: hit.length });
        }}
      >
        {rows}
      </div>
      <p className="hex-note">
        {range ? (
          <>
            <b>{field ? `${field.part} ${field.label}` : 'Selected bytes'}</b>
            <span className="mono">
              0x{hex(range.offset, 8)}, {range.length} {range.length === 1 ? 'byte' : 'bytes'}
              {value && `, value 0x${value.reverse().map((b) => hex(b, 2)).join('')}`}
            </span>
          </>
        ) : (
          'Select a part of the drawing or a finding to see its bytes.'
        )}
      </p>
    </div>
  );
}
