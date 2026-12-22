import { type CSSProperties, useId, useLayoutEffect, useRef, useState } from 'react';
import type { ByteRange, Field } from './contract';
import type { PeSummary } from './engine';
import { type Segment, labelLevels, segmentAt, segments } from './plateLayout';
import './plate.css';

type Point = [number, number];
interface Part {
  seg: Segment;
  /** Front face corners: top left, top right, bottom right, bottom left. */
  front: [Point, Point, Point, Point];
  hit: { x: number; y: number; width: number; height: number };
  leader: [Point, Point];
  text: Point;
}
interface Drawing {
  parts: Part[];
  height: number;
  axis: [Point, Point];
  /** Offset between neighbouring parts, used to slide them apart. */
  step: Point;
}

const DEPTH: Point = [14, -12];
const GAP = 26;
const ROW = 20;
const PAD = 2;

const nameOf = (s: Segment) => (s.label.length > 11 ? `${s.label.slice(0, 10)}…` : s.label);
// Archivo at 14px averages under 8px a character; the numeral takes the first 28px.
const labelWidth = (s: Segment) => 28 + nameOf(s).length * 8;

/** Long axis runs left to right, falling slightly, like a bar on a drafting plate. */
function wide(segs: Segment[], width: number): Drawing {
  const face = 56;
  const slope = 0.035;
  const place = (bar: number) => {
    const free = bar - GAP * (segs.length - 1) - DEPTH[0] - PAD * 2;
    let x = PAD;
    return segs.map((s) => {
      const at = { x, w: s.share * free };
      x += at.w + GAP;
      return at;
    });
  };
  // Shrink the bar until the last labels, which run right, fit inside the drawing.
  let bar = width;
  let slots = place(bar);
  for (let i = 0; i < 6; i++) {
    const over = Math.max(...slots.map((p, n) => p.x + labelWidth(segs[n]!) - width));
    if (over <= 0) break;
    bar -= over;
    slots = place(bar);
  }

  const levels: number[] = [];
  for (const side of [0, 1]) {
    const mine = segs.map((_, i) => i).filter((i) => i % 2 === side);
    const rows = labelLevels(mine.map((i) => ({ x: slots[i]!.x - 4, width: labelWidth(segs[i]!) + 8 })));
    mine.forEach((i, n) => (levels[i] = rows[n]!));
  }
  const rowsOn = (side: number) => Math.max(-1, ...levels.filter((_, i) => i % 2 === side)) + 1;
  const top = rowsOn(0) * ROW + 18 - DEPTH[1];
  const y = (x: number) => top + x * slope;

  const parts = segs.map((seg, i): Part => {
    const { x, w } = slots[i]!;
    const above = i % 2 === 0;
    const anchor = x + Math.min(12, w / 2);
    const from = above ? y(anchor) + DEPTH[1] / 2 : y(anchor) + face;
    const to = above ? y(x) + DEPTH[1] - 12 - levels[i]! * ROW : y(x) + face + 20 + levels[i]! * ROW;
    return {
      seg,
      front: [
        [x, y(x)],
        [x + w, y(x + w)],
        [x + w, y(x + w) + face],
        [x, y(x) + face],
      ],
      hit: { x: x - GAP / 2 + DEPTH[0] / 2, y: y(x) + DEPTH[1], width: w + GAP, height: face - DEPTH[1] * 2 },
      leader: [
        [anchor, from],
        [x + 2, to],
      ],
      text: [x + 6, to + 4],
    };
  });
  const end = slots.at(-1)!;
  return {
    parts,
    height: Math.ceil(y(end.x + end.w) + face + 18 + rowsOn(1) * ROW),
    axis: [
      [PAD, y(PAD) + face / 2],
      [end.x + end.w, y(end.x + end.w) + face / 2],
    ],
    step: [GAP, GAP * slope],
  };
}

/** Long axis runs top to bottom, so every part keeps a full-size touch target on a phone. */
function tall(segs: Segment[], width: number): Drawing {
  const face = Math.min(150, width * 0.4);
  // Lean less on narrow screens so the last label (54px leader, about 110px text) still fits.
  const slope = Math.min(0.08, Math.max(0, width - face - 164) / (segs.length * (32 + GAP) + 90));
  const x = (y: number) => PAD + y * slope;
  let y = PAD - DEPTH[1];
  const parts = segs.map((seg): Part => {
    const h = 32 + seg.share * 90;
    const mid = y + h / 2;
    const part: Part = {
      seg,
      front: [
        [x(y), y],
        [x(y) + face, y],
        [x(y + h) + face, y + h],
        [x(y + h), y + h],
      ],
      hit: { x: 0, y: y + DEPTH[1], width, height: h + GAP },
      leader: [
        [x(mid) + face + DEPTH[0] / 2, mid - 4],
        [x(mid) + face + 48, mid + 4],
      ],
      text: [x(mid) + face + 54, mid + 9],
    };
    y += h + GAP;
    return part;
  });
  const end = y - GAP;
  return {
    parts,
    height: Math.ceil(end + PAD + 4),
    axis: [
      [x(0) + face / 2, PAD - DEPTH[1]],
      [x(end) + face / 2, end],
    ],
    step: [GAP * slope, GAP],
  };
}

const path = (points: Point[]) => points.map((p) => p.map((n) => n.toFixed(1)).join(',')).join(' ');
const shift = ([x, y]: Point): Point => [x + DEPTH[0], y + DEPTH[1]];

const PERM_TEXT = { r: 'read only', w: 'writable', x: 'executable', wx: 'writable and executable' };

function describe(s: Segment) {
  const at = `0x${s.offset.toString(16).padStart(8, '0')}`;
  const perms = s.perms ? `${PERM_TEXT[s.perms]}, ` : '';
  const bytes = `${s.bytes.toLocaleString('en-US')} bytes`;
  return s.count > 1
    ? `${s.count} more sections, ${s.perms === 'wx' ? 'at least one writable and executable, ' : ''}${bytes} in total, first at ${at}`
    : `${s.label}, ${perms}${bytes} at ${at}`;
}

function Hatches({ id }: { id: string }) {
  return (
    <defs>
      <pattern id={`${id}w`} width="8" height="8" patternUnits="userSpaceOnUse">
        <circle cx="2" cy="2" r="1.1" fill="var(--ink)" />
        <circle cx="6" cy="6" r="1.1" fill="var(--ink)" />
      </pattern>
      <pattern id={`${id}x`} width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <path d="M0 0V7" stroke="var(--ink)" strokeWidth="2" />
      </pattern>
      <pattern id={`${id}wx`} width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
        <path d="M0 0V7M0 0H7" stroke="var(--block)" strokeWidth="2.6" />
      </pattern>
    </defs>
  );
}

const KEY = [
  ['r', 'Neither writable nor executable'],
  ['w', 'Writable'],
  ['x', 'Executable'],
  ['wx', 'Writable and executable (W+X)'],
] as const;

export function Plate({
  fileLength,
  summary,
  fields,
  selected,
  onSelect,
}: {
  fileLength: number;
  summary: PeSummary;
  fields: Field[];
  selected: ByteRange | null;
  onSelect: (range: ByteRange) => void;
}) {
  const id = useId();
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);

  useLayoutEffect(() => {
    const el = box.current!;
    const measure = () => setWidth(Math.floor(el.clientWidth));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const segs = segments(fileLength, summary, fields);
  const active = segmentAt(segs, selected);
  // Below about 80px a part, labels can no longer clear their neighbours side by side.
  const layout = width < Math.max(720, segs.length * 80) ? tall : wide;
  const drawing = width > 0 && segs.length > 0 ? layout(segs, width) : null;
  const middle = (segs.length - 1) / 2;

  return (
    <figure className="plate">
      <div ref={box} className="plate-sheet">
        {drawing && (
          <svg
            // A new key replays the slide-apart, so it only changes when the file's parts change.
            key={segs.map((s) => `${s.label}@${s.offset}`).join('|')}
            width={width}
            height={drawing.height}
            role="group"
            aria-label="File layout. Each part selects its bytes."
          >
            <Hatches id={id} />
            <line
              className="plate-axis"
              x1={drawing.axis[0][0]}
              y1={drawing.axis[0][1]}
              x2={drawing.axis[1][0]}
              y2={drawing.axis[1][1]}
            />
            {drawing.parts.map(({ seg, front, hit, leader, text }, i) => {
              const [a, b, c] = front;
              const select = () => onSelect({ offset: seg.offset, length: seg.length });
              return (
                <g
                  key={`${seg.part}-${seg.offset}-${seg.label}`}
                  className={`plate-part${seg.perms === 'wx' ? ' plate-wx' : ''}`}
                  style={
                    {
                      '--from-x': `${(middle - i) * drawing.step[0]}px`,
                      '--from-y': `${(middle - i) * drawing.step[1]}px`,
                    } as CSSProperties
                  }
                  role="button"
                  tabIndex={0}
                  aria-label={`${seg.part} ${describe(seg)}`}
                  aria-pressed={seg === active}
                  onClick={select}
                  onKeyDown={(e) => {
                    if (e.key !== 'Enter' && e.key !== ' ') return;
                    e.preventDefault();
                    select();
                  }}
                >
                  <rect className="plate-hit" {...hit} />
                  <polygon points={path([a, b, shift(b), shift(a)])} />
                  <polygon points={path([b, c, shift(c), shift(b)])} />
                  <polygon className="plate-front" points={path(front)} />
                  {seg.perms && seg.perms !== 'r' && (
                    <polygon points={path(front)} style={{ fill: `url(#${id}${seg.perms})` }} />
                  )}
                  <line x1={leader[0][0]} y1={leader[0][1]} x2={leader[1][0]} y2={leader[1][1]} />
                  <text x={text[0]} y={text[1]}>
                    <tspan className="plate-numeral">{seg.part}</tspan>{' '}
                    <tspan dx="2">{nameOf(seg)}</tspan>
                  </text>
                  <polygon
                    className="plate-focus"
                    points={path([
                      [Math.max(hit.x, 0) + 2, hit.y + 2],
                      [hit.x + hit.width - 2, hit.y + 2],
                      [hit.x + hit.width - 2, hit.y + hit.height - 2],
                      [Math.max(hit.x, 0) + 2, hit.y + hit.height - 2],
                    ])}
                  />
                </g>
              );
            })}
          </svg>
        )}
      </div>
      <figcaption>
        <ul className="plate-key">
          {KEY.map(([perms, text]) => (
            <li key={perms}>
              <svg width="32" height="18" aria-hidden="true" className={perms === 'wx' ? 'plate-wx' : undefined}>
                <rect x="1.5" y="1.5" width="29" height="15" />
                {perms !== 'r' && (
                  <rect x="1.5" y="1.5" width="29" height="15" style={{ fill: `url(#${id}${perms})` }} />
                )}
              </svg>
              {text}
            </li>
          ))}
        </ul>
      </figcaption>
    </figure>
  );
}
