import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

const css = readFileSync(new URL('./tokens.css', import.meta.url), 'utf8');
const luminance = (name: string) => {
  const value = css.match(new RegExp(`--${name}: #([0-9a-f]{6})`))?.[1];
  if (!value) throw new Error(`token --${name} not found`);
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(value.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  }) as [number, number, number];
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const ratio = (a: string, b: string) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
};

test.each([
  ['ink', 'paper'],
  ['ink', 'mark'],
  ['ink', 'shade'],
  ['ink-2', 'paper'],
  ['ink-2', 'shade'],
  ['block', 'paper'],
  ['block', 'shade'],
  ['advise', 'paper'],
  ['advise', 'shade'],
  ['pass', 'paper'],
])('%s text on %s meets WCAG AA', (text, ground) => {
  expect(ratio(text, ground)).toBeGreaterThanOrEqual(4.5);
});

test('control borders are visible against paper', () => {
  expect(ratio('control', 'paper')).toBeGreaterThanOrEqual(3);
});
