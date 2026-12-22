import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import { commands, exitCodes, fence, section, table } from './markdown';

const read = (name: string) => readFileSync(new URL(`../../${name}`, import.meta.url), 'utf8');
const readme = read('README.md');
const security = read('SECURITY.md');

describe('README.md', () => {
  test('has the 11 rules, with escaped pipes kept inside their cell', () => {
    const rules = table(readme, 'Rule Catalog');
    expect(rules).toHaveLength(11);
    expect(rules.every((row) => row.length === 4 && /^`PE-(MIT|SEC|SIG|MAN|IMP)-\d{3}`$/.test(row[0]!))).toBe(true);
    expect(rules.find((row) => row[0] === '`PE-SEC-001`')?.[3]).toContain(
      '`IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`',
    );
  });

  test('splits the CLI fence into captioned commands and exit codes', () => {
    const cli = fence(readme, 'bash');
    const list = commands(cli);
    expect(list.map((c) => c.command)).toEqual([
      'cargo build --release',
      'pe-hardening-audit scan path/to/app.exe',
      'pe-hardening-audit scan path/to/app.exe --format sarif > results.sarif',
      'pe-hardening-audit inspect path/to/app.exe',
    ]);
    expect(list.every((c) => c.caption && !c.caption.includes('Exit codes'))).toBe(true);
    expect(exitCodes(cli)).toEqual([
      ['0', 'pass'],
      ['1', 'blocking findings'],
      ['2', 'invalid PE / I/O error'],
    ]);
  });

  test('has the Rust library example', () => {
    expect(fence(readme, 'rust')).toContain('audit_pe_file(Path::new(');
  });
});

describe('SECURITY.md', () => {
  test('has the six STRIDE rows with four columns', () => {
    const rows = table(security, 'Threat Model (STRIDE Summary)');
    expect(rows).toHaveLength(6);
    expect(rows.every((row) => row.length === 4 && row.every(Boolean))).toBe(true);
  });

  test('has three response targets and the reporting steps', () => {
    expect(section(security, 'Response Targets').match(/^- /gm)).toHaveLength(3);
    expect(section(security, 'Coordinated Vulnerability Disclosure (CVD)').match(/^\d\. /gm)).toHaveLength(2);
  });
});

test('missing content throws instead of rendering blank', () => {
  expect(() => section(readme, 'No Such Heading')).toThrow('heading "No Such Heading" not found');
  expect(() => table(readme, 'Security & Licensing')).toThrow('no table under "Security & Licensing"');
  expect(() => fence(readme, 'python')).toThrow('```python block 0 not found');
  expect(() => exitCodes('scan app.exe')).toThrow('no exit codes');
});

test('reads files checked out with CRLF line endings', () => {
  const crlf = readme.replace(/\r?\n/g, '\r\n');
  expect(table(crlf, 'Rule Catalog')).toEqual(table(readme, 'Rule Catalog'));
  expect(fence(crlf, 'bash')).toBe(fence(readme, 'bash'));
});
