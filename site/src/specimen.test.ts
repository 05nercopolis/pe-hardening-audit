// Ports the build_synthetic_pe cases of tests/pe_audit_suite.rs and runs them through the real WASM auditor.
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';
import type { SpecimenConfig } from './contract';
import { type Finding, type ScanResult, createAuditor } from './engine';
import {
  DLLCHAR_OFFSET,
  HARDENED32,
  HARDENED64,
  RULE_SPECIMEN,
  SPECIMENS,
  buildPe,
  locateFields,
  rangeForFinding,
} from './specimen';

const audit = await createAuditor(
  readFileSync(
    new URL('../wasm/target/wasm32-unknown-unknown/release/pe_hardening_audit_wasm.wasm', import.meta.url),
  ),
);

const DYNAMIC_BASE = 0x0040;
const HIGH_ENTROPY_VA = 0x0020;
const NX_COMPAT = 0x0100;
const NO_SEH = 0x0400;
const GUARD_CF = 0x4000;
const WX = 0xa0000000;

function reportOf(result: ScanResult) {
  if (!result.ok) throw new Error(result.error);
  return result.report;
}
const run = (config: SpecimenConfig, file = 'test.exe') => reportOf(audit(file, buildPe(config)));
const rules = (findings: Finding[]) => findings.map((f) => [f.rule_id, f.severity]);
const without = (bits: number) => ({ dll_characteristics: HARDENED64.dll_characteristics & ~bits });
const specimen = (id: string) => {
  const found = SPECIMENS.find((s) => s.id === id)!;
  const bytes = buildPe(found.config);
  return { bytes, result: audit(found.file, bytes), report: reportOf(audit(found.file, bytes)) };
};

describe('buildPe matches tests/pe_audit_suite.rs', () => {
  test('hardened_pe32_plus_binary_passes_with_zero_findings', () => {
    const { summary, passed, findings } = run(HARDENED64);
    expect(passed).toBe(true);
    expect(findings).toEqual([]);
    expect(summary).toMatchObject({
      format: 'pe32_plus',
      machine: 0x8664,
      is_dll: false,
      has_authenticode: true,
      authenticode_size: 32,
      imports: [{ dll: 'kernel32.dll', functions: ['GetCurrentProcessId'] }],
      manifest: {
        present: true,
        requested_execution_level: 'asInvoker',
        ui_access: false,
        dpi_aware: 'PerMonitorV2',
        long_path_aware: true,
      },
    });
  });

  test.each<[string, Partial<SpecimenConfig>, string, string]>([
    ['DYNAMIC_BASE', without(DYNAMIC_BASE), 'PE-MIT-001', 'critical'],
    ['HIGH_ENTROPY_VA', without(HIGH_ENTROPY_VA), 'PE-MIT-002', 'high'],
    ['NX_COMPAT', without(NX_COMPAT), 'PE-MIT-003', 'critical'],
    ['GUARD_CF', without(GUARD_CF), 'PE-MIT-004', 'high'],
    ['CFG instrumentation', { load_config: { guard_flags: 0, se_handler_count: null } }, 'PE-MIT-004', 'high'],
    [
      'W^X',
      { sections: [...HARDENED64.sections, { name: '.pack', characteristics: WX }] },
      'PE-SEC-001',
      'critical',
    ],
    ['asInvoker (requireAdministrator)', { manifest: { level: 'requireAdministrator', ui_access: false } }, 'PE-MAN-001', 'high'],
    ['asInvoker (highestAvailable)', { manifest: { level: 'highestAvailable', ui_access: false } }, 'PE-MAN-001', 'high'],
    ['uiAccess=false', { manifest: { level: 'asInvoker', ui_access: true } }, 'PE-MAN-002', 'critical'],
  ])('losing %s blocks with exactly one finding', (_name, change, rule, severity) => {
    const report = run({ ...HARDENED64, ...change });
    expect(report.passed).toBe(false);
    expect(rules(report.findings)).toEqual([[rule, severity]]);
  });

  test('enforces_pe32_safeseh_or_no_seh_policy', () => {
    const load_config = { guard_flags: 0x100, se_handler_count: 0 };
    const unprotected = run({ ...HARDENED32, load_config });
    expect(unprotected.summary.format).toBe('pe32');
    expect(unprotected.passed).toBe(false);
    expect(rules(unprotected.findings)).toEqual([['PE-MIT-005', 'high']]);

    const noSeh = run({ ...HARDENED32, load_config, dll_characteristics: HARDENED32.dll_characteristics | NO_SEH });
    expect(noSeh.findings).toEqual([]);

    const dll = run({ ...HARDENED32, is_dll: true });
    expect(dll.summary.is_dll).toBe(true);
    expect(dll.summary.load_config?.se_handler_count).toBe(4);
    expect(dll.findings).toEqual([]);
  });

  test('missing_authenticode_emits_medium_without_failing_gate', () => {
    const report = run({ ...HARDENED64, authenticode: false });
    expect(report.passed).toBe(true);
    expect(report.summary.has_authenticode).toBe(false);
    expect(rules(report.findings)).toEqual([['PE-SIG-001', 'medium']]);
  });

  test('detects_high_risk_and_dynamic_load_win32_imports', () => {
    const injector = run({
      ...HARDENED64,
      imports: [
        { dll: 'kernel32.dll', functions: ['VirtualAllocEx', 'WriteProcessMemory'] },
        { dll: 'shell32.dll', functions: ['ShellExecuteW'] },
      ],
    });
    expect(injector.passed).toBe(false);
    expect(rules(injector.findings)).toEqual(Array(3).fill(['PE-IMP-001', 'high']));

    const host = run({ ...HARDENED64, imports: [{ dll: 'kernel32.dll', functions: ['LoadLibraryW'] }] });
    expect(host.passed).toBe(true);
    expect(rules(host.findings)).toEqual([['PE-IMP-002', 'medium']]);
  });

  test('optional parts can all be absent', () => {
    const { summary } = run({ ...HARDENED64, imports: [], load_config: null, manifest: null, authenticode: false });
    expect(summary.imports).toEqual([]);
    expect(summary.load_config).toBeNull();
    expect(summary.manifest.present).toBe(false);
  });
});

describe('specimens', () => {
  test('ids are unique and the risky one opens first', () => {
    expect(new Set(SPECIMENS.map((s) => s.id)).size).toBe(SPECIMENS.length);
    expect(SPECIMENS[0]!.id).toBe('risky');
  });

  test('formats_valid_deduplicated_sarif_2_1_0_report', () => {
    const { result } = specimen('risky');
    if (!result.ok) throw new Error(result.error);
    const [sarifRun] = JSON.parse(result.sarif).runs;
    expect(sarifRun.tool.driver.rules.map((r: { id: string }) => r.id)).toEqual(['PE-IMP-001', 'PE-MIT-001', 'PE-SEC-001']);
    expect(sarifRun.results).toHaveLength(5);
    expect(result.exitCode).toBe(1);
  });

  test.each([
    ['hardened64', 0, []],
    ['unsigned', 0, ['PE-SIG-001', 'PE-IMP-002']],
    ['installer', 1, ['PE-MAN-001', 'PE-MAN-002']],
    ['legacy32', 1, ['PE-MIT-003', 'PE-MIT-004', 'PE-MIT-005']],
  ])('%s exits %i', (id, exitCode, expected) => {
    const { result, report } = specimen(id);
    expect(result.exitCode).toBe(exitCode);
    expect(report.findings.map((f) => f.rule_id)).toEqual(expected);
  });

  test('every rule in the README has a specimen that triggers it', () => {
    const readme = readFileSync(new URL('../../README.md', import.meta.url), 'utf8');
    const ids = [...readme.matchAll(/^\| `(PE-[A-Z]+-\d+)`/gm)].map((m) => m[1]!);
    expect(ids).toHaveLength(11);
    expect(Object.keys(RULE_SPECIMEN).sort()).toEqual(ids.sort());
    for (const [rule, id] of Object.entries(RULE_SPECIMEN)) {
      expect(specimen(id).report.findings.map((f) => f.rule_id), id).toContain(rule);
    }
  });
});

describe('malformed input', () => {
  const patched = (offset: number, ...values: number[]) => {
    const bytes = buildPe(HARDENED64);
    bytes.set(values, offset);
    return bytes;
  };
  test.each([
    ['a non-PE file', new TextEncoder().encode('not a portable executable'), 'truncated PE structure at DOS header'],
    ['no MZ', new Uint8Array(128), 'invalid PE header magic: expected MZ DOS header'],
    ['no PE signature', patched(0x80, 0x4e), 'invalid PE header magic: expected PE\\0\\0 signature'],
    ['a wild e_lfanew', patched(0x3c, 0, 0, 0xff, 0xff), 'out-of-bounds offset or size in PE signature'],
    ['a ROM image', patched(0x80 + 24, 0x07, 0x01), 'unsupported PE optional header magic `0x0107`'],
  ])('%s exits 2 with the CLI error', (_name, bytes, error) => {
    expect(audit('bad.bin', bytes)).toEqual({ ok: false, error, exitCode: 2 });
  });

  test('truncation never throws', () => {
    for (const { config, file } of SPECIMENS) {
      const bytes = buildPe(config);
      const { summary, findings } = reportOf(audit(file, bytes));
      for (let len = 0; len < bytes.length; len += 64) {
        const cut = bytes.slice(0, len);
        audit(file, cut);
        DLLCHAR_OFFSET(cut);
        for (const f of locateFields(cut, summary)) expect(f.offset + f.length).toBeLessThanOrEqual(len);
        for (const finding of findings) {
          const range = rangeForFinding(cut, summary, finding);
          if (range) expect(range.offset + range.length).toBeLessThanOrEqual(len);
        }
      }
    }
  });
});

describe('byte ranges', () => {
  const text = (bytes: Uint8Array, r: { offset: number; length: number }) =>
    new TextDecoder().decode(bytes.subarray(r.offset, r.offset + r.length));
  const word = (bytes: Uint8Array, offset: number) => new DataView(bytes.buffer, bytes.byteOffset).getUint16(offset, true);
  const dword = (bytes: Uint8Array, offset: number) => new DataView(bytes.buffer, bytes.byteOffset).getUint32(offset, true);
  const hex = (value: number, width: number) => `0x${value.toString(16).padStart(width, '0')}`;

  test('fields are sorted, numbered and point at the bytes they name', () => {
    const bytes = buildPe(HARDENED32);
    const fields = locateFields(bytes, reportOf(audit('a.exe', bytes)).summary);
    const at = (part: number) => fields.find((f) => f.part === part)!;
    expect(fields.map((f) => f.part).sort((a, b) => a - b)).toEqual([
      10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42, 44, 46,
    ]);
    expect(fields.map((f) => f.offset)).toEqual(fields.map((f) => f.offset).sort((a, b) => a - b));
    expect(text(bytes, at(10))).toBe('MZ');
    expect(dword(bytes, at(12).offset)).toBe(at(14).offset);
    expect(text(bytes, at(14))).toBe('PE\0\0');
    expect(word(bytes, at(16).offset)).toBe(0x014c);
    expect(word(bytes, at(18).offset)).toBe(0x010b);
    expect(word(bytes, at(20).offset)).toBe(3);
    expect(at(22).offset).toBe(DLLCHAR_OFFSET(bytes));
    expect(dword(bytes, at(32).offset)).toBe(0x100);
    expect(dword(bytes, at(34).offset)).toBe(4);
    expect(text(bytes, at(36))).toMatch(/^<\?xml[\s\S]*<\/assembly>$/);
    expect(dword(bytes, at(38).offset)).toBe(32);
    expect(at(40).label).toBe('.text header');
    expect(text(bytes, at(46))).toMatch(/^\.rsrc/);
  });

  test('each finding points at the bytes behind its evidence', () => {
    const seen = new Set<string>();
    const check = (bytes: Uint8Array<ArrayBuffer>) => {
      const { summary, findings } = reportOf(audit('a.exe', bytes));
      for (const f of findings) {
        const range = rangeForFinding(bytes, summary, f)!;
        expect(range, f.location).not.toBeNull();
        seen.add(`${f.rule_id} ${f.location.split(':')[0]}`);
        if (f.location.startsWith('header:')) {
          expect(f.evidence).toContain(`dll_characteristics=${hex(word(bytes, range.offset), 4)}`);
        } else if (f.rule_id === 'PE-MIT-004') {
          expect(f.evidence).toContain(`guard_flags=${hex(dword(bytes, range.offset), 8)}`);
        } else if (f.rule_id === 'PE-MIT-005') {
          expect(range.length === 8 || dword(bytes, range.offset) === 0).toBe(true);
        } else if (f.rule_id === 'PE-SEC-001') {
          expect(f.evidence).toContain(`characteristics=${hex(dword(bytes, range.offset), 8)}`);
        } else if (f.rule_id === 'PE-SIG-001') {
          expect(text(bytes, range)).toBe('\0'.repeat(8));
        } else if (f.rule_id === 'PE-MAN-001') {
          expect(text(bytes, range)).toBe('level="requireAdministrator"');
        } else if (f.rule_id === 'PE-MAN-002') {
          expect(text(bytes, range)).toBe('uiAccess="true"');
        } else {
          expect(text(bytes, range)).toBe(f.evidence.split('!')[1]);
        }
      }
    };
    for (const { config } of SPECIMENS) check(buildPe(config));
    check(buildPe({ ...HARDENED64, load_config: { guard_flags: 0, se_handler_count: null } }));
    check(buildPe({ ...HARDENED32, load_config: null }));
    expect(seen.size).toBe(12);
  });

  test('imports are found when the hint has a non-zero high byte, as in real binaries', () => {
    const { bytes, report } = specimen('unsigned');
    const finding = report.findings.find((f) => f.rule_id === 'PE-IMP-002')!;
    const { offset } = rangeForFinding(bytes, report.summary, finding)!;
    bytes.set([0xd7, 0x05], offset - 2);
    expect(rangeForFinding(bytes, report.summary, finding)?.offset).toBe(offset);
  });

  test('two W+X sections with the same name resolve to their own headers', () => {
    const sections = [...HARDENED64.sections, { name: 'UPX', characteristics: WX }, { name: 'UPX', characteristics: WX }];
    const bytes = buildPe({ ...HARDENED64, sections });
    const { summary, findings } = reportOf(audit('a.exe', bytes));
    const [first, second] = findings.map((f) => rangeForFinding(bytes, summary, f)!.offset);
    expect(second! - first!).toBe(40);
  });

  const notepad = 'C:/Windows/System32/notepad.exe';
  test.skipIf(process.platform !== 'win32')('locates fields in a real Windows binary', () => {
    const bytes = new Uint8Array(readFileSync(notepad));
    const { summary, findings } = reportOf(audit(notepad, bytes));
    const field = locateFields(bytes, summary).find((f) => f.part === 22)!;
    expect(word(bytes, field.offset)).toBe(summary.dll_characteristics);
    for (const f of findings.filter((x) => x.rule_id.startsWith('PE-IMP'))) {
      expect(text(bytes, rangeForFinding(bytes, summary, f)!)).toBe(f.evidence.split('!')[1]);
    }
  });
});
