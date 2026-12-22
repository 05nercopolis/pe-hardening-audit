// Builds synthetic PE images (a port of build_synthetic_pe in tests/pe_audit_suite.rs) and finds, in any PE
// file, the bytes behind each header field and finding. The verdict itself always comes from the Rust auditor.
import type { ByteRange, Field, Specimen, SpecimenConfig } from './contract';
import type { Finding, PeSummary } from './engine';

const FILE_ALIGNMENT = 0x200;
const SECTION_ALIGNMENT = 0x1000;
const PE_OFFSET = 0x80;
const R = 0x40000000;
const W = 0x80000000;
const X = 0x20000000;
const GUARD_CF_INSTRUMENTED = 0x100;

const utf8 = (text: string) => new TextEncoder().encode(text);
const alignUp = (value: number, alignment: number) => Math.ceil(value / alignment) * alignment;

const manifestXml = ({ level, ui_access }: NonNullable<SpecimenConfig['manifest']>) =>
  `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="${level}" uiAccess="${ui_access}" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>`;

/** Little-endian buffer that grows to fit whatever is written. */
class Bytes {
  data = new Uint8Array(0);

  get length() {
    return this.data.length;
  }
  put(offset: number, values: ArrayLike<number>) {
    if (offset + values.length > this.length) {
      const grown = new Uint8Array(offset + values.length);
      grown.set(this.data);
      this.data = grown;
    }
    this.data.set(values, offset);
  }
  u16(offset: number, value: number) {
    this.put(offset, [value & 0xff, value >>> 8]);
  }
  u32(offset: number, value: number) {
    this.put(offset, [value & 0xff, (value >>> 8) & 0xff, (value >>> 16) & 0xff, value >>> 24]);
  }
  pad(alignment: number) {
    this.put(alignUp(this.length, alignment), []);
  }
}

type Directory = { rva: number; size: number };

function buildRdata(rva: number, { format, imports, load_config }: SpecimenConfig) {
  const out = new Bytes();
  const dirs: { import?: Directory; loadConfig?: Directory } = {};
  const thunkSize = format === 'pe32' ? 4 : 8;

  if (imports.length > 0) {
    const size = (imports.length + 1) * 20;
    out.put(size, []);
    dirs.import = { rva, size };
    imports.forEach(({ dll, functions }, index) => {
      out.u32(index * 20 + 12, rva + out.length);
      out.put(out.length, utf8(`${dll}\0`));
      const names = functions.map((name) => {
        out.pad(2);
        const entry = rva + out.length;
        out.put(out.length, utf8(`\0\0${name}\0`));
        return entry;
      });
      out.pad(8);
      // The lookup table (descriptor +0) and the address table (+16) start out identical on disk.
      for (const slot of [0, 16]) {
        const table = out.length;
        out.u32(index * 20 + slot, rva + table);
        out.put(table + (names.length + 1) * thunkSize, []);
        names.forEach((entry, i) => out.u32(table + i * thunkSize, entry));
      }
    });
  }

  if (load_config) {
    const { guard_flags, se_handler_count } = load_config;
    out.pad(8);
    const base = out.length;
    const size = (format === 'pe32' ? 72 : 144) + (guard_flags === null ? 0 : format === 'pe32' ? 20 : 4);
    out.put(base + size, []);
    out.u32(base, size);
    if (guard_flags !== null) out.u32(base + (format === 'pe32' ? 88 : 144), guard_flags);
    if (format === 'pe32' && se_handler_count) {
      out.u32(base + 64, 0x00402000);
      out.u32(base + 68, se_handler_count);
    }
    dirs.loadConfig = { rva: rva + base, size };
  }

  if (out.length === 0) out.put(16, []);
  return { payload: out.data, dirs };
}

function buildRsrc(rva: number, xml: string) {
  const out = new Bytes();
  const text = utf8(xml);
  // Type 24 (RT_MANIFEST) -> name 1 -> language 1033 -> data entry at 72 -> XML at 88.
  [
    [0, 24, 0x80000018],
    [24, 1, 0x80000030],
    [48, 1033, 72],
  ].forEach(([directory, id, target]) => {
    out.u16(directory! + 14, 1);
    out.u32(directory! + 16, id!);
    out.u32(directory! + 20, target!);
  });
  out.u32(72, rva + 88);
  out.u32(76, text.length);
  out.put(88, text);
  return out.data;
}

export function buildPe(config: SpecimenConfig): Uint8Array<ArrayBuffer> {
  const pe32 = config.format === 'pe32';
  const needsRdata = config.imports.length > 0 || config.load_config !== null;
  const specs = [...config.sections];
  const ensure = (name: string) => {
    if (!specs.some((s) => s.name === name)) specs.push({ name, characteristics: R });
  };
  if (needsRdata) ensure('.rdata');
  if (config.manifest) ensure('.rsrc');

  const optionalSize = pe32 ? 224 : 240;
  const optional = PE_OFFSET + 24;
  const sectionTable = optional + optionalSize;
  const headerSize = alignUp(sectionTable + specs.length * 40, FILE_ALIGNMENT);

  const out = new Bytes();
  const dirs: Record<number, Directory | undefined> = {};
  let rva = SECTION_ALIGNMENT;
  let raw = headerSize;

  specs.forEach(({ name, characteristics }, index) => {
    let payload: Uint8Array = new Uint8Array(16);
    if (name === '.rdata' && needsRdata) {
      const rdata = buildRdata(rva, config);
      payload = rdata.payload;
      dirs[1] = rdata.dirs.import;
      dirs[10] = rdata.dirs.loadConfig;
    } else if (name === '.rsrc' && config.manifest) {
      payload = buildRsrc(rva, manifestXml(config.manifest));
      dirs[2] = { rva, size: payload.length };
    } else if (name === '.text') {
      payload = Uint8Array.of(0xc3);
    }

    const rawSize = alignUp(payload.length, FILE_ALIGNMENT);
    const header = sectionTable + index * 40;
    out.put(header, utf8(name).slice(0, 8));
    out.u32(header + 8, payload.length);
    out.u32(header + 12, rva);
    out.u32(header + 16, rawSize);
    out.u32(header + 20, raw);
    out.u32(header + 36, characteristics);
    out.put(raw, payload);
    out.pad(FILE_ALIGNMENT);
    rva += alignUp(payload.length, SECTION_ALIGNMENT);
    raw += rawSize;
  });
  out.put(headerSize, []);

  if (config.authenticode) {
    out.put(raw, new Uint8Array(32).fill(0xaa));
    out.u32(raw, 32);
    out.u16(raw + 4, 0x0200);
    out.u16(raw + 6, 0x0002);
    dirs[4] = { rva: raw, size: 32 };
  }

  out.put(0, utf8('MZ'));
  out.u32(0x3c, PE_OFFSET);
  out.put(PE_OFFSET, utf8('PE\0\0'));
  out.u16(PE_OFFSET + 4, pe32 ? 0x014c : 0x8664);
  out.u16(PE_OFFSET + 6, specs.length);
  out.u16(PE_OFFSET + 20, optionalSize);
  out.u16(PE_OFFSET + 22, 0x0002 | (pe32 ? 0x0100 : 0x0020) | (config.is_dll ? 0x2000 : 0));

  out.u16(optional, pe32 ? 0x010b : 0x020b);
  out.u32(optional + 16, SECTION_ALIGNMENT);
  out.u32(optional + 20, SECTION_ALIGNMENT);
  if (pe32) {
    out.u32(optional + 24, SECTION_ALIGNMENT * 2);
    out.u32(optional + 28, 0x00400000);
  } else {
    out.u32(optional + 24, 0x40000000);
    out.u32(optional + 28, 1);
  }
  out.u32(optional + 32, SECTION_ALIGNMENT);
  out.u32(optional + 36, FILE_ALIGNMENT);
  out.u16(optional + 40, 6);
  out.u16(optional + 48, 6);
  out.u32(optional + 56, rva);
  out.u32(optional + 60, headerSize);
  out.u16(optional + 68, 3);
  out.u16(optional + 70, config.dll_characteristics);

  const directories = optional + (pe32 ? 96 : 112);
  out.u32(directories - 4, 16);
  for (const [index, dir] of Object.entries(dirs)) {
    if (!dir) continue;
    out.u32(directories + Number(index) * 8, dir.rva);
    out.u32(directories + Number(index) * 8 + 4, dir.size);
  }
  return out.data;
}

const BASE_SECTIONS = [
  { name: '.text', characteristics: R + X },
  { name: '.rdata', characteristics: R },
  { name: '.data', characteristics: R + W },
];

export const HARDENED64: SpecimenConfig = {
  format: 'pe32_plus',
  is_dll: false,
  dll_characteristics: 0x4160,
  sections: BASE_SECTIONS,
  imports: [{ dll: 'kernel32.dll', functions: ['GetCurrentProcessId'] }],
  load_config: { guard_flags: GUARD_CF_INSTRUMENTED, se_handler_count: null },
  manifest: { level: 'asInvoker', ui_access: false },
  authenticode: true,
};

export const HARDENED32: SpecimenConfig = {
  ...HARDENED64,
  format: 'pe32',
  dll_characteristics: 0x4140,
  load_config: { guard_flags: GUARD_CF_INSTRUMENTED, se_handler_count: 4 },
};

export const SPECIMENS: Specimen[] = [
  {
    id: 'risky',
    file: 'risky.exe',
    label: 'Process injector',
    config: {
      ...HARDENED64,
      dll_characteristics: 0x4120,
      sections: [...BASE_SECTIONS, { name: '.rwx', characteristics: W + X }],
      imports: [
        { dll: 'kernel32.dll', functions: ['VirtualAllocEx', 'WriteProcessMemory'] },
        { dll: 'shell32.dll', functions: ['ShellExecuteW'] },
      ],
    },
  },
  { id: 'hardened64', file: 'hardened.exe', label: 'Hardened 64-bit app', config: HARDENED64 },
  {
    id: 'lowentropy',
    file: 'lowentropy.exe',
    label: '64-bit app without high-entropy ASLR',
    config: { ...HARDENED64, dll_characteristics: 0x4140 },
  },
  {
    id: 'legacy32',
    file: 'legacy32.exe',
    label: 'Legacy 32-bit app',
    config: { ...HARDENED32, dll_characteristics: 0x0040, load_config: { guard_flags: null, se_handler_count: 0 } },
  },
  {
    id: 'installer',
    file: 'setup.exe',
    label: 'Elevated installer',
    config: { ...HARDENED64, manifest: { level: 'requireAdministrator', ui_access: true } },
  },
  {
    id: 'unsigned',
    file: 'plugin-host.exe',
    label: 'Unsigned plugin host',
    config: { ...HARDENED64, imports: [{ dll: 'kernel32.dll', functions: ['LoadLibraryW'] }], authenticode: false },
  },
];

export const RULE_SPECIMEN: Record<string, string> = {
  'PE-MIT-001': 'risky',
  'PE-MIT-002': 'lowentropy',
  'PE-MIT-003': 'legacy32',
  'PE-MIT-004': 'legacy32',
  'PE-MIT-005': 'legacy32',
  'PE-SEC-001': 'risky',
  'PE-SIG-001': 'unsigned',
  'PE-MAN-001': 'installer',
  'PE-MAN-002': 'installer',
  'PE-IMP-001': 'risky',
  'PE-IMP-002': 'unsigned',
};

/** Runs `read`, turning an out-of-bounds DataView access into `null`. */
function bounded<T>(read: () => T): T | null {
  try {
    return read();
  } catch (error) {
    if (error instanceof RangeError) return null;
    throw error;
  }
}

function layout(bytes: Uint8Array) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const pe = view.getUint32(0x3c, true);
  const optional = pe + 24;
  const optionalSize = view.getUint16(pe + 20, true);
  const pe32 = view.getUint16(optional, true) === 0x010b;
  const directories = optional + (pe32 ? 96 : 112);
  const directoryCount = Math.min(
    view.getUint32(directories - 4, true),
    16,
    Math.floor((optional + optionalSize - directories) / 8),
  );
  const directory = (index: number) => (index < directoryCount ? directories + index * 8 : null);
  return { view, pe, optional, pe32, directory, sectionTable: optional + optionalSize };
}

/** Same lookup as rva_to_offset in src/pe_parser.rs. */
function rvaToOffset({ sections }: PeSummary, rva: number): number | null {
  for (const s of sections) {
    const delta = rva - s.virtual_address;
    if (delta >= 0 && delta < s.raw_size) return s.raw_offset + delta;
  }
  return null;
}

export function DLLCHAR_OFFSET(bytes: Uint8Array): number | null {
  return bounded(() => {
    const { view, optional } = layout(bytes);
    view.getUint16(optional + 70, true);
    return optional + 70;
  });
}

function manifestRange(bytes: Uint8Array, summary: PeSummary): ByteRange | null {
  if (!summary.manifest.present) return null;
  return bounded(() => {
    const { view, directory } = layout(bytes);
    const entry = directory(2);
    const root = entry === null ? null : rvaToOffset(summary, view.getUint32(entry, true));
    if (root === null) return null;

    // Follows the auditor's path: type 24, then its first subdirectory, then that directory's first leaf.
    const follow = (dir: number, accept: (id: number, isDir: boolean) => boolean) => {
      const count = Math.min(view.getUint16(dir + 12, true) + view.getUint16(dir + 14, true), 512);
      for (let i = 0; i < count; i++) {
        const target = view.getUint32(dir + 20 + i * 8, true);
        const isDir = target >= 0x80000000;
        if (accept(view.getUint32(dir + 16 + i * 8, true), isDir)) return root + (target % 0x80000000);
      }
      return null;
    };
    const names = follow(root, (id, isDir) => id === 24 && isDir);
    const languages = names === null ? null : follow(names, (_id, isDir) => isDir);
    const leaf = languages === null ? null : follow(languages, (_id, isDir) => !isDir);
    if (leaf === null) return null;
    const offset = rvaToOffset(summary, view.getUint32(leaf, true));
    return offset === null ? null : { offset, length: view.getUint32(leaf + 4, true) };
  });
}

export function locateFields(bytes: Uint8Array, summary: PeSummary): Field[] {
  const fields: Field[] = [];
  const add = (part: number, label: string, offset: number | null, length: number) => {
    if (offset !== null && length > 0 && offset + length <= bytes.length) fields.push({ part, label, offset, length });
  };

  bounded(() => {
    const { view, pe, optional, pe32, directory, sectionTable } = layout(bytes);
    add(10, 'DOS header magic', 0, 2);
    add(12, 'e_lfanew', 0x3c, 4);
    add(14, 'PE signature', pe, 4);
    add(16, 'Machine', pe + 4, 2);
    add(18, 'Optional header magic', optional, 2);
    add(20, 'Subsystem', optional + 68, 2);
    add(22, 'DllCharacteristics', optional + 70, 2);
    add(24, 'Import directory entry', directory(1), 8);
    add(26, 'Resource directory entry', directory(2), 8);
    add(28, 'Security directory entry', directory(4), 8);
    add(30, 'Load Config directory entry', directory(10), 8);
    summary.sections.forEach((s, i) => add(40 + i * 2, `${s.name} header`, sectionTable + i * 40, 40));

    const manifest = manifestRange(bytes, summary);
    if (manifest) add(36, 'Manifest XML', manifest.offset, manifest.length);
    const security = directory(4);
    if (summary.has_authenticode && security !== null) {
      add(38, 'Certificate table', view.getUint32(security, true), summary.authenticode_size);
    }
    const loadConfig = directory(10);
    const base = loadConfig === null ? null : rvaToOffset(summary, view.getUint32(loadConfig, true));
    if (summary.load_config && base !== null) {
      if (summary.load_config.guard_flags !== null) add(32, 'GuardFlags', base + (pe32 ? 88 : 144), 4);
      if (summary.load_config.se_handler_count !== null) add(34, 'SEHandlerCount', base + 68, 4);
    }
  });
  return fields.sort((a, b) => a.offset - b.offset);
}

/** Finds `name="value"` on the first live requestedExecutionLevel tag. Latin-1 keeps string index equal to byte index. */
function manifestAttribute(bytes: Uint8Array, summary: PeSummary, name: string): ByteRange | null {
  const range = manifestRange(bytes, summary);
  if (!range) return null;
  const xml = Array.from(bytes.subarray(range.offset, range.offset + range.length), (b) => String.fromCharCode(b))
    .join('')
    .replace(/<!--[\s\S]*?(?:-->|$)/g, (comment) => ' '.repeat(comment.length));
  const tag = /<(?:[^\s<>/:]+:)*requestedExecutionLevel(?=[\s/>])(?:"[^"]*"|'[^']*'|[^>"'])*>/i.exec(xml);
  for (const attribute of tag?.[0].matchAll(/([^\s=/>"']+)\s*=\s*(?:"[^"]*"|'[^']*')/g) ?? []) {
    if (attribute[1]!.toLowerCase() === name) {
      return { offset: range.offset + tag!.index + attribute.index, length: attribute[0].length };
    }
  }
  return null;
}

function importRange(bytes: Uint8Array, summary: PeSummary, evidence: string): ByteRange | null {
  return bounded(() => {
    const { view, pe32, directory } = layout(bytes);
    const matches = (offset: number, text: string) => {
      const want = utf8(text);
      // The auditor caps names at 256 bytes, so only a shorter name must be NUL-terminated.
      return want.every((b, i) => bytes[offset + i] === b) && (want.length >= 256 || !bytes[offset + want.length]);
    };
    const split = evidence.lastIndexOf('!');
    const dll = evidence.slice(0, split);
    const name = evidence.slice(split + 1);
    const entry = directory(1);
    const table = entry === null ? null : rvaToOffset(summary, view.getUint32(entry, true));
    if (table === null) return null;

    for (let d = table; d < table + 512 * 20; d += 20) {
      const nameRva = view.getUint32(d + 12, true);
      const thunkRva = view.getUint32(d, true) || view.getUint32(d + 16, true);
      if (!nameRva && !thunkRva) break;
      const dllOffset = rvaToOffset(summary, nameRva);
      const thunks = rvaToOffset(summary, thunkRva);
      if (dllOffset === null || thunks === null || !matches(dllOffset, dll)) continue;
      const step = pe32 ? 4 : 8;
      for (let t = thunks; t < thunks + 4096 * step; t += step) {
        const rva = view.getUint32(t, true);
        const high = pe32 ? 0 : view.getUint32(t + 4, true);
        if (!rva && !high) break;
        const hint = high ? null : rvaToOffset(summary, rva);
        if (hint !== null && matches(hint + 2, name)) return { offset: hint + 2, length: utf8(name).length };
      }
    }
    return null;
  });
}

/** The bytes that prove `finding`, or `null` when they cannot be pinned down exactly. */
export function rangeForFinding(bytes: Uint8Array, summary: PeSummary, finding: Finding): ByteRange | null {
  const fields = locateFields(bytes, summary);
  const part = (...parts: number[]) => {
    const field = parts.map((p) => fields.find((f) => f.part === p)).find(Boolean);
    return field ? { offset: field.offset, length: field.length } : null;
  };
  switch (finding.rule_id) {
    case 'PE-MIT-001':
    case 'PE-MIT-002':
    case 'PE-MIT-003':
      return part(22);
    case 'PE-MIT-004':
      return part(finding.location.startsWith('directory:') ? 32 : 22);
    case 'PE-MIT-005':
      return part(34, 30);
    case 'PE-SEC-001': {
      const index = summary.sections.findIndex(
        (s) =>
          finding.location === `section:${s.name}` &&
          finding.evidence.includes(` virtual_address=0x${s.virtual_address.toString(16).padStart(8, '0')} `),
      );
      const header = index < 0 ? null : part(40 + index * 2);
      return header && { offset: header.offset + 36, length: 4 };
    }
    case 'PE-SIG-001':
      return part(28);
    case 'PE-MAN-001':
      return manifestAttribute(bytes, summary, 'level');
    case 'PE-MAN-002':
      return manifestAttribute(bytes, summary, 'uiaccess');
    case 'PE-IMP-001':
    case 'PE-IMP-002':
      return importRange(bytes, summary, finding.evidence);
    default:
      return null;
  }
}
