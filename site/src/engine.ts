// Loads the real pe-hardening-audit crate, compiled to WebAssembly by site/wasm. Field names match serde output.

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type PeFormat = 'pe32' | 'pe32_plus';

export interface Finding {
  rule_id: string;
  severity: Severity;
  target: string;
  location: string;
  message: string;
  evidence: string;
}
export interface SectionInfo {
  name: string;
  virtual_address: number;
  virtual_size: number;
  raw_offset: number;
  raw_size: number;
  characteristics: number;
}
export interface PeSummary {
  format: PeFormat;
  machine: number;
  is_dll: boolean;
  subsystem: number;
  dll_characteristics: number;
  mitigations: Record<
    | 'dynamic_base'
    | 'high_entropy_va'
    | 'nx_compat'
    | 'guard_cf'
    | 'force_integrity'
    | 'no_seh'
    | 'appcontainer'
    | 'terminal_server_aware',
    boolean
  >;
  has_authenticode: boolean;
  authenticode_size: number;
  sections: SectionInfo[];
  imports: { dll: string; functions: string[] }[];
  load_config: { size: number; guard_flags: number | null; se_handler_count: number | null } | null;
  manifest: {
    present: boolean;
    requested_execution_level: string | null;
    ui_access: boolean | null;
    dpi_aware: string | null;
    long_path_aware: boolean;
    raw_xml: string | null;
  };
}
export interface AuditReport {
  target: string;
  passed: boolean;
  summary: PeSummary;
  findings: Finding[];
}

/** `json` and `sarif` are the exact text `pe-hardening-audit scan` prints for the same bytes. */
export type ScanResult =
  | { ok: true; report: AuditReport; json: string; sarif: string; exitCode: 0 | 1 }
  | { ok: false; error: string; exitCode: 2 };

export type Auditor = (target: string, bytes: Uint8Array) => ScanResult;

interface Exports {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  scan(ptr: number, len: number, nameLen: number): bigint;
}

export async function createAuditor(module: ArrayBuffer | Uint8Array<ArrayBuffer>): Promise<Auditor> {
  const { instance } = await WebAssembly.instantiate(module);
  const wasm = instance.exports as unknown as Exports;

  return (target, bytes) => {
    const name = new TextEncoder().encode(target);
    const len = name.length + bytes.length;
    const ptr = wasm.alloc(len) >>> 0;
    const input = new Uint8Array(wasm.memory.buffer, ptr, len);
    input.set(name);
    input.set(bytes, name.length);

    const packed = BigInt.asUintN(64, wasm.scan(ptr, len, name.length));
    const outPtr = Number(packed >> 32n);
    const outLen = Number(packed & 0xffffffffn);
    const text = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, outPtr, outLen));
    wasm.dealloc(outPtr, outLen);

    const out = JSON.parse(text) as { error: string } | { json: string; sarif: string };
    if ('error' in out) return { ok: false, error: out.error, exitCode: 2 };
    const report = JSON.parse(out.json) as AuditReport;
    return { ok: true, report, ...out, exitCode: report.passed ? 0 : 1 };
  };
}
