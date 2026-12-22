import { type DragEvent, type KeyboardEvent, useMemo, useState } from 'react';
import type { ByteRange, SpecimenConfig } from './contract';
import type { Auditor, PeFormat, ScanResult } from './engine';
import { HexSheet, hex } from './HexSheet';
import { Plate } from './Plate';
import { DLLCHAR_OFFSET, RULE_SPECIMEN, SPECIMENS, buildPe, locateFields, rangeForFinding } from './specimen';

// The auditor copies the file into WebAssembly memory, so refuse sizes that could exhaust the tab.
const MAX_FILE_BYTES = 256 * 1024 * 1024;

const FLAGS = [
  [0x0040, 'DYNAMIC_BASE'],
  [0x0020, 'HIGH_ENTROPY_VA'],
  [0x0100, 'NX_COMPAT'],
  [0x4000, 'GUARD_CF'],
  [0x0400, 'NO_SEH'],
  [0x0080, 'FORCE_INTEGRITY'],
  [0x1000, 'APPCONTAINER'],
  [0x8000, 'TERMINAL_SERVER_AWARE'],
] as const;

const IMPORTS = [
  ['kernel32.dll', 'VirtualAllocEx'],
  ['kernel32.dll', 'WriteProcessMemory'],
  ['shell32.dll', 'ShellExecuteW'],
  ['kernel32.dll', 'LoadLibraryW'],
] as const;

const INSTRUMENTED = 0x100;
const READ_WRITE_EXECUTE = 0xe0000000;
const isWx = (s: { characteristics: number }) => (s.characteristics & 0xa0000000) >>> 0 === 0xa0000000;

type Source =
  | { kind: 'sample'; id: string; file: string; config: SpecimenConfig }
  | { kind: 'file'; file: string; bytes: Uint8Array };

const sample = (id: string): Source => {
  const found = SPECIMENS.find((s) => s.id === id) ?? SPECIMENS[0]!;
  return { kind: 'sample', id: found.id, file: found.file, config: found.config };
};
const bytesOf = (source: Source) => (source.kind === 'sample' ? buildPe(source.config) : source.bytes);

function patchFlags(bytes: Uint8Array, value: number) {
  const offset = DLLCHAR_OFFSET(bytes);
  if (offset === null) return bytes;
  const copy = bytes.slice();
  new DataView(copy.buffer).setUint16(offset, value, true);
  return copy;
}

export function Workbench({ audit, ruleId }: { audit: Auditor; ruleId: string | null }) {
  const [source, setSource] = useState<Source>(() => sample((ruleId && RULE_SPECIMEN[ruleId]) || SPECIMENS[0]!.id));
  const [notice, setNotice] = useState('');
  const [dragging, setDragging] = useState(false);
  const [picked, setPicked] = useState<ByteRange | null>(() => {
    if (!ruleId) return null;
    const bytes = bytesOf(source);
    const scan = audit(source.file, bytes);
    if (!scan.ok) return null;
    const index = scan.report.findings.findIndex((f) => f.rule_id === ruleId);
    const finding = scan.report.findings[index];
    const where = finding && rangeForFinding(bytes, scan.report.summary, finding);
    return where ? { ...where, finding: index } : null;
  });

  const bytes = useMemo(() => bytesOf(source), [source]);
  const result = useMemo<ScanResult>(() => {
    try {
      return audit(source.file, bytes);
    } catch {
      return { ok: false, error: 'the auditor ran out of memory on this file', exitCode: 2 };
    }
  }, [audit, source.file, bytes]);

  const summary = result.ok ? result.report.summary : null;
  const fields = useMemo(() => (summary ? locateFields(bytes, summary) : []), [bytes, summary]);
  // With nothing picked, rest on the flags word so every toggle visibly changes a byte.
  const range = useMemo(() => {
    if (picked) return picked;
    const flags = fields.find((f) => f.part === 22);
    return flags ? { offset: flags.offset, length: flags.length } : null;
  }, [picked, fields]);

  const load = (next: Source) => {
    setSource(next);
    setPicked(null);
    setNotice('');
  };
  const edit = (change: Partial<SpecimenConfig>) => {
    if (source.kind === 'sample') load({ ...source, config: { ...source.config, ...change } });
  };
  const openFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setNotice(`${file.name} is larger than 256 MB. Use the command-line tool for files this size.`);
      return;
    }
    try {
      load({ kind: 'file', file: file.name, bytes: new Uint8Array(await file.arrayBuffer()) });
    } catch {
      setNotice(`${file.name} could not be read. It may have moved or be open in another program.`);
    }
  };
  const setFlag = (mask: number) => {
    if (!summary) return;
    const next = summary.dll_characteristics ^ mask;
    if (source.kind === 'sample') edit({ dll_characteristics: next });
    else load({ ...source, bytes: patchFlags(source.bytes, next) });
  };

  const drop = {
    onDragOver: (event: DragEvent) => {
      event.preventDefault();
      setDragging(true);
    },
    onDragLeave: (event: DragEvent) => {
      if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false);
    },
    onDrop: (event: DragEvent) => {
      event.preventDefault();
      setDragging(false);
      void openFile(event.dataTransfer.files[0]);
    },
  };

  return (
    <div className={dragging ? 'bench-in dragging' : 'bench-in'} {...drop}>
      <div className="bench-head">
        <div>
          <h1 id="title">Check a Windows binary before you ship it</h1>
          <p>This runs the real Rust auditor in your browser. Files you open stay on this device.</p>
        </div>
        <div className="bench-open">
          <label className="btn btn-solid file">
            Open an .exe or .dll
            <input
              type="file"
              className="visually-hidden"
              accept=".exe,.dll,.sys,.ocx,.scr,.cpl,.efi"
              onChange={(event) => {
                void openFile(event.target.files?.[0]);
                event.target.value = '';
              }}
            />
          </label>
          <label className="pick">
            <span>Sample</span>
            <select value={source.kind === 'sample' ? source.id : ''} onChange={(event) => load(sample(event.target.value))}>
              {source.kind === 'file' && <option value="">None, using your file</option>}
              {SPECIMENS.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>
        </div>
      </div>
      {notice && (
        <p className="bench-notice" role="alert">
          {notice}
        </p>
      )}

      {summary && (
        <Plate fileLength={bytes.length} summary={summary} fields={fields} selected={range} onSelect={setPicked} />
      )}

      <div className="bench-grid">
        <Verdict result={result} file={source.file} bytes={bytes} range={range} onSelect={setPicked} />
        <HexSheet bytes={bytes} fields={fields} range={range} onSelect={setPicked} />
        {summary && (
          <div className="set">
            <fieldset>
              <legend>
                DllCharacteristics <span className="mono">0x{hex(summary.dll_characteristics, 4)}</span>
              </legend>
              <div className="flags word">
                {FLAGS.map(([mask, name]) => (
                  <Check
                    key={name}
                    mono
                    label={name}
                    checked={(summary.dll_characteristics & mask) !== 0}
                    onChange={() => setFlag(mask)}
                  />
                ))}
              </div>
            </fieldset>
            {source.kind === 'sample' ? (
              <SampleControls config={source.config} edit={edit} />
            ) : (
              <p className="set-note">
                Flip a flag to see what the gate would say. This changes a copy in memory, never your file.
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function Check({
  label,
  checked,
  onChange,
  mono,
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  mono?: boolean;
}) {
  return (
    <label className={mono ? 'check mono' : 'check'}>
      <input type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

function SampleControls({ config, edit }: { config: SpecimenConfig; edit: (change: Partial<SpecimenConfig>) => void }) {
  const loadConfig = config.load_config ?? { guard_flags: null, se_handler_count: null };
  const manifest = config.manifest ?? { level: 'asInvoker' as const, ui_access: false };
  const imported = (name: string) => config.imports.some((m) => m.functions.includes(name));

  const toggleImport = (dll: string, name: string, on: boolean) => {
    const rest = config.imports
      .map((m) => ({ ...m, functions: m.functions.filter((f) => f !== name) }))
      .filter((m) => m.functions.length > 0);
    const home = rest.find((m) => m.dll === dll);
    if (on && home) home.functions = [...home.functions, name];
    else if (on) rest.push({ dll, functions: [name] });
    edit({ imports: rest });
  };

  return (
    <>
      <fieldset>
        <legend>Build</legend>
        <div className="flags">
          <label className="pick">
            <span>Format</span>
            <select
              value={config.format}
              onChange={(event) => {
                const format = event.target.value as PeFormat;
                edit({ format, load_config: { ...loadConfig, se_handler_count: format === 'pe32' ? 4 : null } });
              }}
            >
              <option value="pe32_plus">PE32+ (64-bit)</option>
              <option value="pe32">PE32 (32-bit)</option>
            </select>
          </label>
          <label className="pick">
            <span>Execution level</span>
            <select
              value={manifest.level}
              onChange={(event) =>
                edit({ manifest: { ...manifest, level: event.target.value as typeof manifest.level } })
              }
            >
              <option>asInvoker</option>
              <option>highestAvailable</option>
              <option>requireAdministrator</option>
            </select>
          </label>
          <Check
            label="CFG instrumented"
            checked={((loadConfig.guard_flags ?? 0) & INSTRUMENTED) !== 0}
            onChange={(on) => edit({ load_config: { ...loadConfig, guard_flags: on ? INSTRUMENTED : 0 } })}
          />
          {config.format === 'pe32' && (
            <Check
              label="SafeSEH handler table"
              checked={(loadConfig.se_handler_count ?? 0) > 0}
              onChange={(on) => edit({ load_config: { ...loadConfig, se_handler_count: on ? 4 : 0 } })}
            />
          )}
          <Check
            label="W+X section"
            checked={config.sections.some(isWx)}
            onChange={(on) =>
              edit({
                sections: on
                  ? [...config.sections, { name: '.rwx', characteristics: READ_WRITE_EXECUTE }]
                  : config.sections.filter((s) => !isWx(s)),
              })
            }
          />
          <Check label="Signature" checked={config.authenticode} onChange={(authenticode) => edit({ authenticode })} />
          <Check
            label="uiAccess"
            checked={manifest.ui_access}
            onChange={(ui_access) => edit({ manifest: { ...manifest, ui_access } })}
          />
        </div>
      </fieldset>
      <fieldset>
        <legend>Imports</legend>
        <div className="flags">
          {IMPORTS.map(([dll, name]) => (
            <Check
              key={name}
              mono
              label={name}
              checked={imported(name)}
              onChange={(on) => toggleImport(dll, name, on)}
            />
          ))}
        </div>
      </fieldset>
    </>
  );
}

const TABS = ['Findings', 'JSON', 'SARIF'] as const;

function Verdict({
  result,
  file,
  bytes,
  range,
  onSelect,
}: {
  result: ScanResult;
  file: string;
  bytes: Uint8Array;
  range: ByteRange | null;
  onSelect: (range: ByteRange) => void;
}) {
  const [tab, setTab] = useState<(typeof TABS)[number]>('Findings');
  const [copied, setCopied] = useState('');
  const word = !result.ok ? 'Not audited' : result.report.passed ? 'Passed' : 'Blocked';
  const tone = !result.ok ? 'error' : result.report.passed ? 'pass' : 'block';
  const text = result.ok ? (tab === 'SARIF' ? result.sarif : result.json) : '';

  const onTabKey = (event: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const next = TABS[(TABS.indexOf(tab) + step + TABS.length) % TABS.length]!;
    setTab(next);
    document.getElementById(`tab-${next}`)?.focus();
  };
  const copy = () =>
    navigator.clipboard.writeText(text).then(
      () => setCopied('Copied'),
      () => setCopied('Copy was blocked. Select the text instead.'),
    );
  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `${file}.${tab === 'SARIF' ? 'sarif' : 'json'}`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="verdict">
      <div className={`stamp ${tone}`} role="status">
        <strong>{word}</strong>
        <span>
          <span className="mono stamp-file">{file}</span> exit code {result.exitCode}
        </span>
      </div>
      {!result.ok ? (
        <p className="verdict-empty">
          <code>error: {result.error}</code>
        </p>
      ) : (
        <>
          <div className="tabs" role="tablist" aria-label="Report format" onKeyDown={onTabKey}>
            {TABS.map((name) => (
              <button
                key={name}
                id={`tab-${name}`}
                role="tab"
                aria-selected={tab === name}
                aria-controls="report"
                tabIndex={tab === name ? 0 : -1}
                onClick={() => {
                  setTab(name);
                  setCopied('');
                }}
              >
                {name === 'Findings' ? `Findings (${result.report.findings.length})` : name}
              </button>
            ))}
          </div>
          <div id="report" role="tabpanel" aria-labelledby={`tab-${tab}`} className="report">
            {tab !== 'Findings' ? (
              <>
                <div className="report-tools">
                  <button className="btn" onClick={copy}>
                    Copy
                  </button>
                  <button className="btn" onClick={download}>
                    Download
                  </button>
                  <span role="status">{copied}</span>
                </div>
                <pre tabIndex={0} aria-label={`${tab} report`}>
                  {text}
                </pre>
              </>
            ) : result.report.findings.length === 0 ? (
              <p className="verdict-empty">No findings. Clear a flag or add an import to see the gate respond.</p>
            ) : (
              <ul className="finds">
                {result.report.findings.map((finding, index) => {
                  const where = rangeForFinding(bytes, result.report.summary, finding);
                  const body = (
                    <>
                      <span className="find-id">
                        <span className="mono">{finding.rule_id}</span>
                        <span className={`sev ${finding.severity}`}>{finding.severity}</span>
                      </span>
                      <span className="find-text">{finding.message.replaceAll('`', '').replaceAll('_', '_\u200b')}</span>
                      <span className="mono find-proof">{finding.evidence}</span>
                    </>
                  );
                  return (
                    <li key={index}>
                      {where ? (
                        <button aria-pressed={range?.finding === index} onClick={() => onSelect({ ...where, finding: index })}>
                          {body}
                        </button>
                      ) : (
                        <div>{body}</div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </>
      )}
    </div>
  );
}
