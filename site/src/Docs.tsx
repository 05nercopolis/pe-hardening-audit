import { useState } from 'react';
import readme from '../../README.md?raw';
import securityMd from '../../SECURITY.md?raw';
import './docs.css';
import { commands, exitCodes, fence, section, table } from './markdown';

const REPO = 'https://github.com/05nercopolis/pe-hardening-audit';

const plain = (cell: string) => cell.replace(/[`*]/g, '');

const RULES = table(readme, 'Rule Catalog').map(([id, severity, gate, text]) => ({
  id: plain(id!),
  severity: plain(severity!),
  gate: gate!,
  text: text!,
}));
const FAMILIES = [
  ['Mitigations', 'PE-MIT'],
  ['Sections', 'PE-SEC'],
  ['Signature', 'PE-SIG'],
  ['Manifest', 'PE-MAN'],
  ['Imports', 'PE-IMP'],
] as const;

const CLI = fence(readme, 'bash');
const COMMANDS = commands(CLI);
const EXIT_CODES = exitCodes(CLI);
const RUST = fence(readme, 'rust');

const STRIDE = table(securityMd, 'Threat Model (STRIDE Summary)').map(([threat, risk, control, caller]) => ({
  threat: plain(threat!),
  risk: risk!,
  control: control!,
  caller: caller!,
}));
const CVD = section(securityMd, 'Coordinated Vulnerability Disclosure (CVD)').split('\n');
const REPORT_STEPS = CVD.filter((line) => /^\d+\. /.test(line)).map((line) => line.replace(/^\d+\. /, ''));
const TARGETS = section(securityMd, 'Response Targets')
  .split('\n')
  .filter((line) => line.startsWith('- '))
  .map((line) => plain(line.slice(2)).split(/:\s+/) as [string, string]);

/** Renders the `code` and **bold** spans found in the source markdown. */
function Inline({ text }: { text: string }) {
  return text
    .split(/(`[^`]+`|\*\*[^*]+\*\*)/)
    .map((part, i) =>
      part.startsWith('`') ? (
        <code key={i}>{part.slice(1, -1)}</code>
      ) : part.startsWith('**') ? (
        <strong key={i}>{part.slice(2, -2)}</strong>
      ) : (
        part
      ),
    );
}

/** Drafting hatch: crossed for critical, single for high, blank for anything advisory. */
function SeverityMark({ severity }: { severity: string }) {
  return (
    <svg className="doc-hatch" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
      <rect x="0.75" y="0.75" width="14.5" height="14.5" />
      {(severity === 'critical' || severity === 'high') && <path d="M1 8 8 1M1 15 15 1M8 15 15 8" />}
      {severity === 'critical' && <path d="M8 1 15 8M1 1 15 15M1 8 8 15" />}
    </svg>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState('copied');
    } catch {
      setState('failed');
    }
    setTimeout(() => setState('idle'), 3000);
  };
  return (
    <span className="doc-copy">
      <button type="button" className="btn" onClick={copy} aria-label={`Copy ${label}`}>
        Copy
      </button>
      <span role="status">
        {state === 'copied' && 'Copied'}
        {state === 'failed' && 'Copy was blocked. Select the text instead.'}
      </span>
    </span>
  );
}

function Code({ text, label }: { text: string; label: string }) {
  return (
    <pre className="doc-code" tabIndex={0} role="region" aria-label={label}>
      <code>{text}</code>
    </pre>
  );
}

export function Rules({ onTry }: { onTry: (ruleId: string) => void }) {
  return (
    <section id="rules" className="wrap doc-section" aria-labelledby="doc-rules-title">
      <h2 id="doc-rules-title">{RULES.length} rules, one release gate</h2>
      <p className="doc-lead">Blocking findings fail the gate, and advisory findings are reported without failing it.</p>

      {FAMILIES.map(([family, prefix]) => (
        <div className="doc-family" key={prefix}>
          <h3>{family}</h3>
          <ul>
            {RULES.filter((rule) => rule.id.startsWith(prefix)).map((rule) => (
              <li key={rule.id} className="doc-rule">
                <h4 className="mono">{rule.id}</h4>
                <p className="doc-severity" data-gate={rule.gate}>
                  <SeverityMark severity={rule.severity} />
                  <span>
                    {rule.severity}, {rule.gate.toLowerCase()}
                  </span>
                </p>
                <p className="doc-rule-text">
                  <Inline text={rule.text} />
                </p>
                <button
                  type="button"
                  className="btn"
                  aria-label={`Show in a binary: ${rule.id}`}
                  onClick={() => onTry(rule.id)}
                >
                  Show in a binary
                </button>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  );
}

export function CiGate() {
  return (
    <section id="ci" className="wrap doc-section" aria-labelledby="doc-ci-title">
      <h2 id="doc-ci-title">Gate releases on the exit code</h2>
      <p className="doc-lead">Run the scan in CI and let a non-zero code stop the release.</p>

      <div className="doc-ci">
        <dl className="doc-exits">
          {EXIT_CODES.map(([code, meaning]) => (
            <div key={code}>
              <dt>
                <span className="visually-hidden">Exit code </span>
                {code}
              </dt>
              <dd>{meaning}</dd>
            </div>
          ))}
        </dl>

        <ol className="doc-commands">
          {COMMANDS.map(({ caption, command }) => (
            <li key={command}>
              <h3>{caption}</h3>
              <Code text={command} label={`Command: ${caption}`} />
              <CopyButton text={command} label={`command: ${command}`} />
            </li>
          ))}
        </ol>
      </div>

      <div className="doc-rust">
        <h3>Use it as a Rust library</h3>
        <CopyButton text={RUST} label="Rust example" />
        <Code text={RUST} label="Rust library example" />
      </div>
    </section>
  );
}

export function ThreatModel() {
  return (
    <section id="threat-model" className="wrap doc-section" aria-labelledby="doc-threat-title">
      <h2 id="doc-threat-title">Threat model</h2>
      <p className="doc-lead">Six STRIDE threats, and the control that answers each one.</p>

      <div className="doc-stride">
        {STRIDE.map(({ threat, risk, control }) => (
          <article key={threat}>
            <span className="doc-initial" aria-hidden="true">
              {threat[0]}
            </span>
            <h3>{threat}</h3>
            <dl>
              <dt>Risk</dt>
              <dd>
                <Inline text={risk} />
              </dd>
              <dt>Control</dt>
              <dd>
                <Inline text={control} />
              </dd>
            </dl>
          </article>
        ))}
      </div>

      <div className="doc-split">
        <div>
          <h3 className="doc-subhead">What it does not do for you</h3>
          <p>The audit is static and read-only. These jobs stay with you.</p>
          <ul className="doc-yours">
            {STRIDE.map(({ threat, caller }) => (
              <li key={threat}>
                <Inline text={caller} />
              </li>
            ))}
          </ul>
        </div>

        <div className="doc-report">
          <h3 className="doc-subhead">Report a vulnerability</h3>
          <p>
            <Inline text={CVD[0]!} />
          </p>
          <ol>
            {REPORT_STEPS.map((step) => (
              <li key={step}>
                <Inline text={step} />
              </li>
            ))}
          </ol>
          <a className="btn btn-solid doc-report-link" href={`${REPO}/security/advisories/new`}>
            Open a private report
          </a>
          <dl>
            {TARGETS.map(([stage, target]) => (
              <div key={stage}>
                <dt>{stage}</dt>
                <dd>{target}</dd>
              </div>
            ))}
          </dl>
        </div>
      </div>
    </section>
  );
}

export function Footer() {
  return (
    <footer className="doc-footer">
      <div className="wrap">
        <p className="doc-footer-name">pe-hardening-audit</p>
        <ul>
          <li>
            <a href={REPO}>GitHub</a>
          </li>
          <li>
            <a href={`${REPO}/blob/main/SECURITY.md`}>SECURITY.md</a>
          </li>
          <li>
            <a href={`${REPO}/blob/main/LICENSE`}>MIT licence</a>
          </li>
        </ul>
      </div>
    </footer>
  );
}
