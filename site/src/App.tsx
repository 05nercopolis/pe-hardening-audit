import { useEffect, useState } from 'react';
import wasmUrl from '../wasm/target/wasm32-unknown-unknown/release/pe_hardening_audit_wasm.wasm?url';
import { CiGate, Footer, Rules, ThreatModel } from './Docs';
import { type Auditor, createAuditor } from './engine';
import { Workbench } from './Workbench';
import './workbench.css';

const REPO = 'https://github.com/05nercopolis/pe-hardening-audit';

let auditorPromise: Promise<Auditor> | null = null;

function loadAuditor(): Promise<Auditor> {
  if (!auditorPromise) {
    auditorPromise = fetch(wasmUrl)
      .then((response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.arrayBuffer();
      })
      .then((bytes) => createAuditor(bytes))
      .catch((error: unknown) => {
        auditorPromise = null;
        throw error;
      });
  }
  return auditorPromise;
}

export function App() {
  // Wrapped in an object because React would call a bare function passed to the setter.
  const [engine, setEngine] = useState<{ audit: Auditor } | { error: string } | null>(null);
  const [demo, setDemo] = useState<{ ruleId: string; nonce: number } | null>(null);

  useEffect(() => {
    let active = true;
    loadAuditor().then(
      (audit) => {
        if (active) setEngine({ audit });
      },
      (error: unknown) => {
        if (active) setEngine({ error: String(error) });
      },
    );
    return () => {
      active = false;
    };
  }, []);

  const showRule = (ruleId: string) => {
    setDemo({ ruleId, nonce: (demo?.nonce ?? 0) + 1 });
    const top = document.getElementById('workbench');
    top?.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    top?.focus({ preventScroll: true });
  };

  return (
    <>
      <a className="skip" href="#workbench">
        Skip to the workbench
      </a>
      <header className="top">
        <div className="wrap top-in">
          <a className="brand" href="#workbench">
            pe-hardening-audit
          </a>
          <nav aria-label="Page">
            <a href="#rules">Rules</a>
            <a href="#ci">CI</a>
            <a href="#threat-model">Threat model</a>
            <a href={REPO}>GitHub</a>
          </nav>
        </div>
      </header>
      <main>
        <section id="workbench" className="wrap bench" tabIndex={-1} aria-labelledby="title">
          {engine && 'audit' in engine ? (
            <Workbench key={demo?.nonce ?? 0} audit={engine.audit} ruleId={demo?.ruleId ?? null} />
          ) : (
            <div className="bench-wait">
              <h1 id="title">Check a Windows binary before you ship it</h1>
              <p role="status">
                {engine ? `The auditor could not load (${engine.error}). Reload the page to try again.` : 'Loading the auditor.'}
              </p>
            </div>
          )}
        </section>
        <Rules onTry={showRule} />
        <CiGate />
        <ThreatModel />
      </main>
      <Footer />
    </>
  );
}
