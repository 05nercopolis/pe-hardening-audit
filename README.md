# pe-hardening-audit

[![CI](https://github.com/05nercopolis/pe-hardening-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/05nercopolis/pe-hardening-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Zero-unsafe static Windows `PE32` / `PE32+` binary-hardening, embedded manifest, Authenticode presence, and Win32 import-surface auditor with `SARIF` 2.1.0 output.

Built for CI release gates and supply-chain verification on both Windows and Linux runners without native Windows SDK dependencies or binary execution.

## Architecture

`pe-hardening-audit` is implemented in pure safe Rust (`edition = "2024"`, `unsafe_code = "deny"`, `clippy::all = "deny"`) with only `serde`, `serde_json`, and `thiserror` as runtime dependencies.

| Stage | Module | Responsibility |
|---|---|---|
| 1. Binary Parsing | `pe_parser` | Bounds-checked `PE32`/`PE32+` DOS, COFF, Optional Header, section table, Import Directory (`#1`), Resource Directory (`#2` `RT_MANIFEST`), Security/Authenticode Directory (`#4`), and Load Config Directory (`#10`) parser |
| 2. Manifest Extraction | `manifest` | Parses embedded `RT_MANIFEST` XML for `requestedExecutionLevel`, `uiAccess`, DPI awareness, and `longPathAware` |
| 3. Hardening Policy | `audit` | Evaluates exploit mitigations (`ASLR`, `HEASLR`, `DEP`, `CFG`, `SafeSEH`), `W+X` sections, Authenticode directory presence, manifest privilege risks, and Win32 import surface |
| 4. CI Reporting | `sarif` | Serializes findings into `SARIF` 2.1.0 (`runs[].tool.driver.rules` + `results`) for GitHub Code Scanning and automated release gates |

## Rule Catalog

Findings at `high` or `critical` severity are **blocking** (`passed == false`, CLI exit code `1`). Findings at `medium`, `low`, or `info` severity are **advisory** (`passed == true` when no blocking findings are present).

| Rule ID | Severity | Gate | Check Description |
|---|---|---|---|
| `PE-MIT-001` | `critical` | Blocking | Missing `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (`0x0040`, ASLR) |
| `PE-MIT-002` | `high` | Blocking | Missing `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA` (`0x0020`, 64-bit High-Entropy ASLR on `PE32+`) |
| `PE-MIT-003` | `critical` | Blocking | Missing `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (`0x0100`, DEP / Data Execution Prevention) |
| `PE-MIT-004` | `high` | Blocking | Missing Control Flow Guard (`GUARD_CF` `0x4000` or `IMAGE_GUARD_CF_INSTRUMENTED` `0x0100` in `IMAGE_LOAD_CONFIG_DIRECTORY::GuardFlags`) |
| `PE-MIT-005` | `high` | Blocking | Missing `SafeSEH` on 32-bit `PE32` images (`NO_SEH` unset and `SEHandlerCount == 0` or Load Config absent) |
| `PE-SEC-001` | `critical` | Blocking | Section marked both writable and executable (`IMAGE_SCN_MEM_WRITE \| IMAGE_SCN_MEM_EXECUTE`) |
| `PE-SIG-001` | `medium` | Advisory | Authenticode Security Directory (Data Directory `#4`) missing or empty |
| `PE-MAN-001` | `high` | Blocking | Embedded manifest requests elevated privilege (`requireAdministrator` or `highestAvailable`) |
| `PE-MAN-002` | `critical` | Blocking | Embedded manifest sets `uiAccess="true"` (UIPI bypass) |
| `PE-IMP-001` | `high` | Blocking | High-risk process-injection or shell-execution Win32 API imports (e.g., `VirtualAllocEx`, `WriteProcessMemory`, `ShellExecuteW`) |
| `PE-IMP-002` | `medium` | Advisory | Dynamic library loading imports (`LoadLibraryA`/`W`, `LoadLibraryExA`/`W`) with DLL search-order hijacking surface |

## CLI Quick Start

```bash
# Build the release binary
cargo build --release

# Audit a PE executable or DLL and emit structured JSON
# Exit codes: 0 = pass, 1 = blocking findings, 2 = invalid PE / I/O error
pe-hardening-audit scan path/to/app.exe

# Emit SARIF 2.1.0 for GitHub Code Scanning / CI artifacts
pe-hardening-audit scan path/to/app.exe --format sarif > results.sarif

# Inspect parsed PE headers, mitigations, sections, imports, load config, and manifest
pe-hardening-audit inspect path/to/app.exe
```

## Rust Library Usage

```rust
use std::path::Path;
use pe_hardening_audit::{audit_pe_file, report_to_sarif};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let report = audit_pe_file(Path::new("target/release/app.exe"))?;

    if !report.passed {
        for finding in &report.findings {
            eprintln!(
                "[{}] {:?} ({}): {}",
                finding.rule_id, finding.severity, finding.location, finding.message
            );
        }
    }

    let sarif = report_to_sarif(&report);
    println!("{}", serde_json::to_string_pretty(&sarif)?);
    Ok(())
}
```

## Verification

Run the same formatting, strict lint, property-testing, integration, and CLI smoke checks enforced by CI:

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo test --locked --doc
```

## Security & Licensing

- Security policy, coordinated vulnerability disclosure, and STRIDE threat model: [SECURITY.md](SECURITY.md)
- Licensed under the MIT License: [LICENSE](LICENSE)
