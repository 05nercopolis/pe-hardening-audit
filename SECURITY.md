# Security Policy

## Defensive Scope

`pe-hardening-audit` is a purely defensive, static, read-only Windows `PE32`/`PE32+` binary-hardening auditor written in safe Rust (`unsafe_code = "deny"`). It never executes target binaries and contains no exploit payloads, packers, or evasion code.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

To report a parser panic, integer overflow/DoS on malformed `PE` bytes, missed exploit-mitigation flag, or manifest parsing bypass:

1. Submit a private report via **Security -> Advisories -> Report a vulnerability** on `05nercopolis/pe-hardening-audit`.
2. Include the minimal reproducing `PE` byte sequence (hex/base64 or test snippet), expected finding, and observed output.

### Response Targets

- **Acknowledgement:** within 48 hours.
- **Triage:** within 7 calendar days.
- **Patch & regression test:** target within 30 calendar days.

## Threat Model (STRIDE Summary)

| Threat | Binary Release Risk | `pe-hardening-audit` Control | Caller Responsibility |
|---|---|---|---|
| **Spoofing** | Unsigned binaries or misleading privilege manifests | `PE-SIG-001` Authenticode directory check + `PE-MAN-001`/`PE-MAN-002` manifest checks | Verify Authenticode certificate chains with `WinVerifyTrust` / `signtool` at release time |
| **Tampering** | Linker flag regressions dropping `ASLR`/`DEP`/`CFG` or introducing `W+X` sections | `PE-MIT-001..005` + `PE-SEC-001` enforced as blocking CI findings | Run `pe-hardening-audit` on every shipped `.exe`/`.dll` in release CI |
| **Repudiation** | Silent build-system drift across releases | Deterministic JSON and `SARIF` 2.1.0 output | Archive `SARIF` artifacts alongside release checksums |
| **Information Disclosure** | Static audit only; never executes untrusted binaries | Read-only parsing in safe Rust | Enforce host file-size limits when scanning untrusted artifacts |
| **Denial of Service** | Malformed `PE` headers, cyclic resource trees, or huge section counts | Strict bounds checks, depth-capped resource tree traversal, `proptest` fuzzing on arbitrary bytes | Cap input binary size before loading into memory |
| **Elevation of Privilege** | Unexpected `requireAdministrator`, `uiAccess="true"` UIPI bypass, or high-risk process-injection / DLL-hijack imports | `PE-MAN-001`, `PE-MAN-002`, `PE-IMP-001`, `PE-IMP-002` | Ship desktop binaries as `asInvoker` with `uiAccess="false"` and `/DEPENDENTLOADFLAG:0x800` |
