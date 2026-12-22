//! Static `PE` hardening rules covering exploit mitigations, `W+X` sections,
//! Authenticode presence, embedded `RT_MANIFEST` elevation settings, and
//! high-risk `Win32` import surfaces.

use std::path::Path;

use crate::{
    AuditReport, Finding, IMAGE_GUARD_CF_INSTRUMENTED, PeError, PeFormat, PeSummary, Severity,
};

/// High-risk process-injection and dynamic-execution `Win32` APIs (`PE-IMP-001`).
const HIGH_RISK_IMPORTS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "ShellExecuteExA",
    "ShellExecuteExW",
];

/// Dynamic `DLL` loading `Win32` APIs (`PE-IMP-002`).
const DYNAMIC_LOAD_IMPORTS: &[&str] = &[
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
];

struct Auditor<'a> {
    target: &'a str,
    findings: Vec<Finding>,
}

impl<'a> Auditor<'a> {
    fn new(target: &'a str) -> Self {
        Self {
            target,
            findings: Vec::new(),
        }
    }

    fn push(
        &mut self,
        rule_id: &str,
        severity: Severity,
        location: impl Into<String>,
        message: impl Into<String>,
        evidence: impl Into<String>,
    ) {
        self.findings.push(Finding {
            rule_id: rule_id.to_owned(),
            severity,
            target: self.target.to_owned(),
            location: location.into(),
            message: message.into(),
            evidence: evidence.into(),
        });
    }
}

/// Audits a parsed [`PeSummary`] against all binary-hardening rules.
#[must_use]
pub fn audit_pe_summary(target: &str, summary: PeSummary) -> AuditReport {
    let mut auditor = Auditor::new(target);
    check_mitigations(&mut auditor, &summary);
    check_sections(&mut auditor, &summary);
    check_authenticode(&mut auditor, &summary);
    check_manifest(&mut auditor, &summary);
    check_imports(&mut auditor, &summary);

    let findings = auditor.findings;
    let passed = !findings
        .iter()
        .any(|finding| finding.severity.is_blocking());
    AuditReport {
        target: target.to_owned(),
        passed,
        summary,
        findings,
    }
}

/// Parses raw `PE32`/`PE32+` bytes and runs the full hardening audit.
///
/// # Errors
///
/// Returns a [`PeError`] if `bytes` cannot be parsed as a valid `PE32` or `PE32+` image.
pub fn audit_pe_bytes(target: &str, bytes: &[u8]) -> Result<AuditReport, PeError> {
    let summary = crate::pe_parser::parse_pe(bytes)?;
    Ok(audit_pe_summary(target, summary))
}

/// Reads a `PE` file from disk, parses it, and runs the full hardening audit.
///
/// # Errors
///
/// Returns [`PeError::Io`] if the file cannot be read, or a parsing [`PeError`] variant
/// if the file is not a valid `PE32` or `PE32+` image.
pub fn audit_pe_file(path: &Path) -> Result<AuditReport, PeError> {
    let bytes = std::fs::read(path)?;
    let target = path.display().to_string();
    audit_pe_bytes(&target, &bytes)
}

fn check_mitigations(auditor: &mut Auditor<'_>, summary: &PeSummary) {
    if !summary.mitigations.dynamic_base {
        auditor.push(
            "PE-MIT-001",
            Severity::Critical,
            "header:optional.DllCharacteristics",
            "ASLR (IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) is disabled; image base randomization is absent.",
            format!("dll_characteristics=0x{:04x}", summary.dll_characteristics),
        );
    }

    if summary.format == PeFormat::Pe32Plus && !summary.mitigations.high_entropy_va {
        auditor.push(
            "PE-MIT-002",
            Severity::High,
            "header:optional.DllCharacteristics",
            "64-bit high-entropy ASLR (IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) is disabled on PE32+ binary.",
            format!(
                "format=pe32_plus dll_characteristics=0x{:04x}",
                summary.dll_characteristics
            ),
        );
    }

    if !summary.mitigations.nx_compat {
        auditor.push(
            "PE-MIT-003",
            Severity::Critical,
            "header:optional.DllCharacteristics",
            "DEP/NX (IMAGE_DLLCHARACTERISTICS_NX_COMPAT) is disabled; non-executable memory protection is absent.",
            format!("dll_characteristics=0x{:04x}", summary.dll_characteristics),
        );
    }

    check_cfg_and_safeseh(auditor, summary);
}

fn check_cfg_and_safeseh(auditor: &mut Auditor<'_>, summary: &PeSummary) {
    if !summary.mitigations.guard_cf {
        auditor.push(
            "PE-MIT-004",
            Severity::High,
            "header:optional.DllCharacteristics",
            "Control Flow Guard (IMAGE_DLLCHARACTERISTICS_GUARD_CF) is disabled.",
            format!("dll_characteristics=0x{:04x}", summary.dll_characteristics),
        );
    } else if let Some(guard_flags) = summary
        .load_config
        .as_ref()
        .and_then(|lc| lc.guard_flags)
        .filter(|&gf| (gf & IMAGE_GUARD_CF_INSTRUMENTED) == 0)
    {
        auditor.push(
            "PE-MIT-004",
            Severity::High,
            "directory:load_config.GuardFlags",
            "Control Flow Guard is flagged in DllCharacteristics, but Load Config GuardFlags lacks IMAGE_GUARD_CF_INSTRUMENTED.",
            format!(
                "dll_characteristics=0x{:04x} guard_flags=0x{guard_flags:08x}",
                summary.dll_characteristics
            ),
        );
    }

    let se_handler_count = summary
        .load_config
        .as_ref()
        .and_then(|lc| lc.se_handler_count)
        .unwrap_or(0);
    if summary.format == PeFormat::Pe32 && !summary.mitigations.no_seh && se_handler_count == 0 {
        auditor.push(
            "PE-MIT-005",
            Severity::High,
            "directory:load_config.SEHandlerCount",
            "32-bit PE32 binary neither sets IMAGE_DLLCHARACTERISTICS_NO_SEH nor provides a SafeSEH handler table.",
            format!(
                "format=pe32 no_seh=false se_handler_count={se_handler_count} dll_characteristics=0x{:04x}",
                summary.dll_characteristics
            ),
        );
    }
}

fn check_sections(auditor: &mut Auditor<'_>, summary: &PeSummary) {
    for sec in &summary.sections {
        if sec.is_wx() {
            auditor.push(
                "PE-SEC-001",
                Severity::Critical,
                format!("section:{}", sec.name),
                format!(
                    "Section `{}` is simultaneously writable and executable (W+X).",
                    sec.name
                ),
                format!(
                    "name={} characteristics=0x{:08x} virtual_address=0x{:08x} raw_size={}",
                    sec.name, sec.characteristics, sec.virtual_address, sec.raw_size
                ),
            );
        }
    }
}

fn check_authenticode(auditor: &mut Auditor<'_>, summary: &PeSummary) {
    if !summary.has_authenticode {
        auditor.push(
            "PE-SIG-001",
            Severity::Medium,
            "directory:security",
            "PE binary lacks an Authenticode security directory.",
            format!(
                "has_authenticode=false authenticode_size={}",
                summary.authenticode_size
            ),
        );
    }
}

fn check_manifest(auditor: &mut Auditor<'_>, summary: &PeSummary) {
    if let Some(level) = summary.manifest.requested_execution_level.as_deref() {
        let normalized = level.trim();
        if normalized.eq_ignore_ascii_case("requireadministrator")
            || normalized.eq_ignore_ascii_case("highestavailable")
        {
            auditor.push(
                "PE-MAN-001",
                Severity::High,
                "resource:RT_MANIFEST.requestedExecutionLevel",
                format!(
                    "Embedded manifest requests elevated privileges via requestedExecutionLevel=\"{normalized}\"."
                ),
                format!("requested_execution_level={normalized}"),
            );
        }
    }

    if summary.manifest.ui_access == Some(true) {
        auditor.push(
            "PE-MAN-002",
            Severity::Critical,
            "resource:RT_MANIFEST.uiAccess",
            "Embedded manifest enables uiAccess=\"true\", permitting User Interface Privilege Isolation (UIPI) bypass.",
            "ui_access=true",
        );
    }
}

fn check_imports(auditor: &mut Auditor<'_>, summary: &PeSummary) {
    for module in &summary.imports {
        for func in &module.functions {
            if HIGH_RISK_IMPORTS
                .iter()
                .any(|api| func.eq_ignore_ascii_case(api))
            {
                auditor.push(
                    "PE-IMP-001",
                    Severity::High,
                    format!("import:{}!{func}", module.dll),
                    format!(
                        "Imports high-risk process-injection or dynamic-execution Win32 API `{func}` from `{}`.",
                        module.dll
                    ),
                    format!("{}!{func}", module.dll),
                );
            } else if DYNAMIC_LOAD_IMPORTS
                .iter()
                .any(|api| func.eq_ignore_ascii_case(api))
            {
                auditor.push(
                    "PE-IMP-002",
                    Severity::Medium,
                    format!("import:{}!{func}", module.dll),
                    format!(
                        "Imports dynamic DLL loading Win32 API `{func}` from `{}`.",
                        module.dll
                    ),
                    format!("{}!{func}", module.dll),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DLLCHAR_DYNAMIC_BASE, DLLCHAR_GUARD_CF, DLLCHAR_HIGH_ENTROPY_VA, DLLCHAR_NO_SEH,
        DLLCHAR_NX_COMPAT, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
        ImportModule, LoadConfigSummary, ManifestAudit, MitigationFlags, SectionInfo,
    };

    fn hardened_pe64() -> PeSummary {
        let bits =
            DLLCHAR_DYNAMIC_BASE | DLLCHAR_HIGH_ENTROPY_VA | DLLCHAR_NX_COMPAT | DLLCHAR_GUARD_CF;
        PeSummary {
            format: PeFormat::Pe32Plus,
            machine: 0x8664,
            is_dll: false,
            subsystem: 3,
            dll_characteristics: bits,
            mitigations: MitigationFlags::from_dll_characteristics(bits),
            has_authenticode: true,
            authenticode_size: 4096,
            sections: vec![SectionInfo {
                name: ".text".to_owned(),
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_offset: 0x400,
                raw_size: 0x200,
                characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
            }],
            imports: vec![ImportModule {
                dll: "KERNEL32.dll".to_owned(),
                functions: vec!["ExitProcess".to_owned()],
            }],
            load_config: Some(LoadConfigSummary {
                size: 0x100,
                guard_flags: Some(IMAGE_GUARD_CF_INSTRUMENTED),
                se_handler_count: None,
            }),
            manifest: ManifestAudit {
                present: true,
                requested_execution_level: Some("asInvoker".to_owned()),
                ui_access: Some(false),
                dpi_aware: Some("true/pm".to_owned()),
                long_path_aware: true,
                raw_xml: None,
            },
        }
    }

    #[test]
    fn hardened_pe64_passes_with_zero_findings() {
        let report = audit_pe_summary("hardened.exe", hardened_pe64());
        assert!(report.passed);
        assert_eq!(report.findings, Vec::new());
    }

    #[test]
    fn medium_only_findings_do_not_block() {
        let mut summary = hardened_pe64();
        summary.has_authenticode = false;
        summary.authenticode_size = 0;
        summary.imports.push(ImportModule {
            dll: "KERNEL32.dll".to_owned(),
            functions: vec!["loadlibraryw".to_owned()],
        });

        let report = audit_pe_summary("unsigned.exe", summary);
        assert!(report.passed);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["PE-SIG-001", "PE-IMP-002"]);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.severity == Severity::Medium)
        );
    }

    #[test]
    fn detects_all_mitigation_and_cfg_uninstrumented_rules() {
        let mut summary = hardened_pe64();
        summary.dll_characteristics = 0;
        summary.mitigations = MitigationFlags::from_dll_characteristics(0);
        let report = audit_pe_summary("weak64.exe", summary);
        assert!(!report.passed);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["PE-MIT-001", "PE-MIT-002", "PE-MIT-003", "PE-MIT-004"]
        );

        let mut cfg_uninstrumented = hardened_pe64();
        cfg_uninstrumented.load_config = Some(LoadConfigSummary {
            size: 0x100,
            guard_flags: Some(0),
            se_handler_count: None,
        });
        let cfg_report = audit_pe_summary("cfg-uninst.exe", cfg_uninstrumented);
        assert!(!cfg_report.passed);
        assert_eq!(cfg_report.findings.len(), 1);
        assert_eq!(cfg_report.findings[0].rule_id, "PE-MIT-004");
        assert_eq!(cfg_report.findings[0].severity, Severity::High);
    }

    #[test]
    fn detects_pe32_safeseh_rule() {
        let mut pe32 = hardened_pe64();
        let bits = DLLCHAR_DYNAMIC_BASE | DLLCHAR_NX_COMPAT | DLLCHAR_GUARD_CF;
        pe32.format = PeFormat::Pe32;
        pe32.dll_characteristics = bits;
        pe32.mitigations = MitigationFlags::from_dll_characteristics(bits);
        pe32.load_config = Some(LoadConfigSummary {
            size: 0x60,
            guard_flags: Some(IMAGE_GUARD_CF_INSTRUMENTED),
            se_handler_count: Some(0),
        });

        let report = audit_pe_summary("legacy32.exe", pe32.clone());
        assert!(!report.passed);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule_id, "PE-MIT-005");

        let mut with_no_seh = pe32.clone();
        with_no_seh.dll_characteristics |= DLLCHAR_NO_SEH;
        with_no_seh.mitigations =
            MitigationFlags::from_dll_characteristics(with_no_seh.dll_characteristics);
        assert!(audit_pe_summary("noseh32.exe", with_no_seh).passed);

        let mut with_handlers = pe32;
        with_handlers.load_config = Some(LoadConfigSummary {
            size: 0x60,
            guard_flags: Some(IMAGE_GUARD_CF_INSTRUMENTED),
            se_handler_count: Some(4),
        });
        assert!(audit_pe_summary("safeseh32.exe", with_handlers).passed);
    }

    #[test]
    fn detects_wx_sections_manifest_and_high_risk_imports() {
        let mut summary = hardened_pe64();
        summary.sections.push(SectionInfo {
            name: ".rwx".to_owned(),
            virtual_address: 0x2000,
            virtual_size: 0x100,
            raw_offset: 0x600,
            raw_size: 0x100,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE,
        });
        summary.manifest.requested_execution_level = Some("requireAdministrator".to_owned());
        summary.manifest.ui_access = Some(true);
        summary.imports.push(ImportModule {
            dll: "KERNEL32.dll".to_owned(),
            functions: vec![
                "virtualallocex".to_owned(),
                "WriteProcessMemory".to_owned(),
                "ShellExecuteExW".to_owned(),
            ],
        });

        let report = audit_pe_summary("risky.exe", summary);
        assert!(!report.passed);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PE-SEC-001" && f.location == "section:.rwx")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PE-MAN-001" && f.severity == Severity::High)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule_id == "PE-MAN-002" && f.severity == Severity::Critical)
        );
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.rule_id == "PE-IMP-001")
                .count(),
            3
        );
    }
}
