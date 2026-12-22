//! Zero-unsafe static Windows `PE32`/`PE32+` binary hardening, manifest, Authenticode, and
//! Win32 import-surface auditor with `SARIF` 2.1.0 output.
//!
//! Runs identically on Windows and Linux CI runners with zero native dependencies:
//! 1. [`pe_parser`]: Bounds-checked `PE32`/`PE32+` header, section, import, load-config,
//!    Authenticode directory, and `RT_MANIFEST` resource parser.
//! 2. [`manifest`]: Embedded application manifest extractor (`requestedExecutionLevel`,
//!    `uiAccess`, DPI awareness, `longPathAware`).
//! 3. [`audit`]: Exploit-mitigation (`ASLR`, `HEASLR`, `DEP`, `CFG`, `SafeSEH`), `W+X` section,
//!    privilege-elevation manifest, Authenticode presence, and high-risk Win32 import checks.
//! 4. [`sarif`]: `SARIF` 2.1.0 report formatter for CI release gates and GitHub Code Scanning.

pub mod audit;
pub mod manifest;
pub mod pe_parser;
pub mod sarif;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use audit::{audit_pe_bytes, audit_pe_file, audit_pe_summary};
pub use manifest::parse_manifest_xml;
pub use pe_parser::parse_pe;
pub use sarif::report_to_sarif;

/// `IMAGE_SCN_MEM_EXECUTE` section characteristic bit.
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_MEM_READ` section characteristic bit.
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
/// `IMAGE_SCN_MEM_WRITE` section characteristic bit.
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA` bit (`0x0020`).
pub const DLLCHAR_HIGH_ENTROPY_VA: u16 = 0x0020;
/// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` bit (`0x0040`).
pub const DLLCHAR_DYNAMIC_BASE: u16 = 0x0040;
/// `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` bit (`0x0080`).
pub const DLLCHAR_FORCE_INTEGRITY: u16 = 0x0080;
/// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` bit (`0x0100`).
pub const DLLCHAR_NX_COMPAT: u16 = 0x0100;
/// `IMAGE_DLLCHARACTERISTICS_NO_SEH` bit (`0x0400`).
pub const DLLCHAR_NO_SEH: u16 = 0x0400;
/// `IMAGE_DLLCHARACTERISTICS_APPCONTAINER` bit (`0x1000`).
pub const DLLCHAR_APPCONTAINER: u16 = 0x1000;
/// `IMAGE_DLLCHARACTERISTICS_GUARD_CF` bit (`0x4000`).
pub const DLLCHAR_GUARD_CF: u16 = 0x4000;
/// `IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE` bit (`0x8000`).
pub const DLLCHAR_TERMINAL_SERVER_AWARE: u16 = 0x8000;

/// `IMAGE_GUARD_CF_INSTRUMENTED` bit inside `IMAGE_LOAD_CONFIG_DIRECTORY::GuardFlags`.
pub const IMAGE_GUARD_CF_INSTRUMENTED: u32 = 0x0000_0100;

/// Severity levels ordered `Info < Low < Medium < High < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Maps severity to a `SARIF` 2.1.0 level string (`note`, `warning`, or `error`).
    #[must_use]
    pub const fn as_sarif_level(self) -> &'static str {
        match self {
            Self::Info | Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    /// Returns `true` when this severity fails a CI release gate (`High` or `Critical`).
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

/// A single structured binary-hardening finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub target: String,
    pub location: String,
    pub message: String,
    pub evidence: String,
}

/// Parsed `PE` optional header format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeFormat {
    Pe32,
    Pe32Plus,
}

/// Parsed `PE` section header metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

impl SectionInfo {
    #[must_use]
    pub const fn is_readable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_READ) != 0
    }

    #[must_use]
    pub const fn is_writable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_WRITE) != 0
    }

    #[must_use]
    pub const fn is_executable(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0
    }

    #[must_use]
    pub const fn is_wx(&self) -> bool {
        self.is_writable() && self.is_executable()
    }
}

/// Imported functions grouped by `DLL` name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportModule {
    pub dll: String,
    pub functions: Vec<String>,
}

/// Relevant hardening fields from `IMAGE_LOAD_CONFIG_DIRECTORY`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LoadConfigSummary {
    pub size: u32,
    pub guard_flags: Option<u32>,
    pub se_handler_count: Option<u32>,
}

/// Decoded `DllCharacteristics` exploit-mitigation bitfield.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MitigationFlags {
    pub dynamic_base: bool,
    pub high_entropy_va: bool,
    pub nx_compat: bool,
    pub guard_cf: bool,
    pub force_integrity: bool,
    pub no_seh: bool,
    pub appcontainer: bool,
    pub terminal_server_aware: bool,
}

impl MitigationFlags {
    /// Decodes a raw `DllCharacteristics` word into typed flags.
    #[must_use]
    pub const fn from_dll_characteristics(bits: u16) -> Self {
        Self {
            dynamic_base: (bits & DLLCHAR_DYNAMIC_BASE) != 0,
            high_entropy_va: (bits & DLLCHAR_HIGH_ENTROPY_VA) != 0,
            nx_compat: (bits & DLLCHAR_NX_COMPAT) != 0,
            guard_cf: (bits & DLLCHAR_GUARD_CF) != 0,
            force_integrity: (bits & DLLCHAR_FORCE_INTEGRITY) != 0,
            no_seh: (bits & DLLCHAR_NO_SEH) != 0,
            appcontainer: (bits & DLLCHAR_APPCONTAINER) != 0,
            terminal_server_aware: (bits & DLLCHAR_TERMINAL_SERVER_AWARE) != 0,
        }
    }
}

/// Parsed fields from an embedded Windows `RT_MANIFEST` XML resource.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ManifestAudit {
    pub present: bool,
    pub requested_execution_level: Option<String>,
    pub ui_access: Option<bool>,
    pub dpi_aware: Option<String>,
    pub long_path_aware: bool,
    pub raw_xml: Option<String>,
}

/// Complete parsed structural summary of a `PE32`/`PE32+` image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeSummary {
    pub format: PeFormat,
    pub machine: u16,
    pub is_dll: bool,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub mitigations: MitigationFlags,
    pub has_authenticode: bool,
    pub authenticode_size: u32,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportModule>,
    pub load_config: Option<LoadConfigSummary>,
    pub manifest: ManifestAudit,
}

/// Full hardening audit report for a `PE` binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub target: String,
    pub passed: bool,
    pub summary: PeSummary,
    pub findings: Vec<Finding>,
}

/// Errors returned while parsing or loading a `PE` binary.
#[derive(Debug, Error)]
pub enum PeError {
    #[error("invalid PE header magic: {0}")]
    InvalidMagic(&'static str),
    #[error("truncated PE structure at {0}")]
    Truncated(&'static str),
    #[error("out-of-bounds offset or size in {0}")]
    InvalidOffset(&'static str),
    #[error("unsupported PE optional header magic `0x{0:04x}`")]
    UnsupportedFormat(u16),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
