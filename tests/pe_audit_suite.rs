use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use pe_hardening_audit::{
    AuditReport, DLLCHAR_DYNAMIC_BASE, DLLCHAR_GUARD_CF, DLLCHAR_HIGH_ENTROPY_VA, DLLCHAR_NO_SEH,
    DLLCHAR_NX_COMPAT, IMAGE_GUARD_CF_INSTRUMENTED, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE, PeFormat, PeSummary, Severity, audit_pe_bytes, parse_pe, report_to_sarif,
};
use proptest::prelude::*;
use serde_json::Value;
use tempfile::tempdir;

const FILE_ALIGNMENT: u32 = 0x0200;
const SECTION_ALIGNMENT: u32 = 0x1000;
const PE_HEADER_OFFSET: usize = 0x80;
const COFF_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
const IMAGE_FILE_32BIT_MACHINE: u16 = 0x0100;
const IMAGE_FILE_DLL: u16 = 0x2000;

const HARDENED_PE64_DLLCHARS: u16 =
    DLLCHAR_DYNAMIC_BASE | DLLCHAR_HIGH_ENTROPY_VA | DLLCHAR_NX_COMPAT | DLLCHAR_GUARD_CF;
const HARDENED_PE32_DLLCHARS: u16 = DLLCHAR_DYNAMIC_BASE | DLLCHAR_NX_COMPAT | DLLCHAR_GUARD_CF;

const HARDENED_MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>"#;

struct SyntheticPeConfig {
    format: PeFormat,
    is_dll: bool,
    dll_characteristics: u16,
    sections: Vec<(&'static str, u32)>,
    imports: Vec<(&'static str, Vec<&'static str>)>,
    load_config: Option<(Option<u32>, Option<u32>)>,
    manifest_xml: Option<&'static str>,
    authenticode_blob: bool,
}

struct BuiltSection {
    name: &'static str,
    characteristics: u32,
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
    payload: Vec<u8>,
}

type DirEntry = (u32, u32);

struct RdataBuild {
    payload: Vec<u8>,
    import_dir: Option<DirEntry>,
    load_config_dir: Option<DirEntry>,
}

#[derive(Default)]
struct DirectoryTable {
    import: Option<DirEntry>,
    resource: Option<DirEntry>,
    security: Option<DirEntry>,
    load_config: Option<DirEntry>,
}

fn align_up(value: u32, alignment: u32) -> u32 {
    let rem = value % alignment;
    if rem == 0 {
        value
    } else {
        value + (alignment - rem)
    }
}

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).expect("synthetic PE offset fits in u32")
}

fn to_u16(value: usize) -> u16 {
    u16::try_from(value).expect("synthetic PE field fits in u16")
}

fn write_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn pad_to_align(buf: &mut Vec<u8>, alignment: usize) {
    let rem = buf.len() % alignment;
    if rem != 0 {
        buf.resize(buf.len() + (alignment - rem), 0);
    }
}

fn build_rdata_payload(
    rdata_rva: u32,
    format: PeFormat,
    imports: &[(&'static str, Vec<&'static str>)],
    load_config: Option<(Option<u32>, Option<u32>)>,
) -> RdataBuild {
    let mut data = Vec::new();
    let import_dir = if imports.is_empty() {
        None
    } else {
        Some(append_import_table(&mut data, rdata_rva, format, imports))
    };

    let load_config_dir = load_config.map(|(guard_flags, se_handler_count)| {
        append_load_config(&mut data, rdata_rva, format, guard_flags, se_handler_count)
    });

    if data.is_empty() {
        data.resize(16, 0);
    }
    RdataBuild {
        payload: data,
        import_dir,
        load_config_dir,
    }
}

fn append_import_table(
    data: &mut Vec<u8>,
    rdata_rva: u32,
    format: PeFormat,
    imports: &[(&'static str, Vec<&'static str>)],
) -> (u32, u32) {
    let table_start = data.len();
    let desc_bytes = (imports.len() + 1) * 20;
    data.resize(table_start + desc_bytes, 0);

    for (idx, (dll_name, functions)) in imports.iter().enumerate() {
        let name_rva = rdata_rva + to_u32(data.len());
        data.extend_from_slice(dll_name.as_bytes());
        data.push(0);

        let mut hint_name_rvas = Vec::with_capacity(functions.len());
        for func in functions {
            pad_to_align(data, 2);
            let entry_rva = rdata_rva + to_u32(data.len());
            data.extend_from_slice(&0u16.to_le_bytes());
            data.extend_from_slice(func.as_bytes());
            data.push(0);
            hint_name_rvas.push(entry_rva);
        }

        pad_to_align(data, 8);
        let lookup_table_rva = rdata_rva + to_u32(data.len());
        append_thunks(data, format, &hint_name_rvas);
        let address_table_rva = rdata_rva + to_u32(data.len());
        append_thunks(data, format, &hint_name_rvas);

        let desc_off = table_start + idx * 20;
        write_u32(data, desc_off, lookup_table_rva);
        write_u32(data, desc_off + 12, name_rva);
        write_u32(data, desc_off + 16, address_table_rva);
    }

    (rdata_rva + to_u32(table_start), to_u32(desc_bytes))
}

fn append_thunks(data: &mut Vec<u8>, format: PeFormat, rvas: &[u32]) {
    match format {
        PeFormat::Pe32 => {
            for &rva in rvas {
                data.extend_from_slice(&rva.to_le_bytes());
            }
            data.extend_from_slice(&0u32.to_le_bytes());
        }
        PeFormat::Pe32Plus => {
            for &rva in rvas {
                data.extend_from_slice(&u64::from(rva).to_le_bytes());
            }
            data.extend_from_slice(&0u64.to_le_bytes());
        }
    }
}

fn append_load_config(
    data: &mut Vec<u8>,
    rdata_rva: u32,
    format: PeFormat,
    guard_flags: Option<u32>,
    se_handler_count: Option<u32>,
) -> (u32, u32) {
    pad_to_align(data, 8);
    let base = data.len();

    let size: usize = match format {
        PeFormat::Pe32Plus => {
            if guard_flags.is_some() {
                148
            } else {
                144
            }
        }
        PeFormat::Pe32 => {
            if guard_flags.is_some() {
                92
            } else {
                72
            }
        }
    };

    data.resize(base + size, 0);
    write_u32(data, base, to_u32(size));

    match format {
        PeFormat::Pe32Plus => {
            if let Some(flags) = guard_flags {
                write_u32(data, base + 144, flags);
            }
        }
        PeFormat::Pe32 => {
            if let Some(count) = se_handler_count {
                if count > 0 {
                    write_u32(data, base + 64, 0x0040_2000);
                }
                write_u32(data, base + 68, count);
            }
            if let Some(flags) = guard_flags {
                write_u32(data, base + 88, flags);
            }
        }
    }

    (rdata_rva + to_u32(base), to_u32(size))
}

fn build_rsrc_manifest_payload(rsrc_rva: u32, xml: &str) -> (Vec<u8>, (u32, u32)) {
    let xml_bytes = xml.as_bytes();
    let mut rsrc = vec![0u8; 88 + xml_bytes.len()];

    // Level 1: Type directory -> RT_MANIFEST (24) -> Level 2 subdir at +0x18
    write_u16(&mut rsrc, 14, 1);
    write_u32(&mut rsrc, 16, 24);
    write_u32(&mut rsrc, 20, 0x8000_0000 | 0x0018);

    // Level 2: Resource ID directory -> ID 1 -> Level 3 subdir at +0x30
    write_u16(&mut rsrc, 24 + 14, 1);
    write_u32(&mut rsrc, 24 + 16, 1);
    write_u32(&mut rsrc, 24 + 20, 0x8000_0000 | 0x0030);

    // Level 3: Language directory -> 1033 (en-US) -> IMAGE_RESOURCE_DATA_ENTRY at +72
    write_u16(&mut rsrc, 48 + 14, 1);
    write_u32(&mut rsrc, 48 + 16, 1033);
    write_u32(&mut rsrc, 48 + 20, 72);

    // Leaf IMAGE_RESOURCE_DATA_ENTRY at +72 pointing to raw XML at +88
    write_u32(&mut rsrc, 72, rsrc_rva + 88);
    write_u32(&mut rsrc, 76, to_u32(xml_bytes.len()));
    rsrc[88..].copy_from_slice(xml_bytes);

    let size = to_u32(rsrc.len());
    (rsrc, (rsrc_rva, size))
}

fn build_sections(config: &SyntheticPeConfig) -> (Vec<BuiltSection>, DirectoryTable, u32) {
    let mut specs = config.sections.clone();
    let needs_rdata = !config.imports.is_empty() || config.load_config.is_some();
    if needs_rdata && !specs.iter().any(|(name, _)| *name == ".rdata") {
        specs.push((".rdata", IMAGE_SCN_MEM_READ));
    }
    if config.manifest_xml.is_some() && !specs.iter().any(|(name, _)| *name == ".rsrc") {
        specs.push((".rsrc", IMAGE_SCN_MEM_READ));
    }

    let mut dirs = DirectoryTable::default();
    let mut built = Vec::with_capacity(specs.len());
    let mut next_rva = SECTION_ALIGNMENT;

    for (name, characteristics) in specs {
        let payload = if name == ".rdata" && needs_rdata {
            let built_rdata =
                build_rdata_payload(next_rva, config.format, &config.imports, config.load_config);
            dirs.import = built_rdata.import_dir;
            dirs.load_config = built_rdata.load_config_dir;
            built_rdata.payload
        } else if name == ".rsrc"
            && let Some(xml) = config.manifest_xml
        {
            let (buf, rsrc_dir) = build_rsrc_manifest_payload(next_rva, xml);
            dirs.resource = Some(rsrc_dir);
            buf
        } else if name == ".text" {
            vec![0xC3]
        } else {
            vec![0u8; 16]
        };

        let virtual_size = to_u32(payload.len().max(1));
        let raw_size = align_up(virtual_size, FILE_ALIGNMENT);
        built.push(BuiltSection {
            name,
            characteristics,
            virtual_address: next_rva,
            virtual_size,
            raw_offset: 0,
            raw_size,
            payload,
        });
        next_rva += align_up(virtual_size, SECTION_ALIGNMENT);
    }

    (built, dirs, next_rva)
}

fn write_optional_header(
    buf: &mut [u8],
    opt_off: usize,
    config: &SyntheticPeConfig,
    size_of_image: u32,
    size_of_headers: u32,
    dirs: &DirectoryTable,
) {
    let (magic, num_rva_off, data_dir_off) = match config.format {
        PeFormat::Pe32 => (0x010Bu16, 92usize, 96usize),
        PeFormat::Pe32Plus => (0x020Bu16, 108usize, 112usize),
    };

    write_u16(buf, opt_off, magic);
    write_u32(buf, opt_off + 16, SECTION_ALIGNMENT);
    write_u32(buf, opt_off + 20, SECTION_ALIGNMENT);
    match config.format {
        PeFormat::Pe32 => {
            write_u32(buf, opt_off + 24, SECTION_ALIGNMENT * 2);
            write_u32(buf, opt_off + 28, 0x0040_0000);
        }
        PeFormat::Pe32Plus => {
            write_u64(buf, opt_off + 24, 0x0000_0001_4000_0000);
        }
    }

    write_u32(buf, opt_off + 32, SECTION_ALIGNMENT);
    write_u32(buf, opt_off + 36, FILE_ALIGNMENT);
    write_u16(buf, opt_off + 40, 6);
    write_u16(buf, opt_off + 48, 6);
    write_u32(buf, opt_off + 56, size_of_image);
    write_u32(buf, opt_off + 60, size_of_headers);
    write_u16(buf, opt_off + 68, 3);
    write_u16(buf, opt_off + 70, config.dll_characteristics);
    write_u32(buf, opt_off + num_rva_off, 16);

    let entries = [
        (1usize, dirs.import),
        (2usize, dirs.resource),
        (4usize, dirs.security),
        (10usize, dirs.load_config),
    ];
    for (index, entry) in entries {
        if let Some((addr, size)) = entry {
            let off = opt_off + data_dir_off + index * 8;
            write_u32(buf, off, addr);
            write_u32(buf, off + 4, size);
        }
    }
}

fn write_sections_and_payloads(image: &mut [u8], sec_table_off: usize, sections: &[BuiltSection]) {
    for (idx, sec) in sections.iter().enumerate() {
        let hdr = sec_table_off + idx * SECTION_HEADER_SIZE;
        let name_bytes = sec.name.as_bytes();
        let copy_len = name_bytes.len().min(8);
        image[hdr..hdr + copy_len].copy_from_slice(&name_bytes[..copy_len]);
        write_u32(image, hdr + 8, sec.virtual_size);
        write_u32(image, hdr + 12, sec.virtual_address);
        write_u32(image, hdr + 16, sec.raw_size);
        write_u32(image, hdr + 20, sec.raw_offset);
        write_u32(image, hdr + 36, sec.characteristics);

        let raw_start = usize::try_from(sec.raw_offset).expect("raw offset fits usize");
        image[raw_start..raw_start + sec.payload.len()].copy_from_slice(&sec.payload);
    }
}

fn build_synthetic_pe(config: &SyntheticPeConfig) -> Vec<u8> {
    let (mut sections, mut dirs, size_of_image) = build_sections(config);
    let opt_size: usize = match config.format {
        PeFormat::Pe32 => 224,
        PeFormat::Pe32Plus => 240,
    };
    let headers_end =
        PE_HEADER_OFFSET + 4 + COFF_HEADER_SIZE + opt_size + sections.len() * SECTION_HEADER_SIZE;
    let size_of_headers = align_up(to_u32(headers_end), FILE_ALIGNMENT);

    let mut raw_cursor = size_of_headers;
    for sec in &mut sections {
        sec.raw_offset = raw_cursor;
        raw_cursor += sec.raw_size;
    }

    let cert_blob: Option<Vec<u8>> = config.authenticode_blob.then(|| {
        let mut cert = vec![0xAAu8; 32];
        write_u32(&mut cert, 0, 32);
        write_u16(&mut cert, 4, 0x0200);
        write_u16(&mut cert, 6, 0x0002);
        cert
    });
    if let Some(ref cert) = cert_blob {
        dirs.security = Some((raw_cursor, to_u32(cert.len())));
    }

    let total_len = usize::try_from(raw_cursor).expect("file size fits usize")
        + cert_blob.as_ref().map_or(0, Vec::len);
    let mut image = vec![0u8; total_len];

    image[0..2].copy_from_slice(b"MZ");
    write_u32(&mut image, 0x3C, to_u32(PE_HEADER_OFFSET));
    image[PE_HEADER_OFFSET..PE_HEADER_OFFSET + 4].copy_from_slice(b"PE\0\0");

    let coff_off = PE_HEADER_OFFSET + 4;
    let (machine, base_chars) = match config.format {
        PeFormat::Pe32 => (
            0x014Cu16,
            IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE,
        ),
        PeFormat::Pe32Plus => (
            0x8664u16,
            IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE,
        ),
    };
    let coff_chars = if config.is_dll {
        base_chars | IMAGE_FILE_DLL
    } else {
        base_chars
    };
    write_u16(&mut image, coff_off, machine);
    write_u16(&mut image, coff_off + 2, to_u16(sections.len()));
    write_u16(&mut image, coff_off + 16, to_u16(opt_size));
    write_u16(&mut image, coff_off + 18, coff_chars);

    let opt_off = coff_off + COFF_HEADER_SIZE;
    write_optional_header(
        &mut image,
        opt_off,
        config,
        size_of_image,
        size_of_headers,
        &dirs,
    );
    write_sections_and_payloads(&mut image, opt_off + opt_size, &sections);

    if let Some(cert) = cert_blob {
        let cert_off = usize::try_from(raw_cursor).expect("cert offset fits usize");
        image[cert_off..cert_off + cert.len()].copy_from_slice(&cert);
    }

    image
}

fn hardened_pe64_config() -> SyntheticPeConfig {
    SyntheticPeConfig {
        format: PeFormat::Pe32Plus,
        is_dll: false,
        dll_characteristics: HARDENED_PE64_DLLCHARS,
        sections: vec![
            (".text", IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE),
            (".rdata", IMAGE_SCN_MEM_READ),
            (".data", IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
        ],
        imports: vec![("kernel32.dll", vec!["GetCurrentProcessId"])],
        load_config: Some((Some(IMAGE_GUARD_CF_INSTRUMENTED), None)),
        manifest_xml: Some(HARDENED_MANIFEST_XML),
        authenticode_blob: true,
    }
}

fn hardened_pe32_config() -> SyntheticPeConfig {
    SyntheticPeConfig {
        format: PeFormat::Pe32,
        is_dll: false,
        dll_characteristics: HARDENED_PE32_DLLCHARS,
        sections: vec![
            (".text", IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE),
            (".rdata", IMAGE_SCN_MEM_READ),
            (".data", IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE),
        ],
        imports: vec![("kernel32.dll", vec!["GetCurrentProcessId"])],
        load_config: Some((Some(IMAGE_GUARD_CF_INSTRUMENTED), Some(4))),
        manifest_xml: Some(HARDENED_MANIFEST_XML),
        authenticode_blob: true,
    }
}

#[test]
fn hardened_pe32_plus_binary_passes_with_zero_findings() {
    let bytes = build_synthetic_pe(&hardened_pe64_config());
    let report = audit_pe_bytes("hardened64.exe", &bytes).expect("valid hardened PE32+");

    assert!(report.passed);
    assert_eq!(report.findings, Vec::new());
    assert_eq!(report.summary.format, PeFormat::Pe32Plus);
    assert!(!report.summary.is_dll);
    assert!(report.summary.has_authenticode);
    assert_eq!(report.summary.authenticode_size, 32);
    assert_eq!(report.summary.imports.len(), 1);
    assert_eq!(report.summary.imports[0].dll, "kernel32.dll");
    assert_eq!(
        report.summary.imports[0].functions,
        vec!["GetCurrentProcessId"]
    );
    assert!(report.summary.manifest.present);
    assert_eq!(
        report.summary.manifest.requested_execution_level.as_deref(),
        Some("asInvoker")
    );
    assert_eq!(report.summary.manifest.ui_access, Some(false));
    assert_eq!(
        report.summary.manifest.dpi_aware.as_deref(),
        Some("PerMonitorV2")
    );
    assert!(report.summary.manifest.long_path_aware);
}

#[test]
fn detects_each_missing_pe32_plus_exploit_mitigation() {
    let flag_cases = [
        (DLLCHAR_DYNAMIC_BASE, "PE-MIT-001", Severity::Critical),
        (DLLCHAR_HIGH_ENTROPY_VA, "PE-MIT-002", Severity::High),
        (DLLCHAR_NX_COMPAT, "PE-MIT-003", Severity::Critical),
        (DLLCHAR_GUARD_CF, "PE-MIT-004", Severity::High),
    ];

    for (flag_to_drop, expected_rule, expected_severity) in flag_cases {
        let mut cfg = hardened_pe64_config();
        cfg.dll_characteristics &= !flag_to_drop;
        let report =
            audit_pe_bytes("weak-mitigation.exe", &build_synthetic_pe(&cfg)).expect("valid PE32+");

        assert!(!report.passed);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule_id, expected_rule);
        assert_eq!(report.findings[0].severity, expected_severity);
    }

    let mut cfg = hardened_pe64_config();
    cfg.load_config = Some((Some(0), None));
    let report =
        audit_pe_bytes("uninstrumented-cfg.exe", &build_synthetic_pe(&cfg)).expect("valid PE32+");

    assert!(!report.passed);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "PE-MIT-004");
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn enforces_pe32_safeseh_or_no_seh_policy() {
    let mut unprotected = hardened_pe32_config();
    unprotected.load_config = Some((Some(IMAGE_GUARD_CF_INSTRUMENTED), Some(0)));
    let report =
        audit_pe_bytes("legacy32.exe", &build_synthetic_pe(&unprotected)).expect("valid PE32");

    assert!(!report.passed);
    assert_eq!(report.summary.format, PeFormat::Pe32);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "PE-MIT-005");
    assert_eq!(report.findings[0].severity, Severity::High);

    let mut with_no_seh = hardened_pe32_config();
    with_no_seh.dll_characteristics |= DLLCHAR_NO_SEH;
    with_no_seh.load_config = Some((Some(IMAGE_GUARD_CF_INSTRUMENTED), Some(0)));
    let no_seh_report =
        audit_pe_bytes("noseh32.exe", &build_synthetic_pe(&with_no_seh)).expect("valid PE32");
    assert!(no_seh_report.passed);
    assert_eq!(no_seh_report.findings, Vec::new());

    let mut with_handlers = hardened_pe32_config();
    with_handlers.is_dll = true;
    with_handlers.load_config = Some((Some(IMAGE_GUARD_CF_INSTRUMENTED), Some(4)));
    let safeseh_report =
        audit_pe_bytes("safeseh32.dll", &build_synthetic_pe(&with_handlers)).expect("valid PE32");
    assert!(safeseh_report.passed);
    assert!(safeseh_report.summary.is_dll);
    assert_eq!(safeseh_report.findings, Vec::new());
}

#[test]
fn detects_writable_executable_section() {
    let mut cfg = hardened_pe64_config();
    cfg.sections
        .push((".pack", IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE));

    let report = audit_pe_bytes("packed.exe", &build_synthetic_pe(&cfg)).expect("valid PE32+");
    assert!(!report.passed);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "PE-SEC-001");
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].location, "section:.pack");
}

#[test]
fn missing_authenticode_emits_medium_without_failing_gate() {
    let mut cfg = hardened_pe64_config();
    cfg.authenticode_blob = false;

    let report = audit_pe_bytes("unsigned.exe", &build_synthetic_pe(&cfg)).expect("valid PE32+");
    assert!(report.passed);
    assert!(!report.summary.has_authenticode);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "PE-SIG-001");
    assert_eq!(report.findings[0].severity, Severity::Medium);
}

#[test]
fn detects_manifest_elevation_and_ui_access_and_parses_settings() {
    let admin_manifest = concat!(
        r#"<assembly><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>"#,
        r#"<dpiAwareness>PerMonitorV2</dpiAwareness><longPathAware>true</longPathAware></assembly>"#
    );
    let mut admin_cfg = hardened_pe64_config();
    admin_cfg.manifest_xml = Some(admin_manifest);
    let admin_report =
        audit_pe_bytes("admin.exe", &build_synthetic_pe(&admin_cfg)).expect("valid PE32+");
    assert!(!admin_report.passed);
    assert_eq!(admin_report.findings.len(), 1);
    assert_eq!(admin_report.findings[0].rule_id, "PE-MAN-001");
    assert_eq!(admin_report.findings[0].severity, Severity::High);
    assert_eq!(
        admin_report.summary.manifest.dpi_aware.as_deref(),
        Some("PerMonitorV2")
    );
    assert!(admin_report.summary.manifest.long_path_aware);

    let highest_manifest = concat!(
        r#"<assembly><requestedExecutionLevel level="highestAvailable" uiAccess="false"/>"#,
        r#"<dpiAware>true</dpiAware><longPathAware>false</longPathAware></assembly>"#
    );
    let mut highest_cfg = hardened_pe64_config();
    highest_cfg.manifest_xml = Some(highest_manifest);
    let highest_report =
        audit_pe_bytes("highest.exe", &build_synthetic_pe(&highest_cfg)).expect("valid PE32+");
    assert!(!highest_report.passed);
    assert_eq!(highest_report.findings.len(), 1);
    assert_eq!(highest_report.findings[0].rule_id, "PE-MAN-001");
    assert_eq!(highest_report.findings[0].severity, Severity::High);
    assert_eq!(
        highest_report.summary.manifest.dpi_aware.as_deref(),
        Some("true")
    );
    assert!(!highest_report.summary.manifest.long_path_aware);

    let ui_access_manifest =
        r#"<assembly><requestedExecutionLevel level="asInvoker" uiAccess="true"/></assembly>"#;
    let mut ui_cfg = hardened_pe64_config();
    ui_cfg.manifest_xml = Some(ui_access_manifest);
    let ui_report =
        audit_pe_bytes("uiaccess.exe", &build_synthetic_pe(&ui_cfg)).expect("valid PE32+");
    assert!(!ui_report.passed);
    assert_eq!(ui_report.findings.len(), 1);
    assert_eq!(ui_report.findings[0].rule_id, "PE-MAN-002");
    assert_eq!(ui_report.findings[0].severity, Severity::Critical);
}

#[test]
fn detects_high_risk_and_dynamic_load_win32_imports() {
    let mut high_risk_cfg = hardened_pe64_config();
    high_risk_cfg.imports = vec![
        ("kernel32.dll", vec!["VirtualAllocEx", "WriteProcessMemory"]),
        ("shell32.dll", vec!["ShellExecuteW"]),
    ];
    let high_report =
        audit_pe_bytes("injector.exe", &build_synthetic_pe(&high_risk_cfg)).expect("valid PE32+");

    assert!(!high_report.passed);
    assert_eq!(high_report.findings.len(), 3);
    assert!(
        high_report
            .findings
            .iter()
            .all(|f| f.rule_id == "PE-IMP-001" && f.severity == Severity::High)
    );

    let mut loader_cfg = hardened_pe64_config();
    loader_cfg.imports = vec![("kernel32.dll", vec!["LoadLibraryW"])];
    let loader_report =
        audit_pe_bytes("plugin-host.exe", &build_synthetic_pe(&loader_cfg)).expect("valid PE32+");

    assert!(loader_report.passed);
    assert_eq!(loader_report.findings.len(), 1);
    assert_eq!(loader_report.findings[0].rule_id, "PE-IMP-002");
    assert_eq!(loader_report.findings[0].severity, Severity::Medium);
}

#[test]
fn formats_valid_deduplicated_sarif_2_1_0_report() {
    let mut cfg = hardened_pe64_config();
    cfg.dll_characteristics &= !DLLCHAR_DYNAMIC_BASE;
    cfg.sections
        .push((".rwx", IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE));
    cfg.imports = vec![
        ("kernel32.dll", vec!["VirtualAllocEx", "WriteProcessMemory"]),
        ("shell32.dll", vec!["ShellExecuteW"]),
    ];

    let report = audit_pe_bytes("risky.exe", &build_synthetic_pe(&cfg)).expect("valid PE32+");
    let sarif = report_to_sarif(&report);

    assert_eq!(sarif["version"], "2.1.0");
    assert!(
        sarif["$schema"]
            .as_str()
            .is_some_and(|uri| uri.contains("sarif-2.1.0"))
    );

    let driver = &sarif["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "pe-hardening-audit");

    let rules = driver["rules"].as_array().expect("SARIF rules array");
    let rule_ids: Vec<&str> = rules.iter().filter_map(|r| r["id"].as_str()).collect();
    let unique_ids: BTreeSet<&str> = rule_ids.iter().copied().collect();
    assert_eq!(rule_ids.len(), unique_ids.len());
    assert_eq!(
        unique_ids,
        BTreeSet::from(["PE-IMP-001", "PE-MIT-001", "PE-SEC-001"])
    );

    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("SARIF results array");
    assert_eq!(results.len(), report.findings.len());
    assert_eq!(results.len(), 5);
}

#[test]
fn cli_smoke_scan_inspect_sarif_and_error_exit_codes() {
    let bin = env!("CARGO_BIN_EXE_pe-hardening-audit");
    let dir = tempdir().expect("create tempdir");

    let hardened_path = dir.path().join("hardened.exe");
    fs::write(&hardened_path, build_synthetic_pe(&hardened_pe64_config()))
        .expect("write hardened PE");

    let mut vuln_cfg = hardened_pe64_config();
    vuln_cfg.dll_characteristics &= !(DLLCHAR_DYNAMIC_BASE | DLLCHAR_NX_COMPAT);
    let vuln_path = dir.path().join("vulnerable.exe");
    fs::write(&vuln_path, build_synthetic_pe(&vuln_cfg)).expect("write vulnerable PE");

    let invalid_path = dir.path().join("not-a-pe.bin");
    fs::write(&invalid_path, b"not a portable executable").expect("write invalid file");

    let scan_ok = Command::new(bin)
        .args(["scan", hardened_path.to_str().expect("utf8 path")])
        .output()
        .expect("run scan on hardened PE");
    assert_eq!(scan_ok.status.code(), Some(0));
    let parsed_ok: AuditReport =
        serde_json::from_slice(&scan_ok.stdout).expect("valid AuditReport JSON");
    assert!(parsed_ok.passed);
    assert_eq!(parsed_ok.findings, Vec::new());

    let scan_sarif = Command::new(bin)
        .args([
            "scan",
            vuln_path.to_str().expect("utf8 path"),
            "--format",
            "sarif",
        ])
        .output()
        .expect("run sarif scan on vulnerable PE");
    assert_eq!(scan_sarif.status.code(), Some(1));
    let sarif_json: Value = serde_json::from_slice(&scan_sarif.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif_json["version"], "2.1.0");
    assert_eq!(
        sarif_json["runs"][0]["tool"]["driver"]["name"],
        "pe-hardening-audit"
    );
    assert_ne!(
        sarif_json["runs"][0]["results"]
            .as_array()
            .expect("results array"),
        &Vec::<Value>::new()
    );

    let inspect_ok = Command::new(bin)
        .args(["inspect", hardened_path.to_str().expect("utf8 path")])
        .output()
        .expect("run inspect on hardened PE");
    assert_eq!(inspect_ok.status.code(), Some(0));
    let summary: PeSummary =
        serde_json::from_slice(&inspect_ok.stdout).expect("valid PeSummary JSON");
    assert_eq!(summary.format, PeFormat::Pe32Plus);
    assert!(summary.has_authenticode);

    let scan_bad = Command::new(bin)
        .args(["scan", invalid_path.to_str().expect("utf8 path")])
        .output()
        .expect("run scan on non-PE");
    assert_eq!(scan_bad.status.code(), Some(2));
}

proptest! {
    #[test]
    fn parser_and_auditor_never_panic_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..1024)
    ) {
        let _ = parse_pe(&raw);
        let _ = audit_pe_bytes("fuzz.bin", &raw);

        let mut mz_prefixed = Vec::with_capacity(raw.len() + 2);
        mz_prefixed.extend_from_slice(b"MZ");
        mz_prefixed.extend_from_slice(&raw);
        let _ = parse_pe(&mz_prefixed);
        let _ = audit_pe_bytes("fuzz-mz.bin", &mz_prefixed);
    }
}
