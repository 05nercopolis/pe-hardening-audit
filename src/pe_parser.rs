//! Zero-unsafe, bounds-checked `PE32`/`PE32+` static binary parser.
//!
//! Parses `DOS`, `COFF`, optional headers, data directories, section headers,
//! `IMAGE_IMPORT_DESCRIPTOR` tables, `IMAGE_LOAD_CONFIG_DIRECTORY` hardening fields,
//! `Authenticode` directory presence, and embedded `RT_MANIFEST` resources without
//! panicking on malformed, truncated, or adversarial inputs.

use crate::{
    ImportModule, LoadConfigSummary, ManifestAudit, MitigationFlags, PeError, PeFormat, PeSummary,
    SectionInfo,
};

const DOS_HEADER_SIZE: usize = 64;
const DOS_LFANEW_OFFSET: usize = 0x3C;
const PE_SIGNATURE_SIZE: usize = 4;
const COFF_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
const IMAGE_FILE_DLL: u16 = 0x2000;

const PE32_MAGIC: u16 = 0x010B;
const PE32_PLUS_MAGIC: u16 = 0x020B;
const OPT_SUBSYSTEM_OFFSET: usize = 68;
const OPT_DLL_CHAR_OFFSET: usize = 70;
const PE32_NUM_RVA_OFFSET: usize = 92;
const PE32_DATA_DIR_OFFSET: usize = 96;
const PE32_PLUS_NUM_RVA_OFFSET: usize = 108;
const PE32_PLUS_DATA_DIR_OFFSET: usize = 112;
const MAX_DATA_DIRECTORIES: usize = 16;

const DIR_INDEX_IMPORT: usize = 1;
const DIR_INDEX_RESOURCE: usize = 2;
const DIR_INDEX_SECURITY: usize = 4;
const DIR_INDEX_LOAD_CONFIG: usize = 10;

const MAX_IMPORT_DESCRIPTORS: usize = 512;
const MAX_THUNKS_PER_DLL: usize = 4096;
const MAX_CSTRING_LEN: usize = 256;
const PE32_ORDINAL_FLAG: u32 = 0x8000_0000;
const PE32_PLUS_ORDINAL_FLAG: u64 = 1u64 << 63;

const RT_MANIFEST: u32 = 24;
const RESOURCE_DIR_HIGH_BIT: u32 = 0x8000_0000;
const RESOURCE_OFFSET_MASK: u32 = 0x7FFF_FFFF;
const MAX_RESOURCE_ENTRIES: usize = 512;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
struct DataDirectory {
    rva: u32,
    size: u32,
}

#[derive(Debug, Clone, Copy)]
struct ParsedOptionalHeader {
    format: PeFormat,
    subsystem: u16,
    dll_characteristics: u16,
    import_dir: DataDirectory,
    resource_dir: DataDirectory,
    security_dir: DataDirectory,
    load_config_dir: DataDirectory,
}

/// Parses a `PE32` or `PE32+` binary byte slice into a [`PeSummary`].
///
/// # Errors
///
/// Returns [`PeError::Truncated`] when a required header or section table is cut short,
/// [`PeError::InvalidMagic`] when the `DOS` (`MZ`) or `PE` (`PE\0\0`) signature is missing,
/// [`PeError::InvalidOffset`] when an internal offset or size overflows or points outside
/// the input buffer, or [`PeError::UnsupportedFormat`] when the optional header magic is
/// neither `PE32` (`0x010b`) nor `PE32+` (`0x020b`).
pub fn parse_pe(bytes: &[u8]) -> Result<PeSummary, PeError> {
    if bytes.len() < DOS_HEADER_SIZE {
        return Err(PeError::Truncated("DOS header"));
    }
    if bytes.get(0..2) != Some(b"MZ") {
        return Err(PeError::InvalidMagic("expected MZ DOS header"));
    }

    let e_lfanew = read_u32(bytes, DOS_LFANEW_OFFSET, "e_lfanew")?;
    let pe_offset = u32_to_usize(e_lfanew, "e_lfanew")?;
    let sig = slice_at(bytes, pe_offset, PE_SIGNATURE_SIZE, "PE signature")?;
    if sig != b"PE\0\0" {
        return Err(PeError::InvalidMagic("expected PE\\0\\0 signature"));
    }

    let coff_offset = pe_offset
        .checked_add(PE_SIGNATURE_SIZE)
        .ok_or(PeError::InvalidOffset("COFF header"))?;
    let coff = slice_at(bytes, coff_offset, COFF_HEADER_SIZE, "COFF header")?;
    let machine = read_u16(coff, 0, "COFF machine")?;
    let num_sections = read_u16(coff, 2, "COFF number_of_sections")?;
    let size_of_opt = usize::from(read_u16(coff, 16, "COFF size_of_optional_header")?);
    let characteristics = read_u16(coff, 18, "COFF characteristics")?;
    let is_dll = (characteristics & IMAGE_FILE_DLL) != 0;

    let opt_offset = coff_offset
        .checked_add(COFF_HEADER_SIZE)
        .ok_or(PeError::InvalidOffset("optional header"))?;
    let opt_bytes = slice_at(bytes, opt_offset, size_of_opt, "optional header")?;
    let opt = parse_optional_header(opt_bytes)?;

    let sec_offset = opt_offset
        .checked_add(size_of_opt)
        .ok_or(PeError::InvalidOffset("section table"))?;
    let sections = parse_sections(bytes, sec_offset, num_sections)?;

    let (has_authenticode, authenticode_size) = check_authenticode(bytes.len(), opt.security_dir);
    let imports = parse_imports(bytes, &sections, opt.format, opt.import_dir);
    let load_config = parse_load_config(bytes, &sections, opt.format, opt.load_config_dir);
    let manifest = parse_manifest_resource(bytes, &sections, opt.resource_dir).unwrap_or_default();

    Ok(PeSummary {
        format: opt.format,
        machine,
        is_dll,
        subsystem: opt.subsystem,
        dll_characteristics: opt.dll_characteristics,
        mitigations: MitigationFlags::from_dll_characteristics(opt.dll_characteristics),
        has_authenticode,
        authenticode_size,
        sections,
        imports,
        load_config,
        manifest,
    })
}

/// Translates a relative virtual address (`RVA`) to a raw file offset using `sections`.
#[must_use]
pub fn rva_to_offset(sections: &[SectionInfo], rva: u32) -> Option<usize> {
    let rva64 = u64::from(rva);
    for sec in sections {
        let va = u64::from(sec.virtual_address);
        let span = u64::from(sec.virtual_size.max(sec.raw_size));
        let Some(va_end) = va.checked_add(span) else {
            continue;
        };
        if rva64 >= va && rva64 < va_end {
            let delta = rva64 - va;
            if delta < u64::from(sec.raw_size) {
                let file_off = u64::from(sec.raw_offset).checked_add(delta)?;
                return usize::try_from(file_off).ok();
            }
        }
    }
    None
}

fn slice_at<'a>(
    bytes: &'a [u8],
    offset: usize,
    len: usize,
    ctx: &'static str,
) -> Result<&'a [u8], PeError> {
    if offset > bytes.len() {
        return Err(PeError::InvalidOffset(ctx));
    }
    let end = offset.checked_add(len).ok_or(PeError::InvalidOffset(ctx))?;
    bytes.get(offset..end).ok_or(PeError::Truncated(ctx))
}

fn read_u16(bytes: &[u8], offset: usize, ctx: &'static str) -> Result<u16, PeError> {
    let raw = slice_at(bytes, offset, 2, ctx)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32(bytes: &[u8], offset: usize, ctx: &'static str) -> Result<u32, PeError> {
    let raw = slice_at(bytes, offset, 4, ctx)?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_u64(bytes: &[u8], offset: usize, ctx: &'static str) -> Result<u64, PeError> {
    let raw = slice_at(bytes, offset, 8, ctx)?;
    Ok(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

fn u32_to_usize(value: u32, ctx: &'static str) -> Result<usize, PeError> {
    usize::try_from(value).map_err(|_| PeError::InvalidOffset(ctx))
}

fn parse_optional_header(opt: &[u8]) -> Result<ParsedOptionalHeader, PeError> {
    let magic = read_u16(opt, 0, "optional header magic")?;
    let (format, num_rva_off, data_dir_off) = match magic {
        PE32_MAGIC => (PeFormat::Pe32, PE32_NUM_RVA_OFFSET, PE32_DATA_DIR_OFFSET),
        PE32_PLUS_MAGIC => (
            PeFormat::Pe32Plus,
            PE32_PLUS_NUM_RVA_OFFSET,
            PE32_PLUS_DATA_DIR_OFFSET,
        ),
        other => return Err(PeError::UnsupportedFormat(other)),
    };

    if opt.len() < data_dir_off {
        return Err(PeError::Truncated("optional header"));
    }

    let subsystem = read_u16(opt, OPT_SUBSYSTEM_OFFSET, "optional header subsystem")?;
    let dll_characteristics = read_u16(
        opt,
        OPT_DLL_CHAR_OFFSET,
        "optional header dll_characteristics",
    )?;

    let declared_dirs =
        usize::try_from(read_u32(opt, num_rva_off, "NumberOfRvaAndSizes")?).unwrap_or(usize::MAX);
    let fitting_dirs = (opt.len() - data_dir_off) / 8;
    let num_dirs = declared_dirs.min(MAX_DATA_DIRECTORIES).min(fitting_dirs);

    let read_dir = |index: usize| -> DataDirectory {
        if index >= num_dirs {
            return DataDirectory::default();
        }
        let off = data_dir_off + index * 8;
        let rva = read_u32(opt, off, "data directory rva").unwrap_or(0);
        let size = read_u32(opt, off + 4, "data directory size").unwrap_or(0);
        DataDirectory { rva, size }
    };

    Ok(ParsedOptionalHeader {
        format,
        subsystem,
        dll_characteristics,
        import_dir: read_dir(DIR_INDEX_IMPORT),
        resource_dir: read_dir(DIR_INDEX_RESOURCE),
        security_dir: read_dir(DIR_INDEX_SECURITY),
        load_config_dir: read_dir(DIR_INDEX_LOAD_CONFIG),
    })
}

fn parse_sections(
    bytes: &[u8],
    table_offset: usize,
    num_sections: u16,
) -> Result<Vec<SectionInfo>, PeError> {
    let count = usize::from(num_sections);
    let total_bytes = count
        .checked_mul(SECTION_HEADER_SIZE)
        .ok_or(PeError::InvalidOffset("section table size"))?;
    let table = slice_at(bytes, table_offset, total_bytes, "section table")?;

    let mut sections = Vec::with_capacity(count);
    for idx in 0..count {
        let base = idx * SECTION_HEADER_SIZE;
        let raw = &table[base..base + SECTION_HEADER_SIZE];
        let raw_name = &raw[0..8];
        let name_len = raw_name
            .iter()
            .rposition(|&b| b != 0)
            .map_or(0, |pos| pos + 1);
        let name = String::from_utf8_lossy(&raw_name[..name_len]).into_owned();

        sections.push(SectionInfo {
            name,
            virtual_size: read_u32(raw, 8, "section virtual_size")?,
            virtual_address: read_u32(raw, 12, "section virtual_address")?,
            raw_size: read_u32(raw, 16, "section raw_size")?,
            raw_offset: read_u32(raw, 20, "section raw_offset")?,
            characteristics: read_u32(raw, 36, "section characteristics")?,
        });
    }
    Ok(sections)
}

/// Validates the `Authenticode` (`SECURITY`) data directory whose entry 0 is a file offset.
fn check_authenticode(file_len: usize, security_dir: DataDirectory) -> (bool, u32) {
    let sec_offset = security_dir.rva;
    let sec_size = security_dir.size;
    let valid = sec_offset > 0
        && sec_size > 0
        && sec_offset
            .checked_add(sec_size)
            .and_then(|end| usize::try_from(end).ok())
            .is_some_and(|end| end <= file_len);
    if valid { (true, sec_size) } else { (false, 0) }
}

fn read_c_string(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    if offset >= bytes.len() {
        return None;
    }
    let end_limit = offset.saturating_add(max_len).min(bytes.len());
    let window = &bytes[offset..end_limit];
    let len = window.iter().position(|&b| b == 0).unwrap_or(window.len());
    if len == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&window[..len]).into_owned())
}

fn parse_imports(
    bytes: &[u8],
    sections: &[SectionInfo],
    format: PeFormat,
    import_dir: DataDirectory,
) -> Vec<ImportModule> {
    if import_dir.rva == 0 || import_dir.size == 0 {
        return Vec::new();
    }
    let Some(mut desc_off) = rva_to_offset(sections, import_dir.rva) else {
        return Vec::new();
    };

    let mut modules = Vec::new();
    for _ in 0..MAX_IMPORT_DESCRIPTORS {
        let Ok(desc) = slice_at(bytes, desc_off, 20, "import descriptor") else {
            break;
        };
        if desc.iter().all(|&b| b == 0) {
            break;
        }

        let orig_first_thunk = read_u32(desc, 0, "OriginalFirstThunk").unwrap_or(0);
        let name_rva = read_u32(desc, 12, "import Name RVA").unwrap_or(0);
        let first_thunk = read_u32(desc, 16, "FirstThunk").unwrap_or(0);

        let Some(next_off) = desc_off.checked_add(20) else {
            break;
        };
        desc_off = next_off;

        let Some(name_off) = rva_to_offset(sections, name_rva) else {
            continue;
        };
        let Some(dll) = read_c_string(bytes, name_off, MAX_CSTRING_LEN) else {
            continue;
        };

        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let functions = parse_import_thunks(bytes, sections, format, thunk_rva);
        modules.push(ImportModule { dll, functions });
    }

    modules
}

fn parse_import_thunks(
    bytes: &[u8],
    sections: &[SectionInfo],
    format: PeFormat,
    thunk_rva: u32,
) -> Vec<String> {
    if thunk_rva == 0 {
        return Vec::new();
    }
    let Some(mut off) = rva_to_offset(sections, thunk_rva) else {
        return Vec::new();
    };

    let mut functions = Vec::new();
    for _ in 0..MAX_THUNKS_PER_DLL {
        let hint_name_rva = match format {
            PeFormat::Pe32 => {
                let Ok(entry) = read_u32(bytes, off, "PE32 thunk") else {
                    break;
                };
                let Some(next) = off.checked_add(4) else {
                    break;
                };
                off = next;
                if entry == 0 {
                    break;
                }
                if (entry & PE32_ORDINAL_FLAG) != 0 {
                    continue;
                }
                entry
            }
            PeFormat::Pe32Plus => {
                let Ok(entry) = read_u64(bytes, off, "PE32+ thunk") else {
                    break;
                };
                let Some(next) = off.checked_add(8) else {
                    break;
                };
                off = next;
                if entry == 0 {
                    break;
                }
                if (entry & PE32_PLUS_ORDINAL_FLAG) != 0 {
                    continue;
                }
                let Ok(rva) = u32::try_from(entry) else {
                    continue;
                };
                rva
            }
        };

        let Some(hint_off) = rva_to_offset(sections, hint_name_rva) else {
            continue;
        };
        let Some(name_off) = hint_off.checked_add(2) else {
            continue;
        };
        if let Some(func_name) = read_c_string(bytes, name_off, MAX_CSTRING_LEN) {
            functions.push(func_name);
        }
    }

    functions
}

fn parse_load_config(
    bytes: &[u8],
    sections: &[SectionInfo],
    format: PeFormat,
    dir: DataDirectory,
) -> Option<LoadConfigSummary> {
    if dir.rva == 0 || dir.size == 0 {
        return None;
    }
    let offset = rva_to_offset(sections, dir.rva)?;
    let size = read_u32(bytes, offset, "load config size").ok()?;

    let (guard_flags, se_handler_count) = match format {
        PeFormat::Pe32 => {
            let se = if size >= 72 {
                offset
                    .checked_add(68)
                    .and_then(|o| read_u32(bytes, o, "SEHandlerCount").ok())
            } else {
                None
            };
            let guard = if size >= 92 {
                offset
                    .checked_add(88)
                    .and_then(|o| read_u32(bytes, o, "GuardFlags").ok())
            } else {
                None
            };
            (guard, se)
        }
        PeFormat::Pe32Plus => {
            let guard = if size >= 148 {
                offset
                    .checked_add(144)
                    .and_then(|o| read_u32(bytes, o, "GuardFlags").ok())
            } else {
                None
            };
            (guard, None)
        }
    };

    Some(LoadConfigSummary {
        size,
        guard_flags,
        se_handler_count,
    })
}

fn parse_manifest_resource(
    bytes: &[u8],
    sections: &[SectionInfo],
    resource_dir: DataDirectory,
) -> Option<ManifestAudit> {
    if resource_dir.rva == 0 || resource_dir.size == 0 {
        return None;
    }
    let rsrc_base = rva_to_offset(sections, resource_dir.rva)?;

    // Level 1: Type directory -> locate ID entry `RT_MANIFEST` (24).
    let name_dir_rel = find_manifest_type_subdir(bytes, rsrc_base)?;
    if name_dir_rel == 0 {
        return None;
    }

    // Level 2: Name/ID directory -> first subdirectory entry.
    let name_dir_off = rsrc_base.checked_add(name_dir_rel)?;
    let lang_dir_rel = find_first_resource_subdir(bytes, name_dir_off)?;
    if lang_dir_rel == 0 || lang_dir_rel == name_dir_rel {
        return None;
    }

    // Level 3: Language directory -> first leaf `IMAGE_RESOURCE_DATA_ENTRY`.
    let lang_dir_off = rsrc_base.checked_add(lang_dir_rel)?;
    let data_entry_rel = find_first_resource_leaf(bytes, lang_dir_off)?;
    let data_entry_off = rsrc_base.checked_add(data_entry_rel)?;

    let data_rva = read_u32(bytes, data_entry_off, "manifest data RVA").ok()?;
    let data_size = read_u32(bytes, data_entry_off.checked_add(4)?, "manifest data size").ok()?;
    let size_usize = usize::try_from(data_size).ok()?;
    if size_usize == 0 || size_usize > MAX_MANIFEST_BYTES {
        return None;
    }

    let data_off = rva_to_offset(sections, data_rva)?;
    let raw = slice_at(bytes, data_off, size_usize, "RT_MANIFEST bytes").ok()?;
    let decoded = String::from_utf8_lossy(raw);
    let xml = decoded.strip_prefix('\u{FEFF}').unwrap_or(&decoded);
    Some(crate::manifest::parse_manifest_xml(xml))
}

fn find_manifest_type_subdir(bytes: &[u8], dir_off: usize) -> Option<usize> {
    let num_named = usize::from(read_u16(bytes, dir_off.checked_add(12)?, "rsrc named").ok()?);
    let num_id = usize::from(read_u16(bytes, dir_off.checked_add(14)?, "rsrc id").ok()?)
        .min(MAX_RESOURCE_ENTRIES);
    let id_start = dir_off
        .checked_add(16)?
        .checked_add(num_named.checked_mul(8)?)?;

    for idx in 0..num_id {
        let entry_off = id_start.checked_add(idx * 8)?;
        let name_or_id = read_u32(bytes, entry_off, "rsrc type id").ok()?;
        let data_or_sub = read_u32(bytes, entry_off.checked_add(4)?, "rsrc type offset").ok()?;
        if name_or_id == RT_MANIFEST && (data_or_sub & RESOURCE_DIR_HIGH_BIT) != 0 {
            return usize::try_from(data_or_sub & RESOURCE_OFFSET_MASK).ok();
        }
    }
    None
}

fn find_first_resource_subdir(bytes: &[u8], dir_off: usize) -> Option<usize> {
    let num_named = usize::from(read_u16(bytes, dir_off.checked_add(12)?, "rsrc named").ok()?);
    let num_id = usize::from(read_u16(bytes, dir_off.checked_add(14)?, "rsrc id").ok()?);
    let total = num_named.saturating_add(num_id).min(MAX_RESOURCE_ENTRIES);
    let entries_start = dir_off.checked_add(16)?;

    for idx in 0..total {
        let entry_off = entries_start.checked_add(idx * 8)?;
        let data_or_sub = read_u32(bytes, entry_off.checked_add(4)?, "rsrc subdir offset").ok()?;
        if (data_or_sub & RESOURCE_DIR_HIGH_BIT) != 0 {
            return usize::try_from(data_or_sub & RESOURCE_OFFSET_MASK).ok();
        }
    }
    None
}

fn find_first_resource_leaf(bytes: &[u8], dir_off: usize) -> Option<usize> {
    let num_named = usize::from(read_u16(bytes, dir_off.checked_add(12)?, "rsrc named").ok()?);
    let num_id = usize::from(read_u16(bytes, dir_off.checked_add(14)?, "rsrc id").ok()?);
    let total = num_named.saturating_add(num_id).min(MAX_RESOURCE_ENTRIES);
    let entries_start = dir_off.checked_add(16)?;

    for idx in 0..total {
        let entry_off = entries_start.checked_add(idx * 8)?;
        let data_or_sub = read_u32(bytes, entry_off.checked_add(4)?, "rsrc leaf offset").ok()?;
        if (data_or_sub & RESOURCE_DIR_HIGH_BIT) == 0 {
            return usize::try_from(data_or_sub).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DLLCHAR_DYNAMIC_BASE, DLLCHAR_GUARD_CF, DLLCHAR_HIGH_ENTROPY_VA, DLLCHAR_NX_COMPAT,
        IMAGE_GUARD_CF_INSTRUMENTED, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ,
        IMAGE_SCN_MEM_WRITE,
    };

    fn write_u16(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    #[allow(clippy::too_many_lines)]
    fn build_synthetic_pe(is_pe32_plus: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 0x1400];

        // DOS header
        buf[0..2].copy_from_slice(b"MZ");
        write_u32(&mut buf, 0x3C, 0x80);

        // PE signature + COFF header at 0x80
        let pe = 0x80;
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        write_u16(&mut buf, coff, if is_pe32_plus { 0x8664 } else { 0x014C });
        write_u16(&mut buf, coff + 2, 2); // 2 sections (.text, .rdata)
        let opt_size: u16 = if is_pe32_plus { 240 } else { 224 };
        write_u16(&mut buf, coff + 16, opt_size);
        write_u16(
            &mut buf,
            coff + 18,
            if is_pe32_plus { 0x0022 } else { 0x2102 },
        );

        // Optional header
        let opt = coff + 20;
        write_u16(
            &mut buf,
            opt,
            if is_pe32_plus {
                PE32_PLUS_MAGIC
            } else {
                PE32_MAGIC
            },
        );
        write_u16(&mut buf, opt + 68, 3); // CUI subsystem
        let dll_chars =
            DLLCHAR_DYNAMIC_BASE | DLLCHAR_HIGH_ENTROPY_VA | DLLCHAR_NX_COMPAT | DLLCHAR_GUARD_CF;
        write_u16(&mut buf, opt + 70, dll_chars);

        let (num_rva_off, dir_off) = if is_pe32_plus {
            (
                opt + PE32_PLUS_NUM_RVA_OFFSET,
                opt + PE32_PLUS_DATA_DIR_OFFSET,
            )
        } else {
            (opt + PE32_NUM_RVA_OFFSET, opt + PE32_DATA_DIR_OFFSET)
        };
        write_u32(&mut buf, num_rva_off, 16);

        // Data directories in .rdata (VA 0x2000, raw 0x0600)
        // Import table at RVA 0x2000 (raw 0x0600)
        write_u32(&mut buf, dir_off + DIR_INDEX_IMPORT * 8, 0x2000);
        write_u32(&mut buf, dir_off + DIR_INDEX_IMPORT * 8 + 4, 40);
        // Resource table at RVA 0x2400 (raw 0x0A00)
        write_u32(&mut buf, dir_off + DIR_INDEX_RESOURCE * 8, 0x2400);
        write_u32(&mut buf, dir_off + DIR_INDEX_RESOURCE * 8 + 4, 0x300);
        // Authenticode Security table at file offset 0x1200, size 0x100
        write_u32(&mut buf, dir_off + DIR_INDEX_SECURITY * 8, 0x1200);
        write_u32(&mut buf, dir_off + DIR_INDEX_SECURITY * 8 + 4, 0x100);
        // Load Config at RVA 0x2200 (raw 0x0800)
        write_u32(&mut buf, dir_off + DIR_INDEX_LOAD_CONFIG * 8, 0x2200);
        write_u32(&mut buf, dir_off + DIR_INDEX_LOAD_CONFIG * 8 + 4, 0x100);

        // Section headers
        let sec = opt + usize::from(opt_size);
        // Section 0: .text
        buf[sec..sec + 5].copy_from_slice(b".text");
        write_u32(&mut buf, sec + 8, 0x200);
        write_u32(&mut buf, sec + 12, 0x1000);
        write_u32(&mut buf, sec + 16, 0x200);
        write_u32(&mut buf, sec + 20, 0x0400);
        write_u32(
            &mut buf,
            sec + 36,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE,
        );

        // Section 1: .rdata (virtual 0x2000..0x2C00, raw 0x0600..0x1200)
        let sec1 = sec + SECTION_HEADER_SIZE;
        buf[sec1..sec1 + 6].copy_from_slice(b".rdata");
        write_u32(&mut buf, sec1 + 8, 0x0C00);
        write_u32(&mut buf, sec1 + 12, 0x2000);
        write_u32(&mut buf, sec1 + 16, 0x0C00);
        write_u32(&mut buf, sec1 + 20, 0x0600);
        write_u32(
            &mut buf,
            sec1 + 36,
            IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        );

        // Import descriptor at raw 0x0600 (RVA 0x2000)
        write_u32(&mut buf, 0x0600, 0x2040); // OriginalFirstThunk
        write_u32(&mut buf, 0x060C, 0x2080); // Name RVA
        write_u32(&mut buf, 0x0610, 0x2040); // FirstThunk
        // DLL name at raw 0x0680 (RVA 0x2080)
        buf[0x0680..0x068D].copy_from_slice(b"KERNEL32.dll\0");
        // Hint/Name at raw 0x06A0 (RVA 0x20A0)
        write_u16(&mut buf, 0x06A0, 1);
        buf[0x06A2..0x06AF].copy_from_slice(b"VirtualAlloc\0");
        // Thunks at raw 0x0640 (RVA 0x2040): 1 named + 1 ordinal + null terminator
        if is_pe32_plus {
            write_u64(&mut buf, 0x0640, 0x20A0);
            write_u64(&mut buf, 0x0648, PE32_PLUS_ORDINAL_FLAG | 0x002A);
            write_u64(&mut buf, 0x0650, 0);
        } else {
            write_u32(&mut buf, 0x0640, 0x20A0);
            write_u32(&mut buf, 0x0644, PE32_ORDINAL_FLAG | 0x002A);
            write_u32(&mut buf, 0x0648, 0);
        }

        // Load Config at raw 0x0800 (RVA 0x2200)
        if is_pe32_plus {
            write_u32(&mut buf, 0x0800, 160);
            write_u32(&mut buf, 0x0800 + 144, IMAGE_GUARD_CF_INSTRUMENTED);
        } else {
            write_u32(&mut buf, 0x0800, 100);
            write_u32(&mut buf, 0x0800 + 68, 7);
            write_u32(&mut buf, 0x0800 + 88, IMAGE_GUARD_CF_INSTRUMENTED);
        }

        // Resource tree at raw 0x0A00 (RVA 0x2400)
        let rsrc = 0x0A00;
        // Level 1 (Type): 1 ID entry = RT_MANIFEST -> subdir at +0x40
        write_u16(&mut buf, rsrc + 14, 1);
        write_u32(&mut buf, rsrc + 16, RT_MANIFEST);
        write_u32(&mut buf, rsrc + 20, RESOURCE_DIR_HIGH_BIT | 0x40);
        // Level 2 (Name/ID): 1 ID entry = 1 -> subdir at +0x80
        write_u16(&mut buf, rsrc + 0x40 + 14, 1);
        write_u32(&mut buf, rsrc + 0x40 + 16, 1);
        write_u32(&mut buf, rsrc + 0x40 + 20, RESOURCE_DIR_HIGH_BIT | 0x80);
        // Level 3 (Lang): 1 ID entry = 1033 -> leaf data entry at +0xC0
        write_u16(&mut buf, rsrc + 0x80 + 14, 1);
        write_u32(&mut buf, rsrc + 0x80 + 16, 1033);
        write_u32(&mut buf, rsrc + 0x80 + 20, 0xC0);

        // Manifest XML with UTF-8 BOM at raw 0x0B00 (RVA 0x2500)
        let manifest_xml = concat!(
            "\u{FEFF}",
            "<assembly><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>",
            "<dpiAwareness>PerMonitorV2</dpiAwareness><longPathAware>true</longPathAware></assembly>"
        );
        let manifest_bytes = manifest_xml.as_bytes();
        buf[0x0B00..0x0B00 + manifest_bytes.len()].copy_from_slice(manifest_bytes);
        write_u32(&mut buf, rsrc + 0xC0, 0x2500);
        write_u32(
            &mut buf,
            rsrc + 0xC4,
            u32::try_from(manifest_bytes.len()).expect("manifest length fits in u32"),
        );

        buf
    }

    #[test]
    fn parses_synthetic_pe32_plus_image() {
        let bytes = build_synthetic_pe(true);
        let summary = parse_pe(&bytes).expect("valid synthetic PE32+");

        assert_eq!(summary.format, PeFormat::Pe32Plus);
        assert_eq!(summary.machine, 0x8664);
        assert!(!summary.is_dll);
        assert_eq!(summary.subsystem, 3);
        assert!(summary.mitigations.dynamic_base);
        assert!(summary.mitigations.high_entropy_va);
        assert!(summary.mitigations.nx_compat);
        assert!(summary.mitigations.guard_cf);
        assert!(summary.has_authenticode);
        assert_eq!(summary.authenticode_size, 0x100);
        assert_eq!(summary.sections.len(), 2);
        assert_eq!(summary.sections[0].name, ".text");
        assert_eq!(summary.sections[1].name, ".rdata");
        assert_eq!(summary.imports.len(), 1);
        assert_eq!(summary.imports[0].dll, "KERNEL32.dll");
        assert_eq!(summary.imports[0].functions, vec!["VirtualAlloc"]);

        let lc = summary.load_config.expect("load config present");
        assert_eq!(lc.size, 160);
        assert_eq!(lc.guard_flags, Some(IMAGE_GUARD_CF_INSTRUMENTED));
        assert_eq!(lc.se_handler_count, None);

        assert!(summary.manifest.present);
        assert_eq!(
            summary.manifest.requested_execution_level.as_deref(),
            Some("asInvoker")
        );
        assert_eq!(summary.manifest.ui_access, Some(false));
        assert_eq!(summary.manifest.dpi_aware.as_deref(), Some("PerMonitorV2"));
        assert!(summary.manifest.long_path_aware);
        assert!(
            !summary
                .manifest
                .raw_xml
                .as_deref()
                .unwrap_or("")
                .starts_with('\u{FEFF}')
        );
    }

    #[test]
    fn parses_synthetic_pe32_dll_with_safeseh() {
        let bytes = build_synthetic_pe(false);
        let summary = parse_pe(&bytes).expect("valid synthetic PE32");

        assert_eq!(summary.format, PeFormat::Pe32);
        assert_eq!(summary.machine, 0x014C);
        assert!(summary.is_dll);
        assert_eq!(summary.imports[0].functions, vec!["VirtualAlloc"]);

        let lc = summary.load_config.expect("load config present");
        assert_eq!(lc.size, 100);
        assert_eq!(lc.se_handler_count, Some(7));
        assert_eq!(lc.guard_flags, Some(IMAGE_GUARD_CF_INSTRUMENTED));
    }

    #[test]
    fn rejects_truncated_and_malformed_inputs() {
        assert!(matches!(parse_pe(&[]), Err(PeError::Truncated(_))));
        assert!(matches!(parse_pe(b"MZ"), Err(PeError::Truncated(_))));

        let bad_magic = vec![0u8; 128];
        assert!(matches!(
            parse_pe(&bad_magic),
            Err(PeError::InvalidMagic(_))
        ));

        let mut bad_lfanew = vec![0u8; 128];
        bad_lfanew[0..2].copy_from_slice(b"MZ");
        write_u32(&mut bad_lfanew, 0x3C, 0xFFFF_0000);
        assert!(matches!(
            parse_pe(&bad_lfanew),
            Err(PeError::InvalidOffset(_))
        ));

        let mut bad_pe_sig = vec![0u8; 128];
        bad_pe_sig[0..2].copy_from_slice(b"MZ");
        write_u32(&mut bad_pe_sig, 0x3C, 0x40);
        bad_pe_sig[0x40..0x44].copy_from_slice(b"NOPE");
        assert!(matches!(
            parse_pe(&bad_pe_sig),
            Err(PeError::InvalidMagic(_))
        ));

        let mut bad_opt_magic = build_synthetic_pe(true);
        write_u16(&mut bad_opt_magic, 0x80 + 24, 0x0107); // ROM image
        assert!(matches!(
            parse_pe(&bad_opt_magic),
            Err(PeError::UnsupportedFormat(0x0107))
        ));
    }

    #[test]
    fn cyclic_resource_directory_terminates_cleanly() {
        let mut bytes = build_synthetic_pe(true);
        // Point Level 2 back to root offset 0 (cycle).
        let rsrc = 0x0A00;
        write_u32(&mut bytes, rsrc + 0x40 + 20, RESOURCE_DIR_HIGH_BIT);
        let summary = parse_pe(&bytes).expect("cyclic resource dir should not fail PE parse");
        assert!(!summary.manifest.present);
    }

    #[test]
    fn out_of_bounds_authenticode_is_not_counted_as_present() {
        let mut bytes = build_synthetic_pe(true);
        let dir_off = 0x80 + 24 + PE32_PLUS_DATA_DIR_OFFSET;
        write_u32(&mut bytes, dir_off + DIR_INDEX_SECURITY * 8, 0x1300);
        write_u32(&mut bytes, dir_off + DIR_INDEX_SECURITY * 8 + 4, 0x500);
        let summary = parse_pe(&bytes).expect("parse succeeds");
        assert!(!summary.has_authenticode);
        assert_eq!(summary.authenticode_size, 0);
    }

    #[test]
    fn rva_to_offset_respects_section_raw_bounds() {
        let sections = vec![SectionInfo {
            name: ".data".to_owned(),
            virtual_address: 0x3000,
            virtual_size: 0x1000,
            raw_offset: 0x400,
            raw_size: 0x200,
            characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        }];
        assert_eq!(rva_to_offset(&sections, 0x3000), Some(0x400));
        assert_eq!(rva_to_offset(&sections, 0x31FF), Some(0x5FF));
        // Inside virtual_size (.bss tail) but outside raw_size -> None.
        assert_eq!(rva_to_offset(&sections, 0x3200), None);
        assert_eq!(rva_to_offset(&sections, 0x2FFF), None);
    }
}
