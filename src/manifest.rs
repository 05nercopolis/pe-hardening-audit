//! Lightweight, zero-dependency, case-insensitive Windows `RT_MANIFEST` `XML` parser.
//!
//! Extracts privilege-elevation (`requestedExecutionLevel`, `uiAccess`), `DPI` awareness
//! (`dpiAwareness` / `dpiAware`), and `longPathAware` settings from embedded application
//! manifests without pulling in an external `XML` crate.

use crate::ManifestAudit;

/// Parsed opening tag location inside an `XML` document.
struct OpenTag<'a> {
    header: &'a str,
    content_start: usize,
    self_closing: bool,
}

/// Parses an embedded Windows application manifest `XML` document into a [`ManifestAudit`].
///
/// The parser is case-insensitive for `XML` element and attribute names, tolerates optional
/// namespace prefixes (such as `asmv2:` or `ws2:`), ignores `XML` comments, and never panics
/// on malformed or truncated markup.
#[must_use]
pub fn parse_manifest_xml(xml: &str) -> ManifestAudit {
    let cleaned = strip_xml_comments(xml);

    let (requested_execution_level, ui_access) =
        find_open_tag(&cleaned, "requestedexecutionlevel", 0).map_or((None, None), |tag| {
            let level = extract_attribute(tag.header, "level")
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty());
            let ui = extract_attribute(tag.header, "uiaccess").and_then(|v| parse_bool_attr(&v));
            (level, ui)
        });

    let dpi_aware = extract_tag_inner_text(&cleaned, "dpiawareness")
        .or_else(|| extract_tag_inner_text(&cleaned, "dpiaware"));

    let long_path_aware = extract_tag_inner_text(&cleaned, "longpathaware")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));

    ManifestAudit {
        present: true,
        requested_execution_level,
        ui_access,
        dpi_aware,
        long_path_aware,
        raw_xml: Some(xml.to_owned()),
    }
}

/// Removes `<!-- ... -->` `XML` comment blocks so commented-out tags are ignored.
fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 4..];
        if let Some(end) = after_open.find("-->") {
            rest = &after_open[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Returns the local name after the last `:` namespace separator, if any.
fn local_tag_name(raw_name: &str) -> &str {
    raw_name.rsplit(':').next().unwrap_or(raw_name)
}

/// Finds the closing `>` of a tag starting at `start`, skipping single- and double-quoted strings.
fn find_tag_end(xml: &str, start: usize) -> Option<usize> {
    let bytes = xml.as_bytes();
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            Some(_) | None => {}
        }
        i += 1;
    }
    None
}

/// Finds the first opening `XML` tag at or after `start` matching `local_name` case-insensitively.
fn find_open_tag<'a>(xml: &'a str, local_name: &str, mut pos: usize) -> Option<OpenTag<'a>> {
    let bytes = xml.as_bytes();
    while pos < bytes.len() {
        let rel_lt = xml[pos..].find('<')?;
        let tag_start = pos + rel_lt;
        let after_lt = tag_start + 1;
        if after_lt >= bytes.len() {
            return None;
        }

        let first = bytes[after_lt];
        if first == b'/' || first == b'!' || first == b'?' {
            pos = after_lt;
            continue;
        }

        let tag_end = find_tag_end(xml, after_lt)?;

        let mut name_end = after_lt;
        while name_end < tag_end {
            let b = bytes[name_end];
            if b.is_ascii_whitespace() || b == b'/' || b == b'>' {
                break;
            }
            name_end += 1;
        }

        let raw_name = &xml[after_lt..name_end];
        if local_tag_name(raw_name).eq_ignore_ascii_case(local_name) {
            let header = &xml[tag_start..=tag_end];
            let inner_before_gt = xml[after_lt..tag_end].trim_end();
            let self_closing = inner_before_gt.ends_with('/');
            return Some(OpenTag {
                header,
                content_start: tag_end + 1,
                self_closing,
            });
        }

        pos = tag_end + 1;
    }
    None
}

/// Finds the byte offset of the matching `</...local_name...>` closing tag starting from `pos`.
fn find_closing_tag(xml: &str, local_name: &str, mut pos: usize) -> Option<usize> {
    while pos < xml.len() {
        let rel = xml[pos..].find("</")?;
        let close_start = pos + rel;
        let name_start = close_start + 2;
        let close_end = find_tag_end(xml, name_start)?;
        let raw_name = xml[name_start..close_end].trim();
        if local_tag_name(raw_name).eq_ignore_ascii_case(local_name) {
            return Some(close_start);
        }
        pos = close_end + 1;
    }
    None
}

/// Extracts trimmed inner text of the first non-empty element matching `local_name`.
fn extract_tag_inner_text(xml: &str, local_name: &str) -> Option<String> {
    let mut search_from = 0;
    while let Some(open) = find_open_tag(xml, local_name, search_from) {
        if open.self_closing {
            search_from = open.content_start;
            continue;
        }
        let close_start = find_closing_tag(xml, local_name, open.content_start)?;
        let inner = xml[open.content_start..close_start].trim();
        if !inner.is_empty() {
            return Some(inner.to_owned());
        }
        search_from = close_start + 2;
    }
    None
}

/// Extracts the value of attribute `attr_name` (case-insensitive) from an opening tag header.
fn extract_attribute(tag_header: &str, attr_name: &str) -> Option<String> {
    let bytes = tag_header.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }

    // Advance past `<` and the element name.
    let mut i = 1;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' && bytes[i] != b'>'
    {
        i += 1;
    }

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'/' || bytes[i] == b'>' {
            break;
        }

        let name_start = i;
        while i < bytes.len() && !is_attr_delimiter(bytes[i]) {
            i += 1;
        }
        if i == name_start {
            // Skip unexpected delimiter character safely along a UTF-8 boundary.
            let step = tag_header[i..].chars().next().map_or(1, char::len_utf8);
            i += step;
            continue;
        }
        let name = &tag_header[name_start..i];

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // consume '='

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1; // consume opening quote

        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let value = &tag_header[val_start..i];
        i += 1; // consume closing quote

        if name.eq_ignore_ascii_case(attr_name) {
            return Some(value.to_owned());
        }
    }

    None
}

/// Returns `true` if `b` terminates an `XML` attribute name.
const fn is_attr_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace() || b == b'=' || b == b'/' || b == b'>' || b == b'"' || b == b'\''
}

/// Parses `"true"` / `"false"` case-insensitively into `Option<bool>`.
fn parse_bool_attr(value: &str) -> Option<bool> {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_modern_windows_manifest() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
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
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>"#;

        let audit = parse_manifest_xml(xml);
        assert!(audit.present);
        assert_eq!(
            audit.requested_execution_level.as_deref(),
            Some("asInvoker")
        );
        assert_eq!(audit.ui_access, Some(false));
        assert_eq!(audit.dpi_aware.as_deref(), Some("PerMonitorV2, PerMonitor"));
        assert!(audit.long_path_aware);
        assert_eq!(audit.raw_xml.as_deref(), Some(xml));
    }

    #[test]
    fn parses_case_insensitive_single_quoted_and_namespaced_tags() {
        let xml = r"<assembly>
  <asmv2:RequestedExecutionLevel LEVEL = 'requireAdministrator' UIACCESS = 'TRUE' />
  <ws2:DpiAware> true/pm </ws2:DpiAware>
  <ws2:LONGPATHAWARE>TRUE</ws2:LONGPATHAWARE>
</assembly>";

        let audit = parse_manifest_xml(xml);
        assert!(audit.present);
        assert_eq!(
            audit.requested_execution_level.as_deref(),
            Some("requireAdministrator")
        );
        assert_eq!(audit.ui_access, Some(true));
        assert_eq!(audit.dpi_aware.as_deref(), Some("true/pm"));
        assert!(audit.long_path_aware);
    }

    #[test]
    fn ignores_commented_out_elements() {
        let xml = r#"<assembly>
  <!-- <requestedExecutionLevel level="requireAdministrator" uiAccess="true" /> -->
  <!-- <longPathAware>true</longPathAware> -->
  <requestedExecutionLevel level="highestAvailable" uiAccess="false" />
</assembly>"#;

        let audit = parse_manifest_xml(xml);
        assert!(audit.present);
        assert_eq!(
            audit.requested_execution_level.as_deref(),
            Some("highestAvailable")
        );
        assert_eq!(audit.ui_access, Some(false));
        assert!(!audit.long_path_aware);
        assert!(audit.dpi_aware.is_none());
    }

    #[test]
    fn handles_dpi_awareness_fallback_and_false_long_path() {
        let xml = r"<assembly>
  <dpiAwareness />
  <dpiAware>true</dpiAware>
  <longPathAware>false</longPathAware>
</assembly>";

        let audit = parse_manifest_xml(xml);
        assert!(audit.present);
        assert_eq!(audit.dpi_aware.as_deref(), Some("true"));
        assert!(!audit.long_path_aware);
        assert!(audit.requested_execution_level.is_none());
        assert!(audit.ui_access.is_none());
    }

    #[test]
    fn handles_malformed_and_unicode_input_without_panicking() {
        let samples = [
            "",
            "<requestedExecutionLevel level=\"unterminated",
            "<requestedExecutionLevel note=\"a>b\" level=\"asInvoker\" uiAccess=\"maybe\" />",
            "<!-- unclosed comment <requestedExecutionLevel level=\"requireAdministrator\"/>",
            "<assembly>日本語<requestedExecutionLevel 名前=\"値\" level=\"asInvoker\"/></assembly>",
            "<<<===>>>\"\"''",
        ];

        for sample in samples {
            let audit = parse_manifest_xml(sample);
            assert!(audit.present);
            assert_eq!(audit.raw_xml.as_deref(), Some(sample));
        }

        let quoted_gt = parse_manifest_xml(
            "<requestedExecutionLevel note=\"a>b\" level=\"asInvoker\" uiAccess=\"maybe\" />",
        );
        assert_eq!(
            quoted_gt.requested_execution_level.as_deref(),
            Some("asInvoker")
        );
        assert_eq!(quoted_gt.ui_access, None);
    }
}
