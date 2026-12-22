//! `SARIF` 2.1.0 report formatter for `CI` release gates and GitHub Code Scanning.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{AuditReport, Finding};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_NAME: &str = "pe-hardening-audit";
const TOOL_INFO_URI: &str = "https://github.com/05nercopolis/pe-hardening-audit";

/// Converts an [`AuditReport`] into a `SARIF` 2.1.0 JSON document.
#[must_use]
pub fn report_to_sarif(report: &AuditReport) -> Value {
    let rules = build_rules(&report.findings);
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| build_result(report, finding))
        .collect();

    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules
                    }
                },
                "results": results
            }
        ]
    })
}

fn build_rules(findings: &[Finding]) -> Vec<Value> {
    let mut rule_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    for finding in findings {
        rule_map.entry(finding.rule_id.as_str()).or_insert_with(|| {
            let description = rule_short_description(&finding.rule_id).unwrap_or(&finding.message);
            (finding.severity.as_sarif_level(), description)
        });
    }

    rule_map
        .into_iter()
        .map(|(rule_id, (level, description))| {
            json!({
                "id": rule_id,
                "shortDescription": {
                    "text": description
                },
                "defaultConfiguration": {
                    "level": level
                }
            })
        })
        .collect()
}

fn build_result(report: &AuditReport, finding: &Finding) -> Value {
    let artifact_uri = if finding.target.is_empty() {
        report.target.as_str()
    } else {
        finding.target.as_str()
    };

    json!({
        "ruleId": finding.rule_id,
        "level": finding.severity.as_sarif_level(),
        "message": {
            "text": finding.message
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": artifact_uri
                    }
                },
                "logicalLocations": [
                    {
                        "fullyQualifiedName": finding.location
                    }
                ]
            }
        ],
        "properties": {
            "severity": finding.severity,
            "evidence": finding.evidence
        }
    })
}

fn rule_short_description(rule_id: &str) -> Option<&'static str> {
    match rule_id {
        "PE-MIT-001" => Some("ASLR (DYNAMIC_BASE) disabled"),
        "PE-MIT-002" => Some("64-bit High-Entropy ASLR (HIGH_ENTROPY_VA) disabled"),
        "PE-MIT-003" => Some("DEP/NX (NX_COMPAT) disabled"),
        "PE-MIT-004" => Some("Control Flow Guard (GUARD_CF) missing or uninstrumented"),
        "PE-MIT-005" => Some("32-bit PE missing NO_SEH and SafeSEH handler table"),
        "PE-SEC-001" => Some("Writable and executable (W+X) PE section"),
        "PE-SIG-001" => Some("Missing Authenticode security directory"),
        "PE-MAN-001" => Some("Embedded manifest requests elevated execution level"),
        "PE-MAN-002" => Some("Embedded manifest enables UIPI bypass (uiAccess=true)"),
        "PE-IMP-001" => Some("Imports high-risk process-injection or execution Win32 API"),
        "PE-IMP-002" => Some("Imports dynamic DLL loading Win32 API"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ManifestAudit, MitigationFlags, PeFormat, PeSummary, Severity};

    fn empty_summary() -> PeSummary {
        PeSummary {
            format: PeFormat::Pe32Plus,
            machine: 0x8664,
            is_dll: false,
            subsystem: 3,
            dll_characteristics: 0,
            mitigations: MitigationFlags::default(),
            has_authenticode: false,
            authenticode_size: 0,
            sections: Vec::new(),
            imports: Vec::new(),
            load_config: None,
            manifest: ManifestAudit::default(),
        }
    }

    #[test]
    fn sarif_deduplicates_and_sorts_rules_and_maps_results() {
        let report = AuditReport {
            target: "bin/sample.exe".to_owned(),
            passed: false,
            summary: empty_summary(),
            findings: vec![
                Finding {
                    rule_id: "PE-SEC-001".to_owned(),
                    severity: Severity::Critical,
                    target: "bin/sample.exe".to_owned(),
                    location: "section:.rwx1".to_owned(),
                    message: "Section .rwx1 is W+X.".to_owned(),
                    evidence: "characteristics=0xe0000020".to_owned(),
                },
                Finding {
                    rule_id: "PE-IMP-001".to_owned(),
                    severity: Severity::High,
                    target: "bin/sample.exe".to_owned(),
                    location: "import:KERNEL32.dll!VirtualAllocEx".to_owned(),
                    message: "High-risk import VirtualAllocEx.".to_owned(),
                    evidence: "KERNEL32.dll!VirtualAllocEx".to_owned(),
                },
                Finding {
                    rule_id: "PE-SEC-001".to_owned(),
                    severity: Severity::Critical,
                    target: "bin/sample.exe".to_owned(),
                    location: "section:.rwx2".to_owned(),
                    message: "Section .rwx2 is W+X.".to_owned(),
                    evidence: "characteristics=0xe0000020".to_owned(),
                },
            ],
        };

        let sarif = report_to_sarif(&report);
        assert_eq!(sarif["version"], "2.1.0");
        assert!(
            sarif["$schema"]
                .as_str()
                .is_some_and(|s| s.contains("sarif-2.1.0"))
        );

        let driver = &sarif["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "pe-hardening-audit");
        assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            driver["informationUri"],
            "https://github.com/05nercopolis/pe-hardening-audit"
        );

        let rules = driver["rules"].as_array().expect("rules array");
        let rule_ids: Vec<&str> = rules
            .iter()
            .filter_map(|rule| rule["id"].as_str())
            .collect();
        assert_eq!(rule_ids, vec!["PE-IMP-001", "PE-SEC-001"]);

        let results = sarif["runs"][0]["results"]
            .as_array()
            .expect("results array");
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["ruleId"], "PE-SEC-001");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[0]["message"]["text"], "Section .rwx1 is W+X.");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "bin/sample.exe"
        );
        assert_eq!(
            results[0]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
            "section:.rwx1"
        );
        assert_eq!(results[0]["properties"]["severity"], "critical");
        assert_eq!(
            results[0]["properties"]["evidence"],
            "characteristics=0xe0000020"
        );
    }
}
