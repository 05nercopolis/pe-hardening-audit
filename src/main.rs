//! Command-line interface for `pe-hardening-audit`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pe_hardening_audit::{audit_pe_file, parse_pe, report_to_sarif};

const USAGE: &str = "\
pe-hardening-audit - Static Windows PE/DLL hardening and SARIF 2.1.0 auditor

USAGE:
    pe-hardening-audit scan <path> [--format json|sarif]
    pe-hardening-audit inspect <path>
    pe-hardening-audit --help | -h | help
    pe-hardening-audit --version | -V

COMMANDS:
    scan       Audit a PE binary and emit JSON (default) or SARIF 2.1.0 output.
               Exits 0 if passed, 1 on blocking findings, 2 on error.
    inspect    Parse a PE binary and emit its structural JSON summary.
               Exits 0 on success, 2 on error.
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Sarif,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Scan { path: PathBuf, format: OutputFormat },
    Inspect { path: PathBuf },
    Help,
    Version,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(&args) {
        Ok(Command::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("pe-hardening-audit {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Scan { path, format }) => run_scan(&path, format),
        Ok(Command::Inspect { path }) => run_inspect(&path),
        Err(err) => {
            eprintln!("error: {err}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err("missing command".to_owned());
    };

    match first.as_str() {
        "-h" | "--help" => {
            if rest.is_empty() {
                Ok(Command::Help)
            } else {
                Err(format!("unexpected argument `{}`", rest[0]))
            }
        }
        "help" => match rest {
            [] => Ok(Command::Help),
            [sub] if matches!(sub.as_str(), "scan" | "inspect") => Ok(Command::Help),
            [other, ..] => Err(format!("unknown help topic `{other}`")),
        },
        "-V" | "--version" => {
            if rest.is_empty() {
                Ok(Command::Version)
            } else {
                Err(format!("unexpected argument `{}`", rest[0]))
            }
        }
        "scan" => parse_scan_args(rest),
        "inspect" => parse_inspect_args(rest),
        other => Err(format!("unknown command `{other}`")),
    }
}

fn parse_scan_args(args: &[String]) -> Result<Command, String> {
    let mut path: Option<PathBuf> = None;
    let mut format = OutputFormat::Json;
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        } else if arg == "--format" {
            idx += 1;
            let value = args
                .get(idx)
                .ok_or_else(|| "missing value for `--format`".to_owned())?;
            format = parse_format(value)?;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            format = parse_format(value)?;
        } else if arg.starts_with('-') {
            return Err(format!("unknown option `{arg}` for `scan`"));
        } else if path.is_some() {
            return Err(format!("unexpected positional argument `{arg}`"));
        } else {
            path = Some(PathBuf::from(arg));
        }
        idx += 1;
    }

    let path = path.ok_or_else(|| "missing required <path> argument for `scan`".to_owned())?;
    Ok(Command::Scan { path, format })
}

fn parse_inspect_args(args: &[String]) -> Result<Command, String> {
    let mut path: Option<PathBuf> = None;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option `{arg}` for `inspect`"));
        }
        if path.is_some() {
            return Err(format!("unexpected positional argument `{arg}`"));
        }
        path = Some(PathBuf::from(arg));
    }

    let path = path.ok_or_else(|| "missing required <path> argument for `inspect`".to_owned())?;
    Ok(Command::Inspect { path })
}

fn parse_format(value: &str) -> Result<OutputFormat, String> {
    match value {
        "json" => Ok(OutputFormat::Json),
        "sarif" => Ok(OutputFormat::Sarif),
        _ => Err(format!(
            "invalid format `{value}`: expected `json` or `sarif`"
        )),
    }
}

fn run_scan(path: &Path, format: OutputFormat) -> ExitCode {
    let report = match audit_pe_file(path) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let serialized = match format {
        OutputFormat::Json => serde_json::to_string_pretty(&report),
        OutputFormat::Sarif => serde_json::to_string_pretty(&report_to_sarif(&report)),
    };

    match serialized {
        Ok(output) => println!("{output}"),
        Err(err) => {
            eprintln!("error: failed to serialize report: {err}");
            return ExitCode::from(2);
        }
    }

    if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_inspect(path: &Path) -> ExitCode {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: failed to read `{}`: {err}", path.display());
            return ExitCode::from(2);
        }
    };

    let summary = match parse_pe(&bytes) {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match serde_json::to_string_pretty(&summary) {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: failed to serialize PE summary: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(raw: &[&str]) -> Vec<String> {
        raw.iter().copied().map(str::to_owned).collect()
    }

    #[test]
    fn parses_scan_and_inspect_commands() {
        assert_eq!(
            parse_args(&to_args(&["scan", "app.exe"])),
            Ok(Command::Scan {
                path: PathBuf::from("app.exe"),
                format: OutputFormat::Json,
            })
        );
        assert_eq!(
            parse_args(&to_args(&["scan", "app.exe", "--format", "sarif"])),
            Ok(Command::Scan {
                path: PathBuf::from("app.exe"),
                format: OutputFormat::Sarif,
            })
        );
        assert_eq!(
            parse_args(&to_args(&["scan", "--format=sarif", "app.exe"])),
            Ok(Command::Scan {
                path: PathBuf::from("app.exe"),
                format: OutputFormat::Sarif,
            })
        );
        assert_eq!(
            parse_args(&to_args(&["inspect", "app.dll"])),
            Ok(Command::Inspect {
                path: PathBuf::from("app.dll"),
            })
        );
    }

    #[test]
    fn parses_help_and_version_flags() {
        for flag in ["--help", "-h", "help"] {
            assert_eq!(parse_args(&to_args(&[flag])), Ok(Command::Help));
        }
        for flag in ["--version", "-V"] {
            assert_eq!(parse_args(&to_args(&[flag])), Ok(Command::Version));
        }
    }

    #[test]
    fn rejects_invalid_commands_and_flags() {
        assert!(parse_args(&to_args(&[])).is_err());
        assert!(parse_args(&to_args(&["bogus"])).is_err());
        assert!(parse_args(&to_args(&["scan"])).is_err());
        assert!(parse_args(&to_args(&["scan", "a.exe", "--format", "xml"])).is_err());
        assert!(parse_args(&to_args(&["scan", "a.exe", "--unknown"])).is_err());
        assert!(parse_args(&to_args(&["inspect"])).is_err());
        assert!(parse_args(&to_args(&["inspect", "a.exe", "--bad"])).is_err());
    }
}
