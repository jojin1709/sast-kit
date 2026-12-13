//! Command-line interface: `scanner scan --path <DIR> --rules <DIR> ...`

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};

use crate::analysis::rules::load_rules;
use crate::analysis::taint::{Finding, analyze_module};
use crate::analysis::{AuthConfig, RouteInfo, extract_routes_full};
use crate::ir::lower_module;
use crate::parser::{ParseReport, collect_python_files, parse_files};

#[derive(Debug, Parser)]
#[command(
    name = "scanner",
    version,
    about = "Python SAST scanner for Flask and FastAPI apps"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan a directory of Python files.
    Scan(ScanArgs),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    #[value(name = "terminal")]
    #[default]
    Terminal,
    #[value(name = "sarif")]
    Sarif,
}

#[derive(Debug, clap::Args)]
pub struct ScanArgs {
    /// Directory (or single .py file) to scan.
    #[arg(long)]
    pub path: PathBuf,
    /// Directory containing the rule definitions.
    #[arg(long)]
    pub rules: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Terminal)]
    pub format: Format,
    /// Write the report to this file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

/// Run the CLI and return the process exit code:
/// 0 = no findings, 1 = findings, 2 = scanner error (handled by `main`).
pub fn execute(cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Scan(args) => scan(args),
    }
}

fn scan(args: ScanArgs) -> Result<u8> {
    if !args.path.exists() {
        bail!("path does not exist: {}", args.path.display());
    }
    if !args.rules.is_dir() {
        bail!(
            "rules path is not an existing directory: {}",
            args.rules.display()
        );
    }
    // Invalid rules are a scanner error (exit 2 via main), named by file.
    let rules = load_rules(&args.rules)?;

    let files = collect_python_files(&args.path)
        .with_context(|| format!("failed to collect files under {}", args.path.display()))?;
    if files.is_empty() {
        bail!("no Python files found under {}", args.path.display());
    }
    let report = parse_files(&files);

    for file in &report.parsed {
        for (line, column) in file.error_positions() {
            eprintln!(
                "[parse-warning] {}:{line}:{column}: parse error, file partially parsed and kept for analysis",
                file.path().display()
            );
        }
        if let Some((line, column)) = file.truncated_at() {
            eprintln!(
                "[depth-warning] {}:{line}:{column}: parse-tree traversal hit depth cap; error positions past the cap may be missing",
                file.path().display()
            );
        }
    }
    for skipped in &report.skipped {
        eprintln!("[skipped] {skipped}");
    }

    let mut unknown_ops: usize = 0;
    let mut unknown_by_kind: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    let mut routes: Vec<RouteInfo> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut sources: HashMap<PathBuf, String> = HashMap::new();
    for file in &report.parsed {
        sources.insert(file.path().to_path_buf(), file.source().to_string());
        let lowered = lower_module(file);
        for warning in lowered.depth_warnings() {
            eprintln!(
                "[depth-warning] {}:{}:{}: {}",
                warning.span.path.display(),
                warning.span.start_line(),
                warning.span.start_column(),
                warning.context
            );
        }
        unknown_ops += lowered.unknown_ops();
        for (kind, count) in lowered.unknown_by_kind() {
            *unknown_by_kind.entry(kind).or_insert(0) += count;
        }

        // Auth names are configurable via AuthConfig at the API level;
        // wiring them to user configuration arrives with the rules
        // schema in Phase 4, so the scan path uses defaults until then.
        let extraction = extract_routes_full(file, &AuthConfig::default());
        if extraction.truncated {
            eprintln!(
                "[depth-warning] {}:1:1: route extraction hit depth cap; routes past the cap may be missing",
                file.path().display()
            );
        }
        routes.extend(extraction.routes);
        findings.extend(analyze_module(file, &rules));
    }
    routes.sort_by(|a, b| {
        a.span
            .path
            .cmp(&b.span.path)
            .then(a.span.start_byte.cmp(&b.span.start_byte))
            .then(a.method.cmp(&b.method))
    });

    let output = match args.format {
        Format::Terminal => render_terminal(
            &files,
            &report,
            unknown_ops,
            &args.path,
            &TerminalData {
                routes: &routes,
                findings: &findings,
                sources: &sources,
                unknown_by_kind: &unknown_by_kind,
            },
        ),
        Format::Sarif => crate::report::render_sarif(&findings, &rules, &args.path, &sources)?,
    };

    match &args.output {
        Some(path) => {
            std::fs::write(path, &output)
                .with_context(|| format!("failed to write {}", path.display()))?;
        }
        None => {
            let mut stdout = std::io::stdout().lock();
            write!(stdout, "{output}").context("failed to write to stdout")?;
        }
    }

    // Partially parsed files warn above and stay in the analysis set.
    // Skipped files (unreadable / no tree) make the scan a scanner
    // error rather than a clean-looking result.
    if !report.skipped.is_empty() {
        bail!(
            "{} file(s) skipped; scan is incomplete (see warnings above)",
            report.skipped.len()
        );
    }
    // Notes (public login/register endpoints) alone never fail the scan.
    Ok(if findings.iter().any(|f| !f.is_note) {
        1
    } else {
        0
    })
}

struct TerminalData<'a> {
    routes: &'a [RouteInfo],
    findings: &'a [Finding],
    sources: &'a HashMap<PathBuf, String>,
    unknown_by_kind: &'a std::collections::BTreeMap<String, usize>,
}

fn render_terminal(
    files: &[PathBuf],
    report: &ParseReport,
    unknown_ops: usize,
    scan_root: &std::path::Path,
    data: &TerminalData<'_>,
) -> String {
    let routes = data.routes;
    let findings = data.findings;
    let sources = data.sources;
    let unknown_by_kind = data.unknown_by_kind;
    let mut out = format!(
        "Scanned {} Python file(s).\nParsed successfully: {}\nPartially parsed: {}\nSkipped: {}\nUnknown ops: {}\n",
        files.len(),
        report.cleanly_parsed_count(),
        report.partially_parsed_count(),
        report.skipped.len(),
        unknown_ops,
    );
    if !unknown_by_kind.is_empty() {
        out.push_str("Unknown ops by kind:\n");
        let mut grouped: Vec<(&String, &usize)> = unknown_by_kind.iter().collect();
        grouped.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        for (kind, count) in grouped {
            out.push_str(&format!("  {kind}: {count}\n"));
        }
    }
    if !routes.is_empty() {
        out.push_str("\nRoutes:\n");
        out.push_str(&format!(
            "{:<8} {:<28} {:<24} {}\n",
            "Method", "Path", "Handler", "Auth"
        ));
        for route in routes {
            out.push_str(&format!(
                "{:<8} {:<28} {:<24} {}\n",
                route.method, route.path, route.handler, route.auth
            ));
        }
    }
    let note_count = findings.iter().filter(|f| f.is_note).count();
    let normal_count = findings.len() - note_count;
    if note_count > 0 {
        out.push_str(&format!(
            "\nFindings: {normal_count} ({note_count} notes)\n"
        ));
    } else {
        out.push_str(&format!("\nFindings: {normal_count}\n"));
    }
    for finding in findings {
        let source = sources.get(&finding.span.path).map(String::as_str);
        out.push_str(&crate::report::render_finding(finding, source, scan_root));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_render_counts_files() {
        let report = ParseReport::default();
        let files = vec![PathBuf::from("a.py"), PathBuf::from("b.py")];
        let text = render_terminal(
            &files,
            &report,
            3,
            std::path::Path::new("."),
            &TerminalData {
                routes: &[],
                findings: &[],
                sources: &HashMap::new(),
                unknown_by_kind: &std::collections::BTreeMap::new(),
            },
        );
        assert!(text.contains("Scanned 2 Python file(s)."));
        assert!(text.contains("Parsed successfully: 0"));
        assert!(text.contains("Partially parsed: 0"));
        assert!(text.contains("Skipped: 0"));
        assert!(text.contains("Unknown ops: 3"));
        assert!(!text.contains("Routes:"));
    }

    #[test]
    fn terminal_render_prints_route_table() {
        let report = ParseReport::default();
        let files = vec![PathBuf::from("app.py")];
        let routes = vec![RouteInfo {
            method: "POST".to_string(),
            path: "/users".to_string(),
            handler: "create_user".to_string(),
            auth: crate::analysis::AuthStatus::Unprotected,
            sources: Vec::new(),
            span: crate::ir::Span {
                path: PathBuf::from("app.py"),
                start_byte: 0,
                end_byte: 1,
                start_row: 0,
                start_column: 0,
                end_row: 0,
                end_column: 1,
            },
            decorator_line: 1,
        }];
        let text = render_terminal(
            &files,
            &report,
            0,
            std::path::Path::new("."),
            &TerminalData {
                routes: &routes,
                findings: &[],
                sources: &HashMap::new(),
                unknown_by_kind: &std::collections::BTreeMap::new(),
            },
        );
        assert!(text.contains("Routes:"));
        assert!(text.contains("Method"));
        assert!(text.contains("POST"));
        assert!(text.contains("/users"));
        assert!(text.contains("create_user"));
        assert!(text.contains("Unprotected"));
    }

    #[test]
    fn sarif_render_is_valid_2_1_0_shape() {
        let text =
            crate::report::render_sarif(&[], &[], std::path::Path::new("."), &HashMap::new())
                .expect("sarif should render");
        let value: serde_json::Value =
            serde_json::from_str(&text).expect("sarif should be valid json");
        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["runs"][0]["tool"]["driver"]["name"], "scanner");
        assert_eq!(value["runs"][0]["results"], serde_json::json!([]));
    }
}
