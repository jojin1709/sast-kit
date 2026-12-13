//! Phase 5 reports: terminal traces with miette snippets and SARIF 2.1.0.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::Result;
use miette::{Diagnostic, GraphicalReportHandler, LabeledSpan, Severity, SourceSpan};

use crate::analysis::rules::Rule;
use crate::analysis::taint::Finding;
use crate::ir::Span;

#[derive(Debug)]
struct SnippetDiagnostic {
    message: String,
    code: String,
    severity: Severity,
    source: String,
    labels: Vec<LabeledSpan>,
}

impl fmt::Display for SnippetDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for SnippetDiagnostic {}

impl Diagnostic for SnippetDiagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        Some(Box::new(self.code.clone()))
    }

    fn severity(&self) -> Option<Severity> {
        Some(self.severity)
    }

    fn source_code(&self) -> Option<&dyn miette::SourceCode> {
        Some(&self.source)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        Some(Box::new(self.labels.iter().cloned()))
    }
}

/// Byte range of the first line of `span` within `source` (at least 1 byte).
/// Boundaries are adjusted to char boundaries so arbitrary spans can never
/// panic on slicing.
fn first_line_range(span: &Span, source: &str) -> (usize, usize) {
    let mut start = span.start_byte.min(source.len());
    while start < source.len() && !source.is_char_boundary(start) {
        start += 1;
    }
    let rest = &source[start..];
    let line_len = rest.find('\n').unwrap_or(rest.len());
    let span_len = span.end_byte.saturating_sub(span.start_byte);
    let mut len = span_len.min(line_len).max(1).min(source.len() - start);
    while len > 0 && !source.is_char_boundary(start + len) {
        len -= 1;
    }
    (start, len.max(1))
}

/// 1-based character column of a byte offset within its line.
fn char_column(source: &str, byte: usize) -> usize {
    let mut byte = byte.min(source.len());
    while byte > 0 && !source.is_char_boundary(byte) {
        byte -= 1;
    }
    let line_start = source[..byte].rfind('\n').map(|i| i + 1).unwrap_or(0);
    source[line_start..byte].chars().count() + 1
}

fn slice_source(source: &str, start: usize, end: usize) -> &str {
    let mut start = start.min(source.len());
    while start < source.len() && !source.is_char_boundary(start) {
        start += 1;
    }
    let mut end = end.min(source.len()).max(start);
    while end > start && !source.is_char_boundary(end) {
        end -= 1;
    }
    &source[start..end]
}

fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip ESC [ ... final-letter sequences.
            let next = chars.next();
            if next == Some('[') {
                for nc in chars.by_ref() {
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else if let Some(other) = next {
                out.push(other);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn render_snippet(finding: &Finding, source: &str) -> Option<String> {
    let (sink_start, sink_len) = first_line_range(&finding.span, source);
    if sink_start >= source.len() {
        return None;
    }
    let mut labels = Vec::new();
    if let Some(trace) = &finding.taint
        && trace.origin_span.start_byte != finding.span.start_byte
    {
        // The first propagation step is the actual source read/parameter
        // site (the canonical origin span may be the whole handler).
        let source_span = trace
            .steps
            .first()
            .map(|s| &s.span)
            .unwrap_or(&trace.origin_span);
        let (ostart, olen) = first_line_range(source_span, source);
        let overlaps_sink = ostart < sink_start + sink_len && sink_start < ostart + olen;
        if ostart < source.len() && !overlaps_sink {
            labels.push(LabeledSpan::new_with_span(
                Some(format!("source: {}", trace.origin_name)),
                SourceSpan::new(ostart.into(), olen),
            ));
        }
    }
    labels.push(LabeledSpan::new_with_span(
        Some("sink".to_string()),
        SourceSpan::new(sink_start.into(), sink_len),
    ));
    let severity = if finding.taint.is_some() {
        Severity::Error
    } else {
        Severity::Warning
    };
    let diagnostic = SnippetDiagnostic {
        message: finding.message.clone(),
        code: finding.rule_id.clone(),
        severity,
        source: source.to_string(),
        labels,
    };
    let mut rendered = String::new();
    let handler = GraphicalReportHandler::new().with_width(100);
    if handler
        .render_report(&mut rendered, &diagnostic as &dyn Diagnostic)
        .is_err()
    {
        return Some(fallback_snippet(finding, source, sink_start));
    }
    let cleaned = strip_ansi(rendered.trim());
    if cleaned.is_empty() {
        Some(fallback_snippet(finding, source, sink_start))
    } else {
        Some(cleaned)
    }
}

/// Plain-text snippet used when the graphical renderer fails, so a
/// finding never silently loses its source context.
fn fallback_snippet(finding: &Finding, source: &str, sink_start: usize) -> String {
    let line_number = finding.span.start_line();
    let line = source
        .lines()
        .nth(line_number.saturating_sub(1))
        .unwrap_or("");
    let column = char_column(source, sink_start);
    format!(
        "{} | {line}\n{} | {}^\n    sink",
        line_number,
        line_number,
        " ".repeat(column.saturating_sub(1))
    )
}

/// One finding as terminal text: headline, route, taint trace, snippet.
pub fn render_finding(finding: &Finding, source: Option<&str>) -> String {
    let start_column = source
        .map(|s| char_column(s, finding.span.start_byte))
        .unwrap_or_else(|| finding.span.start_column());
    let note_prefix = if finding.is_note { "[note] " } else { "" };
    let mut out = format!(
        "{note_prefix}{}:{}:{}: {}: {}\n",
        finding.span.path.display(),
        finding.span.start_line(),
        start_column,
        finding.rule_id,
        finding.message
    );
    if let Some(route) = &finding.route {
        out.push_str(&format!("  route: {route}\n"));
    }
    if let Some(trace) = &finding.taint {
        let mut parts = vec![format!(
            "{} ({}:{})",
            trace.origin_name,
            trace.origin_span.path.display(),
            trace.origin_span.start_line()
        )];
        for step in trace.steps.iter().skip(1) {
            parts.push(format!(
                "{} ({}:{})",
                step.description,
                step.span.path.display(),
                step.span.start_line()
            ));
        }
        out.push_str(&format!("  taint: {}\n", parts.join(" -> ")));
    }
    if let Some(source) = source
        && let Some(snippet) = render_snippet(finding, source)
    {
        for line in snippet.lines() {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn cwe_tags(rule: &Rule) -> Vec<String> {
    match rule.file.cwe {
        Some(cwe) => vec!["security".to_string(), format!("cwe-{cwe}")],
        None => vec!["security".to_string()],
    }
}

fn security_severity(rule: &Rule) -> String {
    rule.file
        .security_severity
        .clone()
        .unwrap_or_else(|| "5.0".to_string())
}

fn encode_uri_component(part: &str) -> String {
    let mut out = String::new();
    for byte in part.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn relative_uri(path: &Path, root: &Path) -> String {
    let target: &Path = match path.strip_prefix(root) {
        Ok(rel) => rel,
        Err(_) => path.file_name().map(Path::new).unwrap_or(path),
    };
    let mut parts: Vec<String> = Vec::new();
    for component in target.components() {
        match component {
            std::path::Component::Normal(part) => {
                parts.push(encode_uri_component(&part.to_string_lossy()));
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => parts.push("..".to_string()),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    if parts.is_empty() {
        path.file_name()
            .map(|name| encode_uri_component(&name.to_string_lossy()))
            .unwrap_or_else(|| path.display().to_string())
    } else {
        parts.join("/")
    }
}

fn normalized_sink_code(finding: &Finding, sources: &HashMap<PathBuf, String>) -> String {
    if let Some(source) = sources.get(&finding.span.path) {
        let line = source
            .lines()
            .nth(finding.span.start_line().saturating_sub(1))
            .unwrap_or("");
        let collapsed: Vec<&str> = line.split_whitespace().collect();
        return collapsed.join(" ");
    }
    String::new()
}

/// FNV-1a 64-bit fingerprint over rule id, scan-root-relative URI, handler function,
/// origin, route, normalized sink code, and an occurrence index among
/// otherwise-identical findings. Line numbers are excluded, so moving
/// code within a file keeps the same fingerprint.
fn fingerprint(
    finding: &Finding,
    uri: &str,
    sources: &HashMap<PathBuf, String>,
    occurrence: usize,
) -> String {
    let origin = finding
        .taint
        .as_ref()
        .map(|t| t.origin_name.as_str())
        .unwrap_or("");
    let material = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        finding.rule_id,
        uri,
        finding.function,
        origin,
        finding.route.as_deref().unwrap_or(""),
        normalized_sink_code(finding, sources),
        occurrence
    );
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in material.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn sarif_location(
    span: &Span,
    root: &Path,
    message: Option<String>,
    sources: &HashMap<PathBuf, String>,
) -> serde_json::Value {
    let start_line = span.start_line();
    let source = sources.get(&span.path);
    // Character (not byte) columns when the source is available.
    let start_column = source
        .map(|text| char_column(text, span.start_byte))
        .unwrap_or_else(|| span.start_column());
    // Narrow multi-line spans (whole-function origins, auth findings) to
    // their first line so the region matches the emitted snippet.
    let mut end_line = span.end_row + 1;
    let mut end_byte = span.end_byte;
    if let Some(text) = source
        && end_line > start_line
    {
        let capped = first_line_range(span, text);
        end_byte = capped.0 + capped.1;
        end_line = start_line;
    }
    let mut end_column = source
        .map(|text| char_column(text, end_byte))
        .unwrap_or_else(|| {
            if end_line == start_line {
                span.end_column + 1
            } else {
                start_column + 1
            }
        });
    if end_byte_before_start(span) || (end_line == start_line && end_column <= start_column) {
        end_line = start_line;
        end_column = start_column + 1;
    }
    let uri = relative_uri(&span.path, root);
    let mut region = serde_json::json!({
        "startLine": start_line,
        "startColumn": start_column,
        "endLine": end_line,
        "endColumn": end_column,
    });
    if let Some(text) = source {
        let snippet = slice_source(text, span.start_byte, end_byte);
        if !snippet.is_empty() {
            region["snippet"] = serde_json::json!({ "text": snippet.trim_end() });
        }
    }
    let mut location = serde_json::json!({
        "physicalLocation": {
            "artifactLocation": { "uri": uri },
            "region": region,
        }
    });
    if let Some(message) = message {
        location["message"] = serde_json::json!({ "text": message });
    }
    location
}

fn end_byte_before_start(span: &Span) -> bool {
    span.end_byte <= span.start_byte
}

fn code_flows(
    finding: &Finding,
    root: &Path,
    sources: &HashMap<PathBuf, String>,
) -> serde_json::Value {
    let Some(trace) = &finding.taint else {
        return serde_json::json!([]);
    };
    // Every step (including the source step at index 0) is a flow
    // location; consecutive identical spans are deduped by full identity.
    let mut flow_spans: Vec<(Span, String)> = Vec::new();
    if trace.steps.is_empty() {
        flow_spans.push((
            trace.origin_span.clone(),
            format!("source: {}", trace.origin_name),
        ));
    }
    for step in &trace.steps {
        flow_spans.push((step.span.clone(), step.description.clone()));
    }
    flow_spans.push((finding.span.clone(), finding.message.clone()));
    let mut locations: Vec<serde_json::Value> = Vec::new();
    let mut previous: Option<(PathBuf, usize, usize)> = None;
    for (span, message) in &flow_spans {
        let identity = (span.path.clone(), span.start_byte, span.end_byte);
        if previous.as_ref() == Some(&identity) {
            continue;
        }
        previous = Some(identity);
        locations.push(sarif_location(span, root, Some(message.clone()), sources));
    }
    serde_json::json!([{
        "threadFlows": [{
            "locations": locations.into_iter().map(|loc| serde_json::json!({ "location": loc })).collect::<Vec<_>>(),
        }]
    }])
}

/// Render findings as a SARIF 2.1.0 document. Results are sorted so the
/// output is identical between runs.
pub fn render_sarif(
    findings: &[Finding],
    rules: &[Rule],
    scan_root: &Path,
    sources: &HashMap<PathBuf, String>,
) -> Result<String> {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        let au = relative_uri(&a.span.path, scan_root);
        let bu = relative_uri(&b.span.path, scan_root);
        let ao = a
            .taint
            .as_ref()
            .map(|t| t.origin_name.as_str())
            .unwrap_or("");
        let bo = b
            .taint
            .as_ref()
            .map(|t| t.origin_name.as_str())
            .unwrap_or("");
        au.cmp(&bu)
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.span.start_byte.cmp(&b.span.start_byte))
            .then(a.span.start_line().cmp(&b.span.start_line()))
            .then(a.span.start_column().cmp(&b.span.start_column()))
            .then(a.message.cmp(&b.message))
            .then(ao.cmp(bo))
            .then(a.function.cmp(&b.function))
    });

    let driver_rules: Vec<serde_json::Value> = rules
        .iter()
        .map(|rule| {
            serde_json::json!({
                "id": rule.id(),
                "shortDescription": { "text": rule.file.description },
                "properties": {
                    "tags": cwe_tags(rule),
                    "security-severity": security_severity(rule),
                },
            })
        })
        .collect();

    // Fingerprints use the scan-root-relative URI (percent-encoded), so
    // identical code in `a/app.py` and `b/app.py` fingerprints differently.
    let mut fingerprints: Vec<String> = Vec::with_capacity(sorted.len());
    let mut occurrence_counts: HashMap<String, usize> = HashMap::new();
    for finding in &sorted {
        let rel_uri = relative_uri(&finding.span.path, scan_root);
        let origin = finding
            .taint
            .as_ref()
            .map(|t| t.origin_name.as_str())
            .unwrap_or("");
        let base_key = format!(
            "{}|{}|{}|{}|{}|{}",
            finding.rule_id,
            rel_uri,
            finding.function,
            origin,
            finding.route.as_deref().unwrap_or(""),
            normalized_sink_code(finding, sources)
        );
        let occurrence = occurrence_counts
            .entry(base_key)
            .and_modify(|n| *n += 1)
            .or_insert(0);
        let occurrence = *occurrence;
        fingerprints.push(fingerprint(finding, &rel_uri, sources, occurrence));
    }

    let mut results: Vec<serde_json::Value> = Vec::new();
    for (finding, fingerprint) in sorted.iter().zip(fingerprints.iter()) {
        let is_auth = rules
            .iter()
            .find(|r| r.id() == finding.rule_id)
            .is_some_and(|r| r.is_route_auth());
        let mut result = serde_json::json!({
            "ruleId": finding.rule_id,
            "level": if finding.is_note {
                "note"
            } else if is_auth {
                "warning"
            } else {
                "error"
            },
            "message": { "text": finding.message },
            "locations": [sarif_location(&finding.span, scan_root, None, sources)],
            "partialFingerprints": {
                "scanner/v1": fingerprint,
            },
        });
        let flows = code_flows(finding, scan_root, sources);
        if !flows.as_array().is_some_and(|flows| flows.is_empty()) {
            result["codeFlows"] = flows;
        }
        results.push(result);
    }

    let document = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "scanner",
                    "informationUri": "https://github.com/jojin1709/sast-kit",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": driver_rules,
                }
            },
            "results": results,
        }]
    });
    let mut text = serde_json::to_string_pretty(&document)?;
    text.push('\n');
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::rules::load_rules;
    use crate::analysis::taint::{PropagationStep, TaintTrace};
    use std::path::PathBuf as PBuf;

    fn span(
        path: &str,
        start_byte: usize,
        start_row: usize,
        start_col: usize,
        end_byte: usize,
        end_row: usize,
        end_col: usize,
    ) -> Span {
        Span {
            path: PBuf::from(path),
            start_byte,
            end_byte,
            start_row,
            start_column: start_col,
            end_row,
            end_column: end_col,
        }
    }

    fn sample_finding(row: usize, byte: usize) -> Finding {
        let origin = span("app.py", 0, row, 0, 10, row, 10);
        Finding {
            rule_id: "python.sqli.execute".to_string(),
            message: "tainted data reaches SQL sink".to_string(),
            span: span("app.py", byte, row + 1, 4, byte + 15, row + 1, 19),
            taint: Some(TaintTrace {
                origin_name: "q".to_string(),
                origin_span: origin.clone(),
                steps: vec![
                    PropagationStep {
                        span: origin,
                        description: "source: parameter q".to_string(),
                    },
                    PropagationStep {
                        span: span("app.py", byte - 5, row, 0, byte, row, 5),
                        description: "assignment".to_string(),
                    },
                ],
            }),
            function: "h".to_string(),
            route: Some("GET /x handler h".to_string()),
            suppress_from_line: row + 2,
            is_note: false,
        }
    }

    #[test]
    fn sarif_shape_version_rule_locations_codeflows() {
        let rules =
            load_rules(&PBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")).expect("load rules");
        let source = "def h(q):\n    cursor.execute(q)\n".to_string();
        let mut sources = HashMap::new();
        sources.insert(PBuf::from("app.py"), source);
        let finding = sample_finding(0, 14);
        let text =
            render_sarif(&[finding], &rules, Path::new("."), &sources).expect("render sarif");
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid json");
        assert_eq!(value["version"], "2.1.0");
        let driver = &value["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "scanner");
        let rule_ids: Vec<&str> = driver["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .map(|r| r["id"].as_str().expect("id"))
            .collect();
        assert_eq!(rule_ids.len(), 5);
        let sqli = driver["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .find(|r| r["id"] == "python.sqli.execute")
            .expect("sqli rule");
        assert!(sqli["properties"]["tags"].to_string().contains("cwe-89"));
        assert!(sqli["properties"]["security-severity"].is_string());

        let result = &value["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "python.sqli.execute");
        assert_eq!(result["level"], "error");
        let region = &result["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region["startLine"], 2);
        assert_eq!(region["startColumn"], 5);
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "app.py"
        );
        let flows = result["codeFlows"].as_array().expect("codeFlows");
        let locations = flows[0]["threadFlows"][0]["locations"]
            .as_array()
            .expect("thread flow locations");
        assert!(locations.len() >= 2);
        // Source first, sink last.
        let first_line =
            locations[0]["location"]["physicalLocation"]["region"]["startLine"].as_u64();
        let last_line =
            locations.last().expect("last")["location"]["physicalLocation"]["region"]["startLine"]
                .as_u64();
        assert_eq!(first_line, Some(1));
        assert_eq!(last_line, Some(2));
        assert!(
            result["partialFingerprints"]["scanner/v1"]
                .as_str()
                .is_some_and(|fp| !fp.is_empty())
        );
    }

    #[test]
    fn fingerprint_ignores_line_numbers() {
        let mut sources = HashMap::new();
        sources.insert(
            PBuf::from("app.py"),
            "\n\n\ndef h(q):\n    cursor.execute(q)\n".to_string(),
        );
        let shifted = sample_finding(3, 30);
        let fp_shifted = fingerprint(&shifted, "app.py", &sources, 0);
        sources.insert(
            PBuf::from("app.py"),
            "def h(q):\n    cursor.execute(q)\n".to_string(),
        );
        let unshifted = sample_finding(0, 14);
        let fp = fingerprint(&unshifted, "app.py", &sources, 0);
        assert_eq!(fp, fp_shifted);
    }

    #[test]
    fn terminal_finding_includes_route_taint_and_snippet() {
        let source = "def h(q):\n    cursor.execute(q)\n";
        let finding = sample_finding(0, 14);
        let text = render_finding(&finding, Some(source));
        assert!(text.contains("python.sqli.execute"), "text: {text}");
        assert!(text.contains("route: GET /x handler h"), "text: {text}");
        assert!(text.contains("taint: q"), "text: {text}");
        assert!(text.contains("cursor.execute"), "text: {text}");
    }

    fn finding_with(
        origin: Span,
        steps: Vec<PropagationStep>,
        sink: Span,
        origin_name: &str,
    ) -> Finding {
        Finding {
            rule_id: "python.sqli.execute".to_string(),
            message: "tainted data reaches SQL sink".to_string(),
            span: sink,
            taint: Some(TaintTrace {
                origin_name: origin_name.to_string(),
                origin_span: origin,
                steps,
            }),
            function: "h".to_string(),
            route: Some("GET /x handler h".to_string()),
            suppress_from_line: 1,
            is_note: false,
        }
    }

    #[test]
    fn request_source_flow_starts_at_the_read_not_the_function() {
        let source = "def h():\n    pass\n    pass\n    pass\ndef h():\n    pass\n    path = request.args[\"id\"]\n    cursor.execute(path)\n";
        let func_span = span("app.py", 0, 4, 0, 200, 8, 0);
        let read_span = span("app.py", 60, 6, 4, 85, 6, 29);
        let sink_span = span("app.py", 90, 7, 4, 110, 7, 24);
        let finding = finding_with(
            func_span.clone(),
            vec![
                PropagationStep {
                    span: read_span.clone(),
                    description: "source: request.args".to_string(),
                },
                PropagationStep {
                    span: read_span,
                    description: "assignment".to_string(),
                },
            ],
            sink_span,
            "request.args",
        );
        let mut sources = HashMap::new();
        sources.insert(PBuf::from("app.py"), source.to_string());
        let rules =
            load_rules(&PBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")).expect("load rules");
        let text =
            render_sarif(&[finding], &rules, Path::new("."), &sources).expect("render sarif");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        let locations =
            value["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
                .as_array()
                .expect("flow locations");
        let lines: Vec<u64> = locations
            .iter()
            .map(|loc| {
                loc["location"]["physicalLocation"]["region"]["startLine"]
                    .as_u64()
                    .expect("line")
            })
            .collect();
        // Source read (row 6 -> line 7), deduped assignment, sink (line 8).
        assert_eq!(lines, vec![7, 8], "value: {value}");
        assert_eq!(
            locations[0]["location"]["message"]["text"],
            "source: request.args"
        );
    }

    #[test]
    fn one_liner_flow_ends_with_sink_location() {
        let source = "def h(q): cursor.execute(q)\n";
        let cursor_byte = source.find("cursor").expect("cursor");
        let sink = span(
            "app.py",
            cursor_byte,
            0,
            cursor_byte,
            cursor_byte + 16,
            0,
            cursor_byte + 16,
        );
        let origin = span("app.py", 6, 0, 6, 7, 0, 7);
        let finding = finding_with(
            origin.clone(),
            vec![PropagationStep {
                span: origin,
                description: "source: parameter q".to_string(),
            }],
            sink,
            "q",
        );
        let mut sources = HashMap::new();
        sources.insert(PBuf::from("app.py"), source.to_string());
        let rules =
            load_rules(&PBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")).expect("load rules");
        let text =
            render_sarif(&[finding], &rules, Path::new("."), &sources).expect("render sarif");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        let locations =
            value["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
                .as_array()
                .expect("flow locations");
        assert_eq!(locations.len(), 2, "value: {value}");
        let last = &locations[1]["location"];
        assert_eq!(last["message"]["text"], "tainted data reaches SQL sink");
        assert_eq!(
            last["physicalLocation"]["region"]["startColumn"],
            cursor_byte + 1
        );
    }

    #[test]
    fn unicode_columns_are_character_columns() {
        let source = "x = \"café\"; cursor.execute(q)\n";
        let cursor_byte = source.find("cursor").expect("cursor byte");
        let source_map: HashMap<PBuf, String> = [(PBuf::from("app.py"), source.to_string())]
            .into_iter()
            .collect();
        let location = sarif_location(
            &span(
                "app.py",
                cursor_byte,
                0,
                cursor_byte,
                cursor_byte + 6,
                0,
                cursor_byte + 6,
            ),
            Path::new("."),
            None,
            &source_map,
        );
        let expected = source[..cursor_byte].chars().count() as u64 + 1;
        assert_eq!(
            location["physicalLocation"]["region"]["startColumn"],
            expected
        );
        // Byte column would be one higher (é is two bytes).
        assert_eq!(expected, cursor_byte as u64);
    }

    #[test]
    fn uri_components_are_percent_encoded() {
        assert_eq!(
            relative_uri(Path::new("my app/a#b.py"), Path::new("")),
            "my%20app/a%23b.py"
        );
    }

    #[test]
    fn identical_sink_lines_get_distinct_fingerprints() {
        let source = "def h(q):\n    cursor.execute(q)\n    cursor.execute(q)\n";
        let mut sources = HashMap::new();
        sources.insert(PBuf::from("app.py"), source.to_string());
        let rules =
            load_rules(&PBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")).expect("load rules");
        let first = sample_finding(0, 14);
        let second = sample_finding(1, 40);
        let text =
            render_sarif(&[first, second], &rules, Path::new("."), &sources).expect("render sarif");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        let fps: Vec<&str> = value["runs"][0]["results"]
            .as_array()
            .expect("results")
            .iter()
            .map(|r| {
                r["partialFingerprints"]["scanner/v1"]
                    .as_str()
                    .expect("fingerprint")
            })
            .collect();
        assert_eq!(fps.len(), 2);
        assert_ne!(fps[0], fps[1]);
    }

    #[test]
    fn auth_finding_is_warning_without_codeflows() {
        let rules =
            load_rules(&PBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")).expect("load rules");
        let mut finding = sample_finding(0, 14);
        finding.rule_id = "python.auth.missing-route-auth".to_string();
        finding.taint = None;
        let text = render_sarif(&[finding], &rules, Path::new("."), &HashMap::new())
            .expect("render sarif");
        let value: serde_json::Value = serde_json::from_str(&text).expect("json");
        let result = &value["runs"][0]["results"][0];
        assert_eq!(result["level"], "warning");
        assert!(result.get("codeFlows").is_none(), "value: {value}");
    }
}
