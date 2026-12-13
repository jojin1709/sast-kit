//! YAML rule loading (Phase 4).
//!
//! Rules are loaded with serde-saphyr into typed structs with
//! `deny_unknown_fields`, so a typo'd field or an unknown sink kind
//! fails loudly with the file (and the serde field context) named.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// The kind of sink a taint remains dangerous for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SinkKind {
    Sql,
    Command,
    Path,
    Url,
}

impl SinkKind {
    pub fn all() -> [SinkKind; 4] {
        [
            SinkKind::Sql,
            SinkKind::Command,
            SinkKind::Path,
            SinkKind::Url,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum RuleType {
    #[serde(rename = "taint")]
    Taint,
    #[serde(rename = "route-auth")]
    RouteAuth,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkSpec {
    pub patterns: Vec<String>,
    pub kind: SinkKind,
    #[serde(default)]
    pub arg_index: usize,
    /// Keyword argument name to check when the positional argument at
    /// `arg_index` is absent (e.g. `cursor.execute(query=q)`).
    #[serde(default)]
    pub arg_name: Option<String>,
    #[serde(default)]
    pub require_shell_true: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizerSpec {
    pub pattern: String,
    pub removes: Vec<SinkKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub schema: u32,
    pub id: String,
    #[serde(rename = "type")]
    pub rule_type: RuleType,
    pub description: String,
    /// Optional CWE number for SARIF rule metadata (e.g. `cwe: 89`).
    #[serde(default)]
    pub cwe: Option<u32>,
    /// Optional SARIF security-severity score as a string, 0.0-10.0.
    #[serde(default, rename = "security-severity")]
    pub security_severity: Option<String>,
    #[serde(default)]
    pub sinks: Vec<SinkSpec>,
    #[serde(default)]
    pub sanitizers: Vec<SanitizerSpec>,
}

/// A rule plus the file it was loaded from (for error messages).
#[derive(Debug, Clone)]
pub struct Rule {
    pub file: RuleFile,
    pub path: PathBuf,
}

impl Rule {
    pub fn id(&self) -> &str {
        &self.file.id
    }

    pub fn is_route_auth(&self) -> bool {
        self.file.rule_type == RuleType::RouteAuth
    }
}

/// Load every `.yaml`/`.yml` rule file in `dir`, sorted by file name.
/// Any invalid rule is a scanner error naming the file and field.
pub fn load_rules(dir: &Path) -> Result<Vec<Rule>> {
    if !dir.is_dir() {
        bail!("rules path is not an existing directory: {}", dir.display());
    }
    let mut paths: Vec<PathBuf> = Vec::new();
    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("failed to read rules directory {}", dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to read {}", dir.display()))?;
        let path = entry.path();
        let is_rule_file = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext == "yaml" || ext == "yml");
        if path.is_file() && is_rule_file {
            paths.push(path);
        }
    }
    paths.sort();
    if paths.is_empty() {
        bail!(
            "no rule files found in {} (expected *.yaml or *.yml)",
            dir.display()
        );
    }

    let mut rules: Vec<Rule> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_route_auth: Option<PathBuf> = None;
    for path in &paths {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read rule file {}", path.display()))?;
        let file: RuleFile = serde_saphyr::from_str(&text)
            .map_err(|err| anyhow::anyhow!("{}: invalid rule: {err}", path.display()))?;
        validate(&file, path)?;
        if !seen_ids.insert(file.id.clone()) {
            bail!(
                "{}: field `id`: duplicate rule id `{}`",
                path.display(),
                file.id
            );
        }
        if file.rule_type == RuleType::RouteAuth {
            if let Some(first) = &seen_route_auth {
                bail!(
                    "{}: field `type`: only one route-auth rule is supported (already declared in {})",
                    path.display(),
                    first.display()
                );
            }
            seen_route_auth = Some(path.clone());
        }
        rules.push(Rule {
            file,
            path: path.clone(),
        });
    }
    rules.sort_by(|a, b| a.file.id.cmp(&b.file.id));
    Ok(rules)
}

fn validate_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("pattern must not be empty".to_string());
    }
    if pattern.trim() != pattern {
        return Err("pattern must not have leading or trailing whitespace".to_string());
    }
    if pattern == "*" {
        return Err("pattern `*` matches every call and is not allowed".to_string());
    }
    if pattern.contains(char::is_whitespace) {
        return Err("pattern must not contain whitespace".to_string());
    }
    let segments: Vec<&str> = pattern.split('.').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return Err("pattern segments must not be empty".to_string());
    }
    if segments.iter().any(|s| s.contains('*') && *s != "*") {
        return Err("`*` is only allowed as a whole leading segment (`*.execute`)".to_string());
    }
    if segments.first() == Some(&"*") && segments.len() < 2 {
        return Err("pattern `*` matches every call and is not allowed".to_string());
    }
    if segments[1..].contains(&"*") {
        return Err("`*` is only allowed as the leading segment".to_string());
    }
    Ok(())
}

fn validate(file: &RuleFile, path: &Path) -> Result<()> {
    let at = |field: &str| format!("{}: field `{field}`", path.display());
    if file.schema != 1 {
        bail!("{}: expected 1, got {}", at("schema"), file.schema);
    }
    if file.id.trim().is_empty() {
        bail!("{}: must not be empty", at("id"));
    }
    if file.description.trim().is_empty() {
        bail!("{}: must not be empty", at("description"));
    }
    if let Some(cwe) = file.cwe
        && cwe == 0
    {
        bail!("{}: must be a positive CWE number", at("cwe"));
    }
    if let Some(severity) = &file.security_severity {
        let value: f64 = severity.trim().parse().map_err(|_| {
            anyhow::anyhow!(
                "{}: must be a number between 0.0 and 10.0, got {severity:?}",
                at("security-severity")
            )
        })?;
        if !(0.0..=10.0).contains(&value) {
            bail!(
                "{}: must be between 0.0 and 10.0, got {severity:?}",
                at("security-severity")
            );
        }
    }
    match file.rule_type {
        RuleType::Taint => {
            if file.sinks.is_empty() {
                bail!("{}: taint rule must declare at least one sink", at("sinks"));
            }
            for (index, sink) in file.sinks.iter().enumerate() {
                if sink.patterns.is_empty() {
                    bail!(
                        "{}: sinks[{index}] must declare at least one pattern",
                        at("sinks")
                    );
                }
                for pattern in &sink.patterns {
                    validate_pattern(pattern).map_err(|reason| {
                        anyhow::anyhow!(
                            "{}: sinks[{index}].patterns: {reason} (pattern {pattern:?})",
                            at("sinks")
                        )
                    })?;
                }
                if sink.arg_index > 8 {
                    bail!(
                        "{}: sinks[{index}].arg_index {} is out of range (max 8)",
                        at("sinks"),
                        sink.arg_index
                    );
                }
                if sink.require_shell_true && sink.kind != SinkKind::Command {
                    bail!(
                        "{}: sinks[{index}].require_shell_true is only valid for command sinks",
                        at("sinks")
                    );
                }
                if let Some(arg_name) = &sink.arg_name
                    && arg_name.trim().is_empty()
                {
                    bail!("{}: sinks[{index}].arg_name must not be empty", at("sinks"));
                }
            }
        }
        RuleType::RouteAuth => {
            if !file.sinks.is_empty() {
                bail!("{}: route-auth rules must not declare sinks", at("sinks"));
            }
            if !file.sanitizers.is_empty() {
                bail!(
                    "{}: route-auth rules must not declare sanitizers",
                    at("sanitizers")
                );
            }
        }
    }
    for (index, sanitizer) in file.sanitizers.iter().enumerate() {
        if sanitizer.pattern.trim().is_empty() {
            bail!(
                "{}: sanitizers[{index}].pattern must not be empty",
                at("sanitizers")
            );
        }
        if sanitizer.removes.is_empty() {
            bail!(
                "{}: sanitizers[{index}].removes must declare at least one kind",
                at("sanitizers")
            );
        }
    }
    Ok(())
}

/// Match a call pattern against a resolved callee name.
/// `"*.execute"` matches any receiver; a bare pattern also matches the
/// final dotted segment (`secure_filename` matches
/// `werkzeug.utils.secure_filename`).
pub fn pattern_matches(pattern: &str, callee: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix('*') {
        let suffix = suffix.strip_prefix('.').unwrap_or(suffix);
        return callee == suffix || callee.rsplit('.').next().is_some_and(|last| last == suffix);
    }
    if pattern.contains('.') {
        if callee == pattern {
            return true;
        }
        if let Some(last) = pattern.rsplit('.').next()
            && pattern.starts_with("builtins.")
            && !callee.contains('.')
        {
            return callee == last;
        }
        return false;
    }
    // Bare patterns match exactly only: `open` matches the builtin call
    // `open(...)`, never `archive.open(...)`. Use `*.open` or a qualified
    // name to match methods.
    callee == pattern
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_rules_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")
    }

    #[test]
    fn shipped_rules_load_and_are_unique() {
        let rules = load_rules(&repo_rules_dir()).expect("shipped rules load");
        let ids: Vec<&str> = rules.iter().map(|r| r.id()).collect();
        assert_eq!(
            ids,
            vec![
                "python.auth.missing-route-auth",
                "python.cmdi.subprocess",
                "python.path-traversal.open",
                "python.sqli.execute",
                "python.ssrf.requests",
            ]
        );
        let auth = rules.iter().find(|r| r.is_route_auth()).expect("auth rule");
        assert_eq!(auth.file.rule_type, RuleType::RouteAuth);
    }

    #[test]
    fn pattern_matching_rules() {
        assert!(pattern_matches("*.execute", "cursor.execute"));
        assert!(pattern_matches("*.execute", "db.session.execute"));
        assert!(!pattern_matches("*.execute", "execute_query"));
        assert!(pattern_matches("int", "int"));
        assert!(!pattern_matches("open", "archive.open"));
        assert!(pattern_matches("open", "open"));
        assert!(!pattern_matches(
            "secure_filename",
            "werkzeug.utils.secure_filename"
        ));
        assert!(pattern_matches(
            "werkzeug.utils.secure_filename",
            "werkzeug.utils.secure_filename"
        ));
        assert!(pattern_matches("subprocess.run", "subprocess.run"));
        assert!(!pattern_matches("subprocess.run", "other.run"));
        // Qualified patterns are exact (builtins.* also matches the bare
        // builtin name, never a method on some receiver).
        assert!(pattern_matches("builtins.int", "int"));
        assert!(!pattern_matches("builtins.int", "x.int"));
        assert!(!pattern_matches("builtins.int", "<computed>.int"));
        assert!(pattern_matches("*.execute", "<computed>.execute"));
        assert!(pattern_matches(
            "werkzeug.utils.secure_filename",
            "werkzeug.utils.secure_filename"
        ));
        assert!(!pattern_matches(
            "werkzeug.utils.secure_filename",
            "secure_filename"
        ));
    }

    fn load_single(name: &str, yaml: &str) -> Result<Vec<Rule>> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "scanner-rules-test-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create rules test dir");
        std::fs::write(dir.join("rule.yaml"), yaml).expect("write rule");
        let result = load_rules(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    fn taint_yaml(extra_sink: &str, extra_top: &str) -> String {
        format!(
            "schema: 1\nid: test.rule\ntype: taint\ndescription: \"t\"\n{extra_top}sinks:\n  - patterns: [\"*.execute\"]\n    kind: sql\n    arg_index: 0\n{extra_sink}"
        )
    }

    #[test]
    fn invalid_rules_fail_loudly() {
        // schema != 1
        let err = load_single(
            "schema",
            &taint_yaml("", "").replace("schema: 1", "schema: 2"),
        )
        .expect_err("schema 2 must fail");
        assert!(err.to_string().contains("schema"), "err: {err}");
        // duplicate ids are covered with two files below.
        // unknown sink kind
        let err = load_single(
            "kind",
            &taint_yaml("", "").replace("kind: sql", "kind: bogus"),
        )
        .expect_err("unknown kind must fail");
        assert!(err.to_string().contains("rule.yaml"), "err: {err}");
        // arg_index out of range
        let err = load_single(
            "argindex",
            &taint_yaml("", "").replace("arg_index: 0", "arg_index: 999"),
        )
        .expect_err("arg_index 999 must fail");
        assert!(err.to_string().contains("arg_index"), "err: {err}");
        // bare * pattern
        let err = load_single(
            "star",
            &taint_yaml("", "").replace("\"*.execute\"", "\"*\""),
        )
        .expect_err("bare * pattern must fail");
        assert!(err.to_string().contains("patterns"), "err: {err}");
        // whitespace-padded pattern
        let err = load_single(
            "space",
            &taint_yaml("", "").replace("\"*.execute\"", "\" *.execute\""),
        )
        .expect_err("padded pattern must fail");
        assert!(err.to_string().contains("patterns"), "err: {err}");
        // require_shell_true on a non-command sink
        let err = load_single(
            "shellsql",
            &taint_yaml("    require_shell_true: true\n", ""),
        )
        .expect_err("require_shell_true on sql must fail");
        assert!(err.to_string().contains("require_shell_true"), "err: {err}");
        // route-auth rule with sanitizers
        let err = load_single(
            "authsan4",
            "schema: 1\nid: test.auth\ntype: route-auth\ndescription: \"t\"\nsanitizers:\n  - pattern: \"int\"\n    removes: [sql]\n",
        )
        .expect_err("route-auth sanitizers must fail");
        assert!(err.to_string().contains("sanitizers"), "err: {err}");
        // taint rule with no sinks
        let err = load_single(
            "nosinks",
            "schema: 1\nid: test.rule\ntype: taint\ndescription: \"t\"\n",
        )
        .expect_err("taint rule without sinks must fail");
        assert!(err.to_string().contains("sinks"), "err: {err}");
    }

    #[test]
    fn duplicate_ids_and_two_auth_rules_fail() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "scanner-rules-test-dup-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let one = taint_yaml("", "");
        std::fs::write(dir.join("a.yaml"), &one).expect("write a");
        std::fs::write(dir.join("b.yaml"), &one).expect("write b");
        let err = load_rules(&dir).expect_err("duplicate ids must fail");
        assert!(err.to_string().contains("id"), "err: {err}");
        std::fs::remove_file(dir.join("b.yaml")).expect("remove b");
        std::fs::write(
            dir.join("b.yaml"),
            "schema: 1\nid: test.auth1\ntype: route-auth\ndescription: \"t\"\n",
        )
        .expect("write auth1");
        std::fs::write(
            dir.join("c.yaml"),
            "schema: 1\nid: test.auth2\ntype: route-auth\ndescription: \"t\"\n",
        )
        .expect("write auth2");
        let err = load_rules(&dir).expect_err("two route-auth rules must fail");
        assert!(err.to_string().contains("route-auth"), "err: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
