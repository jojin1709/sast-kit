use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_project(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!(
        "scanner-phase4-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(base.join("proj")).expect("create proj");
    fs::create_dir_all(base.join("rules")).expect("create rules");
    base
}

fn shipped_rules() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")
}

fn copy_fixture(base: &std::path::Path, name: &str) {
    let source = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .expect("read fixture");
    fs::write(base.join("proj").join(name), source).expect("write fixture copy");
}

fn scan(base: &std::path::Path, rules: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg("scan")
        .arg("--path")
        .arg(base.join("proj"))
        .arg("--rules")
        .arg(rules)
        .output()
        .expect("run scanner")
}

#[test]
fn vuln_fixture_exactly_five_findings_exit_1() {
    let base = temp_project("vuln");
    copy_fixture(&base, "vuln_app.py");

    let output = scan(&base, &shipped_rules());

    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Findings: 5"), "stdout: {stdout}");
    for needle in [
        "python.sqli.execute",
        "python.cmdi.subprocess",
        "python.path-traversal.open",
        "python.ssrf.requests",
        "python.auth.missing-route-auth",
        "taint: user_id",
        "taint: cmd",
        "taint: request.args",
        "taint: url",
    ] {
        assert!(stdout.contains(needle), "missing {needle} in: {stdout}");
    }
    // Exact rule + sink line:col pairs, each on its finding headline.
    for needle in [
        ":23:5: python.sqli.execute:",
        ":29:14: python.cmdi.subprocess:",
        ":37:10: python.path-traversal.open:",
        ":43:16: python.ssrf.requests:",
        ":48:1: python.auth.missing-route-auth:",
    ] {
        assert!(stdout.contains(needle), "missing {needle} in: {stdout}");
    }

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn login_only_notes_exit_0() {
    let base = temp_project("loginonly");
    fs::write(
        base.join("proj/app.py"),
        "from flask import Flask\napp = Flask(__name__)\n\n@app.route('/login', methods=['POST'])\ndef login():\n    return 'ok'\n",
    )
    .expect("write login app");

    let output = scan(&base, &shipped_rules());
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[note]"), "stdout: {stdout}");
    assert!(
        stdout.contains("public auth endpoint, check rate limiting"),
        "stdout: {stdout}"
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn safe_fixture_zero_findings_exit_0() {
    let base = temp_project("safe");
    copy_fixture(&base, "safe_app.py");

    let output = scan(&base, &shipped_rules());

    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Findings: 0"), "stdout: {stdout}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn empty_rules_dir_exits_2_never_clean() {
    let base = temp_project("emptyrules");
    copy_fixture(&base, "safe_app.py");
    // rules/ exists but contains no rule files.
    let output = scan(&base, &base.join("rules"));

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no rule files"), "stderr: {stderr}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn invalid_rule_fails_loudly_with_file_and_field() {
    let base = temp_project("badrules");
    copy_fixture(&base, "safe_app.py");
    fs::write(
        base.join("rules/bad.yaml"),
        "schema: 1\nid: python.sqli.execute\ntype: taint\ndescription: \"bad\"\nbogus_field: true\nsinks:\n  - patterns: [\"*.execute\"]\n    kind: sql\n",
    )
    .expect("write bad rule");

    let output = scan(&base, &base.join("rules"));

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("bad.yaml"), "stderr: {stderr}");
    assert!(stderr.contains("bogus_field"), "stderr: {stderr}");

    fs::remove_dir_all(&base).expect("cleanup");
}
