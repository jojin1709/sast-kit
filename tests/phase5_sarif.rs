use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_project(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!(
        "scanner-phase5-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(base.join("proj")).expect("create proj");
    base
}

fn shipped_rules() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")
}

fn scan_sarif(base: &std::path::Path) -> (i32, serde_json::Value) {
    let output_path = base.join("report.sarif");
    let output = Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg("scan")
        .arg("--path")
        .arg(base.join("proj"))
        .arg("--rules")
        .arg(shipped_rules())
        .arg("--format")
        .arg("sarif")
        .arg("--output")
        .arg(&output_path)
        .output()
        .expect("run scanner");
    let text = fs::read_to_string(&output_path).expect("read sarif output");
    let value: serde_json::Value = serde_json::from_str(&text).expect("sarif is valid json");
    (output.status.code().unwrap_or(-1), value)
}

fn fingerprints_by_rule(value: &serde_json::Value) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for result in value["runs"][0]["results"].as_array().expect("results") {
        let rule = result["ruleId"].as_str().expect("ruleId");
        let fp = result["partialFingerprints"]["scanner/v1"]
            .as_str()
            .expect("fingerprint");
        map.insert(rule.to_string(), fp.to_string());
    }
    map
}

#[test]
fn sarif_gate_version_rules_locations_codeflows() {
    let base = temp_project("vuln");
    let fixture = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_app.py"),
    )
    .expect("read fixture");
    fs::write(base.join("proj/vuln_app.py"), fixture).expect("write fixture copy");

    let (code, value) = scan_sarif(&base);
    assert_eq!(code, 1, "findings present must exit 1");
    assert_eq!(value["version"], "2.1.0");
    assert_eq!(
        value["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let driver = &value["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "scanner");
    let rule_ids: Vec<&str> = driver["rules"]
        .as_array()
        .expect("driver rules")
        .iter()
        .map(|r| r["id"].as_str().expect("rule id"))
        .collect();
    assert_eq!(rule_ids.len(), 5);
    for id in [
        "python.sqli.execute",
        "python.cmdi.subprocess",
        "python.path-traversal.open",
        "python.ssrf.requests",
        "python.auth.missing-route-auth",
    ] {
        assert!(rule_ids.contains(&id), "missing rule {id}");
    }

    let results = value["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 5);
    for result in results {
        // Locations: relative forward-slash URI + 1-based region.
        let location = &result["locations"][0]["physicalLocation"];
        assert_eq!(location["artifactLocation"]["uri"], "vuln_app.py");
        let region = &location["region"];
        assert!(region["startLine"].as_u64().is_some_and(|n| n >= 1));
        assert!(region["startColumn"].as_u64().is_some_and(|n| n >= 1));
        assert!(
            !result["partialFingerprints"]["scanner/v1"]
                .as_str()
                .unwrap_or("")
                .is_empty()
        );
    }

    // The SQL finding carries a code flow: source first, sink last.
    let sqli = results
        .iter()
        .find(|r| r["ruleId"] == "python.sqli.execute")
        .expect("sqli result");
    let locations = sqli["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .expect("thread flow locations");
    assert!(locations.len() >= 2);
    let first = &locations.first().expect("first")["location"]["physicalLocation"]["region"];
    let last = &locations.last().expect("last")["location"]["physicalLocation"]["region"];
    assert_eq!(first["startLine"], 21);
    assert_eq!(last["startLine"], 23);

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn sarif_fingerprints_survive_line_shifts() {
    let base = temp_project("shifted");
    let fixture = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_app.py"),
    )
    .expect("read fixture");
    fs::write(base.join("proj/vuln_app.py"), &fixture).expect("write fixture");
    let (_code, before) = scan_sarif(&base);

    // Same code pushed down by three blank lines.
    fs::write(base.join("proj/vuln_app.py"), format!("\n\n\n{fixture}"))
        .expect("write shifted fixture");
    let (_code, after) = scan_sarif(&base);

    let before_fps = fingerprints_by_rule(&before);
    let after_fps = fingerprints_by_rule(&after);
    assert_eq!(
        before_fps, after_fps,
        "fingerprints must not depend on line numbers"
    );

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn sarif_reruns_are_byte_identical_and_subdir_uri_relative() {
    let base = temp_project("stable");
    let fixture = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_app.py"),
    )
    .expect("read fixture");
    fs::create_dir_all(base.join("proj/sub")).expect("create subdir");
    fs::write(base.join("proj/sub/vuln_app.py"), &fixture).expect("write fixture");

    let (_code1, first) = scan_sarif(&base);
    let (_code2, second) = scan_sarif(&base);
    assert_eq!(
        serde_json::to_string_pretty(&first).expect("serialize"),
        serde_json::to_string_pretty(&second).expect("serialize"),
        "sarif reruns must be identical"
    );
    let uri = first["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        ["artifactLocation"]["uri"]
        .as_str()
        .expect("uri");
    assert_eq!(uri, "sub/vuln_app.py");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn single_non_python_file_exits_2() {
    let base = temp_project("notpy");
    fs::write(base.join("proj/notes.txt"), "plain text\n").expect("write txt");
    let output = Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg("scan")
        .arg("--path")
        .arg(base.join("proj/notes.txt"))
        .arg("--rules")
        .arg(shipped_rules())
        .output()
        .expect("run scanner");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no Python files"), "stderr: {stderr}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn terminal_output_has_route_taint_and_snippet() {
    let base = temp_project("terminal");
    let fixture = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vuln_app.py"),
    )
    .expect("read fixture");
    fs::write(base.join("proj/vuln_app.py"), fixture).expect("write fixture");

    let output = Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg("scan")
        .arg("--path")
        .arg(base.join("proj"))
        .arg("--rules")
        .arg(shipped_rules())
        .output()
        .expect("run scanner");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("route: GET /run handler run_command"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("taint: cmd"), "stdout: {stdout}");
    assert!(stdout.contains("sink"), "stdout: {stdout}");
    assert!(stdout.contains("subprocess.run(cmd"), "stdout: {stdout}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn fingerprints_differ_for_same_code_in_different_subdirs() {
    let base = temp_project("subdirfps");
    let code = "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    cursor.execute(q)\n    return q\n";
    fs::create_dir_all(base.join("proj/a")).expect("create a");
    fs::create_dir_all(base.join("proj/b")).expect("create b");
    fs::write(base.join("proj/a/app.py"), code).expect("write a/app.py");
    fs::write(base.join("proj/b/app.py"), code).expect("write b/app.py");

    let (exit_code, value) = scan_sarif(&base);
    assert_eq!(exit_code, 1);

    let results = value["runs"][0]["results"].as_array().expect("results");
    let sqli: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["ruleId"] == "python.sqli.execute")
        .collect();
    assert_eq!(sqli.len(), 2, "value: {value}");
    let uris: Vec<&str> = sqli
        .iter()
        .map(|r| {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .expect("uri")
        })
        .collect();
    assert!(uris.contains(&"a/app.py"), "uris: {uris:?}");
    assert!(uris.contains(&"b/app.py"), "uris: {uris:?}");
    let fps: Vec<&str> = sqli
        .iter()
        .map(|r| {
            r["partialFingerprints"]["scanner/v1"]
                .as_str()
                .expect("fingerprint")
        })
        .collect();
    assert_ne!(fps[0], fps[1], "a/app.py and b/app.py must differ: {fps:?}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn skipped_file_still_reports_findings_and_exits_2() {
    let base = temp_project("skippedplusvuln");
    fs::write(
        base.join("proj/vuln.py"),
        "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n@app.route('/x')\n@login_required\ndef h(q):\n    cursor.execute(q)\n    return q\n",
    )
    .expect("write vuln");
    // Invalid UTF-8: read fails, so this file is skipped (not partial).
    fs::write(base.join("proj/bad.py"), [0xff, 0xfe, 0x00, 0x90]).expect("write bad bytes");

    // Terminal: findings still printed, exit stays 2.
    let output = Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg("scan")
        .arg("--path")
        .arg(base.join("proj"))
        .arg("--rules")
        .arg(shipped_rules())
        .output()
        .expect("run scanner");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Skipped: 1"), "stdout: {stdout}");
    assert!(stdout.contains("Findings: 1"), "stdout: {stdout}");
    assert!(stdout.contains("python.sqli.execute"), "stdout: {stdout}");

    // SARIF: still written with the finding, exit stays 2.
    let (exit_code, value) = scan_sarif(&base);
    assert_eq!(exit_code, 2);
    let results = value["runs"][0]["results"].as_array().expect("results");
    assert_eq!(results.len(), 1, "value: {value}");
    assert_eq!(results[0]["ruleId"], "python.sqli.execute");

    fs::remove_dir_all(&base).expect("cleanup");
}
