use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_project(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!(
        "scanner-phase1-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(base.join("proj/sub")).expect("create proj");
    fs::create_dir_all(base.join("rules")).expect("create rules");
    fs::write(
        base.join("rules/test.yaml"),
        "schema: 1\nid: python.sqli.execute\ntype: taint\ndescription: \"test rule\"\nsinks:\n  - patterns: [\"*.execute\"]\n    kind: sql\n    arg_index: 0\n",
    )
    .expect("write test rule");
    base
}

fn run(base: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg("scan")
        .args(args)
        .current_dir(base)
        .output()
        .expect("run scanner")
}

fn scan_args<'a>(base: &'a Path, proj: &'a str, rules: &'a str) -> [&'a str; 4] {
    // Paths are passed relative to `base` via current_dir in run().
    let _ = base;
    ["--path", proj, "--rules", rules]
}

#[test]
fn partially_parsed_file_is_kept_and_gitignore_respected() {
    let base = temp_project("mixed");
    let proj = base.join("proj");
    fs::write(proj.join("good.py"), "x = 1\n").expect("write good");
    fs::write(proj.join("sub/nested.py"), "y = 2\n").expect("write nested");
    fs::write(
        proj.join("bad.py"),
        "def broken(:\n\ndef good(x):\n    return x + 1\n",
    )
    .expect("write bad");
    fs::write(proj.join("ignored.py"), "z = 3\n").expect("write ignored");
    fs::write(proj.join("notes.txt"), "not python [\n").expect("write txt");
    fs::write(proj.join(".gitignore"), "ignored.py\n").expect("write gitignore");

    let output = run(&base, &scan_args(&base, "proj", "rules"));

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // good.py + sub/nested.py + bad.py; ignored.py and notes.txt excluded.
    assert!(
        stdout.contains("Scanned 3 Python file(s)."),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Parsed successfully: 2"),
        "stdout: {stdout}"
    );
    // bad.py has a broken line but a valid function: kept, not skipped.
    assert!(stdout.contains("Partially parsed: 1"), "stdout: {stdout}");
    assert!(stdout.contains("Skipped: 0"), "stdout: {stdout}");
    // The valid `good` function in the partially parsed file lowers
    // cleanly (the broken line is a module-level ERROR node, outside
    // any function CFG).
    assert!(stdout.contains("Unknown ops: 0"), "stdout: {stdout}");
    assert!(stderr.contains("bad.py:"), "stderr: {stderr}");
    assert!(stderr.contains("[parse-warning]"), "stderr: {stderr}");
    assert!(stderr.contains("parse error"), "stderr: {stderr}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn scan_without_parse_errors_exits_zero() {
    let base = temp_project("clean");
    fs::write(
        base.join("proj/good.py"),
        "def f(a, b):\n    x = lambda v: v + a\n    return x\n",
    )
    .expect("write good");

    let output = run(&base, &scan_args(&base, "proj", "rules"));

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Partially parsed: 0"), "stdout: {stdout}");
    assert!(stdout.contains("Skipped: 0"), "stdout: {stdout}");
    // The lambda body is unhandled and counted as Unknown, grouped by kind.
    assert!(stdout.contains("Unknown ops: 1"), "stdout: {stdout}");
    assert!(stdout.contains("Unknown ops by kind:"), "stdout: {stdout}");
    assert!(stdout.contains("lambda: 1"), "stdout: {stdout}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn sarif_format_writes_output_file() {
    let base = temp_project("sarif");
    fs::write(base.join("proj/good.py"), "x = 1\n").expect("write good");

    let output = run(
        &base,
        &[
            "--path",
            "proj",
            "--rules",
            "rules",
            "--format",
            "sarif",
            "--output",
            "report.sarif",
        ],
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = fs::read_to_string(base.join("report.sarif")).expect("read sarif");
    assert!(text.contains("\"version\": \"2.1.0\""), "sarif: {text}");
    assert!(text.contains("\"name\": \"scanner\""), "sarif: {text}");
    assert!(text.contains("\"results\": []"), "sarif: {text}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn missing_path_exits_2() {
    let base = temp_project("missingpath");

    let output = run(&base, &scan_args(&base, "no-such-dir", "rules"));

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("path does not exist"), "stderr: {stderr}");

    fs::remove_dir_all(&base).expect("cleanup");
}

#[test]
fn missing_rules_dir_exits_2() {
    let base = temp_project("missingrules");
    fs::write(base.join("proj/good.py"), "x = 1\n").expect("write good");

    let output = run(&base, &scan_args(&base, "proj", "no-such-rules"));

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("rules path"), "stderr: {stderr}");

    fs::remove_dir_all(&base).expect("cleanup");
}
