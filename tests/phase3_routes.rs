use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn scan_prints_route_table_for_both_fixtures() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = std::env::temp_dir().join(format!("scanner-phase3-{}-{nanos}", std::process::id()));
    fs::create_dir_all(base.join("rules")).expect("create rules dir");

    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let shipped_rules = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules");
    let output = Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg("scan")
        .arg("--path")
        .arg(&fixtures)
        .arg("--rules")
        .arg(&shipped_rules)
        .output()
        .expect("run scanner");

    // Findings exist (vuln_app.py), so the scan exits 1.
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Routes:"), "stdout: {stdout}");
    // Exact data rows (method, path, handler, auth), in scan order:
    // safe_app.py routes first (sorted file paths), then vuln_app.py.
    let rows: Vec<Vec<&str>> = stdout
        .lines()
        .filter(|line| {
            line.starts_with("GET")
                || line.starts_with("POST")
                || line.starts_with("PUT")
                || line.starts_with("PATCH")
                || line.starts_with("DELETE")
        })
        .map(|line| line.split_whitespace().collect())
        .collect();
    let expected: Vec<Vec<&str>> = [
        vec!["GET", "/users/<int:user_id>", "get_user", "Protected"],
        vec!["GET", "/search", "search", "Protected"],
        vec!["POST", "/api/users", "create_user", "Protected"],
        vec!["GET", "/ping", "ping", "Protected"],
        vec!["GET", "/download", "download", "Protected"],
        vec!["GET", "/legacy", "legacy", "Protected"],
        vec!["GET", "/admin/dashboard", "dashboard", "Protected"],
        vec!["GET", "/users/<int:user_id>", "get_user", "Protected"],
        vec!["GET", "/run", "run_command", "Protected"],
        vec!["GET", "/file", "read_file", "Protected"],
        vec!["GET", "/fetch", "fetch_url", "Protected"],
        vec!["POST", "/users", "create_user", "Unprotected"],
    ]
    .to_vec();
    assert_eq!(rows, expected, "stdout: {stdout}");

    fs::remove_dir_all(&base).expect("cleanup");
}
