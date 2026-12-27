//! Native CLI regression for incomplete scans; the binary must not recommend removals.
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn scratch() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("dedupe-copy-scan-errors-{}-{n}", std::process::id()));
    fs::create_dir(&dir).expect("create new scratch directory");
    dir
}

fn run(paths: &[PathBuf], confirm: bool) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dedupe-copy"));
    if confirm {
        cmd.arg("--delete-on-confirm");
    }
    cmd.args(paths).stdin(Stdio::null()).output().expect("run CLI")
}

#[test]
fn mixed_missing_path_refuses_removal_recommendations() {
    let dir = scratch();
    let a = dir.join("a.dat");
    let b = dir.join("b.dat");
    fs::write(&a, b"identical").unwrap();
    fs::write(&b, b"identical").unwrap();
    let missing = dir.join("not-present");

    for confirm in [false, true] {
        let result = run(&[dir.clone(), missing.clone()], confirm);
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert_eq!(result.status.code(), Some(1), "incomplete scan: {stdout}");
        assert!(!stdout.contains("REMOVABLE"));
        assert!(!stdout.contains("Type 'yes'"));
        assert!(!stdout.contains("Removal plan"));
        assert!(!stdout.contains("Nothing to remove."));
        assert_eq!(fs::read(&a).unwrap(), b"identical");
        assert_eq!(fs::read(&b).unwrap(), b"identical");
    }
}

#[test]
fn complete_scan_still_reports_duplicates_without_deleting() {
    let dir = scratch();
    let a = dir.join("a.dat");
    let b = dir.join("b.dat");
    fs::write(&a, b"identical").unwrap();
    fs::write(&b, b"identical").unwrap();
    let result = run(&[dir], false);
    assert_eq!(result.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(stdout.contains("REMOVABLE"));
    assert!(stdout.contains("1 duplicate group(s)"));
    assert_eq!(fs::read(&a).unwrap(), b"identical");
    assert_eq!(fs::read(&b).unwrap(), b"identical");
}

#[test]
fn missing_only_returns_failure() {
    let missing = scratch().join("not-present");
    let result = run(&[missing], false);
    assert_eq!(result.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&result.stdout).contains("Nothing to remove."));
}
