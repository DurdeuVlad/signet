#![cfg(windows)]

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn fixture_candidate(name: &str, attempt: u32) -> PathBuf {
    env::temp_dir().join(format!(
        "signet-boundary-{}-{name}-{attempt}",
        std::process::id()
    ))
}

fn new_fixture(name: &str) -> PathBuf {
    for attempt in 0..100u32 {
        let path = fixture_candidate(name, attempt);
        match fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create fixture {}: {error}", path.display()),
        }
    }
    panic!("could not allocate a unique test fixture");
}

fn inspect(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["inspect-path"])
        .arg(path)
        .output()
        .unwrap()
}

fn make_junction(target: &Path, link: &Path) {
    assert!(
        Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .status()
            .unwrap()
            .success()
    );
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn pre_existing_fixture_candidate_is_preserved() {
    let collision = fixture_candidate("collision", 0);
    if fs::create_dir(&collision).is_err() {
        panic!("collision fixture path was unavailable before the test");
    }
    let sentinel = collision.join("sentinel.txt");
    fs::write(&sentinel, b"preserved").unwrap();

    let fixture = new_fixture("collision");
    assert_ne!(fixture, collision);
    assert_eq!(fs::read(&sentinel).unwrap(), b"preserved");
}

#[test]
fn help_and_version_are_honest() {
    let exe = env!("CARGO_BIN_EXE_signet");
    let help = Command::new(exe).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("not implemented")
    );
    let version = Command::new(exe).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        format!("signet {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn unknown_and_extra_arguments_fail() {
    let exe = env!("CARGO_BIN_EXE_signet");
    for args in [vec!["sign"], vec!["--help", "extra"]] {
        assert!(!Command::new(exe).args(args).status().unwrap().success());
    }
}

#[test]
fn ordinary_local_file_is_supported_without_content_output() {
    let fixture = new_fixture("ordinary");
    let file = fixture.join("ordinary.txt");
    fs::write(&file, b"synthetic secret marker").unwrap();
    let output = inspect(&file);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("status=supported"));
    assert!(stdout.contains("contents-read=false"));
    assert!(!stdout.contains("synthetic secret marker"));
}

#[test]
fn unc_device_and_relative_paths_are_rejected_before_opening() {
    for (path, reason) in [
        (r"\\127.0.0.1\share\file.txt", "unc-network-namespace"),
        ("//127.0.0.1/share/file.txt", "unc-network-namespace"),
        (r"\\?\C:\temp\file.txt", "device-or-verbatim-namespace"),
        (r"\\.\C:\temp\file.txt", "device-or-verbatim-namespace"),
        ("C:relative.txt", "absolute-drive-path-required"),
        (r"C:\temp\..\file.txt", "parent-traversal-rejected"),
        (r"C:\temp\file.txt:stream", "ambiguous-file-name"),
        ("C:\\temp\\file.txt ", "ambiguous-file-name"),
        (r"C:\temp\CON", "ambiguous-file-name"),
    ] {
        let output = inspect(Path::new(path));
        assert!(!output.status.success());
        assert!(stderr(&output).contains(reason));
    }
}

#[test]
fn junction_is_blocked_before_the_redirected_file_opens() {
    let fixture = new_fixture("junction");
    let target = fixture.join("target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("file.txt"), b"redirected").unwrap();
    let link = fixture.join("link");
    make_junction(&target, &link);

    let output = inspect(&link.join("file.txt"));
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("reparse-point"));
}
