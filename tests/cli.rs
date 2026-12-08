use std::process::Command;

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
