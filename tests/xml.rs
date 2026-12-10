use std::{
    fs,
    path::PathBuf,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

fn unique_fixture(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let fixture =
        std::env::temp_dir().join(format!("signet-xml-{name}-{}-{nonce}", std::process::id()));
    for attempt in 0..100 {
        let candidate = if attempt == 0 {
            fixture.clone()
        } else {
            fixture.with_extension(format!("{attempt}"))
        };
        if fs::create_dir(&candidate).is_ok() {
            return candidate;
        }
    }
    panic!("unable to allocate unique XML fixture");
}

#[test]
fn xml_signing_is_fail_closed_until_a_profile_is_supported() {
    let fixture = unique_fixture("fail-closed");
    let input = fixture.join("synthetic.xml");
    let output = fixture.join("signed.xml");
    let xml = br#"<?xml version="1.0"?><Invoice Id="synthetic"><value>1</value></Invoice>"#;
    fs::write(&input, xml).unwrap();

    let result = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["xml", "preview"])
        .arg(&input)
        .args(["--operation", "sign"])
        .args(["--target-id", "synthetic"])
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();

    assert!(!result.status.success());
    assert!(!output.exists());
    assert_eq!(fs::read(&input).unwrap(), xml.to_vec());
    assert_eq!(fs::read_dir(&fixture).unwrap().count(), 1);
}
