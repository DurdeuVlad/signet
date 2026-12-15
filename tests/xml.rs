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
fn xml_preview_never_writes_output_or_mutates_input() {
    let fixture = unique_fixture("preview-boundary");
    let input = fixture.join("synthetic.xml");
    let output = fixture.join("signed.xml");
    let xml = br#"<?xml version="1.0"?><Invoice Id="synthetic"><value>1</value></Invoice>"#;
    fs::write(&input, xml).unwrap();

    // preview succeeds for the mechanism-proof flow but MUST NOT produce
    // the signed document — preview is not execution, not authorization
    let result = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["xml", "preview"])
        .arg(&input)
        .args(["--operation", "sign"])
        .args(["--target-id", "synthetic"])
        .arg("--output")
        .arg(&output)
        .output()
        .unwrap();

    assert!(result.status.success());
    assert!(
        !output.exists(),
        "preview must never write the output document"
    );
    assert_eq!(fs::read(&input).unwrap(), xml.to_vec(), "input immutable");
}

#[test]
fn xml_plan_execute_roundtrip_and_no_overwrite() {
    let fixture = unique_fixture("execute");
    let input = fixture.join("synthetic.xml");
    let output = fixture.join("signed.xml");
    let plan = fixture.join("plan.json");
    let xml = br#"<?xml version="1.0"?><Invoice Id="synthetic"><value>1</value></Invoice>"#;
    fs::write(&input, xml).unwrap();

    let preview = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["xml", "preview"])
        .arg(&input)
        .args(["--operation", "sign", "--target-id", "synthetic"])
        .arg("--output")
        .arg(&output)
        .arg("--plan-out")
        .arg(&plan)
        .output()
        .unwrap();
    assert!(preview.status.success());
    assert!(plan.exists(), "plan-out publishes the immutable plan");

    let execute = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["xml", "execute", "--plan"])
        .arg(&plan)
        .output()
        .unwrap();
    assert!(
        execute.status.success(),
        "execute signs a current valid plan"
    );
    assert!(output.exists());
    let signed = fs::read(&output).unwrap();
    let text = String::from_utf8_lossy(&signed);
    assert!(text.contains("ds:Signature") || text.contains("<Signature"));

    // no-overwrite: a second execution against the same plan must fail
    let again = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["xml", "execute", "--plan"])
        .arg(&plan)
        .output()
        .unwrap();
    assert!(
        !again.status.success(),
        "existing output must block re-execution"
    );

    // drift: mutating the input after the plan is issued must fail validation
    fs::remove_file(&output).unwrap();
    fs::write(
        &input,
        br#"<?xml version="1.0"?><Invoice Id="synthetic"><value>2</value></Invoice>"#,
    )
    .unwrap();
    let drifted = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["xml", "execute", "--plan"])
        .arg(&plan)
        .output()
        .unwrap();
    assert!(
        !drifted.status.success(),
        "input drift must fail revalidation"
    );
    assert!(!output.exists());
}
