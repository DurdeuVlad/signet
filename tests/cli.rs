#![cfg(windows)]

use std::{
    collections::HashMap,
    env, fs, io,
    io::{BufRead, Write},
    net::TcpListener,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use signet::file_hash::{MAX_INPUT_BYTES, hash_path};
use signet::local_boundary::{open_read_only, open_read_only_excluding_writers};
const PIN_CANARY: &str = "synthetic-pin-canary-3f9a";
const CREDENTIAL_CANARY: &str = "synthetic-credential-canary-b52c";
const DOCUMENT_CANARY: &str = "synthetic-document-canary-e91d";

use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Memory::{CreateFileMappingW, FILE_MAP_WRITE, MapViewOfFile, PAGE_READWRITE},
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

fn inspect_mode(path: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command.arg("inspect-path");
    if json {
        command.arg("--json");
    }
    command.arg(path).output().unwrap()
}

fn inspect(path: &Path) -> Output {
    inspect_mode(path, false)
}

fn key_values(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

fn hash_mode(path: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command.args(["file", "hash"]);
    if json {
        command.arg("--json");
    }
    command.arg(path).output().unwrap()
}

fn hash(path: &Path) -> Output {
    hash_mode(path, false)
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
    let help_text = String::from_utf8(help.stdout).unwrap();
    assert!(help_text.contains("operation=help"));
    assert!(help_text.contains("not implemented"));
    assert!(help_text.contains("file hash [--json] PATH"));
    assert!(help_text.contains("not PDF validation"));
    let version = Command::new(exe).arg("--version").output().unwrap();
    assert!(version.status.success());
    let version_text = String::from_utf8(version.stdout).unwrap();
    assert!(version_text.contains("operation=version"));
    assert!(version_text.contains(&format!("version={}", env!("CARGO_PKG_VERSION"))));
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
    assert!(stdout.contains("status=success"));
    assert!(stdout.contains("contents_read=false"));
    assert!(stdout.contains("warning=physical-locality-and-os-network-unverified"));
    assert!(!stdout.contains("synthetic secret marker"));
}

#[test]
fn human_and_json_success_are_equivalent_and_write_nothing() {
    let fixture = new_fixture("result-success");
    let file = fixture.join(format!("unicode-文件-{CREDENTIAL_CANARY}.txt"));
    fs::write(&file, DOCUMENT_CANARY.as_bytes()).unwrap();

    let human = inspect_mode(&file, false);
    let machine = inspect_mode(&file, true);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(machine.status.code(), Some(0));
    assert!(human.stderr.is_empty());
    assert!(machine.stderr.is_empty());

    let text = String::from_utf8(human.stdout).unwrap();
    let fields = key_values(&text);
    let json = String::from_utf8(machine.stdout).unwrap();
    assert_eq!(
        json,
        concat!(
            "{\"schema_version\":\"1.0\",\"operation\":\"inspect-path\",\"status\":\"success\",",
            "\"data\":{\"access\":\"read-only\",\"contents_read\":false},",
            "\"warnings\":[\"physical-locality-and-os-network-unverified\"],\"error\":null}\n"
        )
    );
    assert_eq!(fields["schema_version"], "1.0");
    assert_eq!(fields["operation"], "inspect-path");
    assert_eq!(fields["status"], "success");
    assert_eq!(fields["access"], "read-only");
    assert_eq!(fields["contents_read"], "false");
    assert_eq!(
        fields["warning"],
        "physical-locality-and-os-network-unverified"
    );
    assert!(!text.contains(CREDENTIAL_CANARY));
    assert!(!text.contains(DOCUMENT_CANARY));
    assert!(!json.contains(CREDENTIAL_CANARY));
    assert!(!json.contains(DOCUMENT_CANARY));
    assert_eq!(fs::read(&file).unwrap(), DOCUMENT_CANARY.as_bytes());
    assert_eq!(fs::read_dir(&fixture).unwrap().count(), 1);
}

#[test]
fn human_and_json_invalid_input_are_equivalent() {
    let path = Path::new("C:relative.txt");
    let human = inspect_mode(path, false);
    let machine = inspect_mode(path, true);
    assert_eq!(human.status.code(), Some(2));
    assert_eq!(machine.status.code(), Some(2));
    assert!(human.stdout.is_empty());
    assert!(machine.stderr.is_empty());

    let fields = key_values(&stderr(&human));
    let json = String::from_utf8(machine.stdout).unwrap();
    assert_eq!(
        json,
        concat!(
            "{\"schema_version\":\"1.0\",\"operation\":\"inspect-path\",\"status\":\"invalid\",",
            "\"data\":{},\"warnings\":[],\"error\":{\"code\":\"absolute-drive-path-required\",",
            "\"message\":\"Invalid input path.\",\"retryable\":false}}\n"
        )
    );
    assert_eq!(fields["schema_version"], "1.0");
    assert_eq!(fields["operation"], "inspect-path");
    assert_eq!(fields["status"], "invalid");
    assert_eq!(fields["reason"], "absolute-drive-path-required");
    assert_eq!(fields["retryable"], "false");
}

#[test]
fn unimplemented_verify_is_rejected_instead_of_simulated() {
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["verify", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let json = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        json,
        concat!(
            "{\"schema_version\":\"1.0\",\"operation\":\"cli\",\"status\":\"invalid\",",
            "\"data\":{},\"warnings\":[],\"error\":{\"code\":\"invalid-arguments\",",
            "\"message\":\"Unsupported command line.\",\"retryable\":false}}\n"
        )
    );
    assert!(!json.contains("invalid-signature"));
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

#[test]
fn directory_is_blocked_instead_of_accepted_as_a_file() {
    let fixture = new_fixture("directory");
    let output = inspect(&fixture);
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("not-a-file"));
}

// Drive mappings mutate the host object-manager namespace, so this fixture is
// only created on a genuinely disposable CI runner; the project evidence rules
// forbid creating mappings, even temporary ones, on the user's host.
fn ci_disposable_environment() -> bool {
    env::var_os("GITHUB_ACTIONS").is_some_and(|value| value == "true")
}

struct SubstDrive(char);

impl SubstDrive {
    fn create(target: &Path) -> Option<Self> {
        for byte in (b'E'..=b'Z').rev() {
            let letter = byte as char;
            if Path::new(&format!(r"{letter}:\")).exists() {
                continue;
            }
            let created = Command::new("subst")
                .arg(format!("{letter}:"))
                .arg(target)
                .status()
                .is_ok_and(|status| status.success());
            if created {
                return Some(Self(letter));
            }
        }
        None
    }
}

impl Drop for SubstDrive {
    fn drop(&mut self) {
        let _ = Command::new("subst")
            .args([format!("{}:", self.0), "/d".to_string()])
            .status();
    }
}

#[test]
fn subst_mapped_drive_is_rejected_before_any_open() {
    if !ci_disposable_environment() {
        eprintln!("skipped: temporary drive mappings are limited to disposable CI runners");
        return;
    }
    let fixture = new_fixture("subst-mapping");
    fs::write(fixture.join("probe.txt"), b"synthetic").unwrap();
    let Some(drive) = SubstDrive::create(&fixture) else {
        panic!("no free drive letter on the disposable runner");
    };
    let probe = PathBuf::from(format!(r"{}:\probe.txt", drive.0));
    let output = inspect(&probe);
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("non-local-volume"));
}

fn tcp_endpoints_containing(ip: &str) -> usize {
    let output = Command::new("netstat")
        .args(["-n", "-p", "tcp"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains(ip))
        .count()
}

// RFC 5737 TEST-NET-2 is unroutable: a genuine network open would stall in TCP
// retransmission far beyond the probe budget, and its SYN_SENT state persists
// in the connection table long after the probe loop, so post-loop observation
// still detects any attempt. Synchronous rejection is instant per probe.
#[test]
fn unc_rejection_is_immediate_and_opens_no_network_connection() {
    let target = Path::new(r"\\198.51.100.77\share\file.txt");
    let start = Instant::now();
    for _ in 0..10 {
        let output = inspect(target);
        assert_eq!(output.status.code(), Some(3));
        assert!(stderr(&output).contains("unc-network-namespace"));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "unc rejection stalled as if network access was attempted: {elapsed:?}"
    );
    assert_eq!(
        tcp_endpoints_containing("198.51.100.77"),
        0,
        "a network endpoint to the unroutable unc target was observed"
    );
}

fn flip_directory(link: &Path, first: &Path, second: &Path, first_hidden: &mut bool) -> bool {
    let (hide, show) = if *first_hidden {
        (first, second)
    } else {
        (second, first)
    };
    if fs::rename(link, hide).is_err() {
        return false;
    }
    if fs::rename(show, link).is_err() {
        let _ = fs::rename(hide, link);
        return false;
    }
    *first_hidden = !*first_hidden;
    true
}

#[test]
fn junction_substitution_never_opens_the_redirected_file() {
    let fixture = new_fixture("race");
    let real = fixture.join("real");
    let bad = fixture.join("bad");
    fs::create_dir(&real).unwrap();
    fs::create_dir(&bad).unwrap();
    fs::write(real.join("file.txt"), b"x").unwrap();
    fs::write(bad.join("file.txt"), b"xx").unwrap();
    let link = fixture.join("link");
    make_junction(&bad, &link);
    let junction = fixture.join("junction");
    fs::rename(&link, &junction).unwrap();
    fs::rename(&real, &link).unwrap();
    let probe = link.join("file.txt");

    let stop = AtomicBool::new(false);
    let (counts, swaps) = thread::scope(|scope| {
        let mutator = scope.spawn(|| {
            let mut first_hidden = true;
            let mut swaps = 0usize;
            while !stop.load(Ordering::Relaxed) {
                if flip_directory(&link, &real, &junction, &mut first_hidden) {
                    swaps += 1;
                }
            }
            swaps
        });
        let mut counts = [0usize; 6];
        for _ in 0..1000 {
            match open_read_only(&probe) {
                Ok(file) => {
                    counts[0] += 1;
                    match file.metadata() {
                        Ok(metadata) if metadata.len() == 1 => {}
                        Ok(_) => counts[5] += 1,
                        Err(_) => counts[4] += 1,
                    }
                }
                Err(error) if error.reason == "reparse-point" => counts[1] += 1,
                Err(error) if error.reason == "path-not-found" => counts[2] += 1,
                Err(error) if error.reason == "sharing-violation" => counts[3] += 1,
                Err(_) => counts[4] += 1,
            }
        }
        stop.store(true, Ordering::Relaxed);
        (counts, mutator.join().unwrap())
    });
    let [
        successes,
        reparse_blocks,
        missing,
        sharing,
        other_failures,
        wrong_files,
    ] = counts;
    eprintln!(
        "race outcomes: correct={successes} reparse={reparse_blocks} missing={missing} sharing={sharing} other={other_failures} wrong={wrong_files} swaps={swaps}"
    );
    assert_eq!(wrong_files, 0);
    assert_eq!(other_failures, 0);
    assert!(successes > 0, "directory state was not observed");
    assert!(reparse_blocks > 0, "junction state was not observed");
    assert!(swaps > 0, "no completed directory/junction substitution");
}

#[test]
fn cli_probe_during_substitution_never_supports_the_redirected_path() {
    let fixture = new_fixture("cli-race");
    let real = fixture.join("real");
    let bad = fixture.join("bad");
    fs::create_dir(&real).unwrap();
    fs::create_dir(&bad).unwrap();
    fs::write(real.join("file.txt"), b"x").unwrap();
    let link = fixture.join("link");
    make_junction(&bad, &link);
    let junction = fixture.join("junction");
    fs::rename(&link, &junction).unwrap();
    fs::rename(&real, &link).unwrap();
    let probe = link.join("file.txt");
    let stop = AtomicBool::new(false);

    let (counts, swaps) = thread::scope(|scope| {
        let mutator = scope.spawn(|| {
            let mut first_hidden = true;
            let mut swaps = 0usize;
            while !stop.load(Ordering::Relaxed) {
                if flip_directory(&link, &real, &junction, &mut first_hidden) {
                    swaps += 1;
                    thread::sleep(Duration::from_millis(5));
                }
            }
            swaps
        });
        let mut counts = [0usize; 5];
        for _ in 0..40 {
            let output = Command::new(env!("CARGO_BIN_EXE_signet"))
                .args(["inspect-path"])
                .arg(&probe)
                .output();
            match output {
                Ok(output) if output.status.success() => counts[0] += 1,
                Ok(output) if stderr(&output).contains("reparse-point") => counts[1] += 1,
                Ok(output) if stderr(&output).contains("path-not-found") => counts[2] += 1,
                Ok(output) if stderr(&output).contains("sharing-violation") => counts[3] += 1,
                _ => counts[4] += 1,
            }
        }
        stop.store(true, Ordering::Relaxed);
        (counts, mutator.join().unwrap())
    });
    let [successes, reparse_blocks, missing, sharing, other_failures] = counts;
    eprintln!(
        "cli race outcomes: correct={successes} reparse={reparse_blocks} missing={missing} sharing={sharing} other={other_failures} swaps={swaps}"
    );
    assert_eq!(other_failures, 0);
    assert!(successes > 0, "CLI did not observe the directory state");
    assert!(reparse_blocks > 0, "CLI did not observe the junction state");
    assert!(swaps > 0, "no completed directory/junction substitution");
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn file_hash_reports_exact_digests_for_empty_and_unicode_named_files() {
    let fixture = new_fixture("hash-success");
    for (name, contents, digest) in [
        (
            "empty.bin",
            &b""[..],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "binary héllo 文本.bin",
            &b"synthetic secret marker"[..],
            "cd8861d7f8ffc617ac29cd55505d7da0195c1f79017285ca23c41e9af7f38431",
        ),
    ] {
        let file = fixture.join(name);
        fs::write(&file, contents).unwrap();
        let output = hash(&file);
        assert!(output.status.success(), "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("operation=file-hash"));
        assert!(text.contains("status=success"));
        assert!(text.contains(&format!("sha256={digest}")));
        assert!(text.contains(&format!("byte_length={}", contents.len())));
        assert!(text.contains("limit_bytes=67108864"));
        assert!(text.contains("warning=pdf-validation-not-performed"));
        assert!(!text.contains("synthetic secret marker"));

        let machine = hash_mode(&file, true);
        assert!(machine.status.success());
        assert!(machine.stderr.is_empty());
        let json = stdout(&machine);
        assert!(json.contains("\"operation\":\"file-hash\""));
        assert!(json.contains(&format!("\"sha256\":\"{digest}\"")));
        assert!(json.contains(&format!("\"byte_length\":{}", contents.len())));
        assert!(json.contains("\"limit_bytes\":67108864"));
        assert!(json.contains("pdf-validation-not-performed"));
        assert_eq!(fs::read(&file).unwrap(), contents);
    }
}

#[test]
fn file_hash_rejects_missing_and_directory_inputs() {
    let fixture = new_fixture("hash-failures");
    for (path, reason) in [
        (fixture.join("missing.bin"), "path-not-found"),
        (fixture.to_path_buf(), "not-a-file"),
    ] {
        let output = hash(&path);
        assert_eq!(output.status.code(), Some(3));
        let error = stderr(&output);
        assert!(error.contains("operation=file-hash"));
        assert!(error.contains("status=blocked"));
        assert!(error.contains(reason));
    }
}

#[test]
fn file_hash_rejects_an_unreadable_input() {
    let fixture = new_fixture("hash-unreadable");
    let file = fixture.join("deny-read.bin");
    fs::write(&file, b"synthetic").unwrap();
    let deny = Command::new("icacls")
        .arg(&file)
        .args(["/deny", "*S-1-1-0:R"])
        .status()
        .unwrap();
    assert!(deny.success());

    let output = hash(&file);
    let restore = Command::new("icacls")
        .arg(&file)
        .args(["/remove:d", "*S-1-1-0"])
        .status()
        .unwrap();
    assert!(restore.success());
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("access-denied"));
}

#[test]
fn file_hash_enforces_the_exact_64_mib_boundary() {
    let fixture = new_fixture("hash-size-boundary");
    let file = fixture.join("zeros.bin");
    fs::File::create(&file)
        .unwrap()
        .set_len(MAX_INPUT_BYTES)
        .unwrap();
    let output = hash(&file);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("byte_length=67108864"));
    assert!(
        text.contains("sha256=3b6a07d0d404fab4e23b6d34bc6696a6a312dd92821332385e5af7c01c421351")
    );

    fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(MAX_INPUT_BYTES + 1)
        .unwrap();
    let output = hash(&file);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("input-exceeds-64-mib"));
    assert_eq!(fs::metadata(&file).unwrap().len(), MAX_INPUT_BYTES + 1);
    assert_eq!(fs::read_dir(&fixture).unwrap().count(), 1);
}

#[test]
fn writer_child() {
    let Ok(mode) = env::var("SIGNET_WRITER_CHILD") else {
        return;
    };
    let path = PathBuf::from(env::var("SIGNET_WRITER_PATH").unwrap());
    let mut file = Some(
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap(),
    );
    if mode == "mapping" {
        let section = unsafe {
            CreateFileMappingW(
                file.as_ref().unwrap().as_raw_handle(),
                ptr::null(),
                PAGE_READWRITE,
                0,
                4096,
                ptr::null(),
            )
        };
        assert_ne!(section, ptr::null_mut());
        let view = unsafe { MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 4096) };
        assert!(!view.Value.is_null());
        unsafe {
            *view.Value.cast::<u8>() = b'm';
            assert_ne!(CloseHandle(section), 0);
        }
        drop(file.take());
    } else {
        assert_eq!(mode, "handle");
    }
    println!("signet-writer-ready");
    io::stdout().flush().unwrap();
    let mut done = String::new();
    io::stdin().read_line(&mut done).unwrap();
}

struct WriterProcess(Child);

impl Drop for WriterProcess {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

fn writer_process(file: &Path, mode: &str) -> WriterProcess {
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--exact", "writer_child", "--nocapture"])
        .env("SIGNET_WRITER_CHILD", mode)
        .env("SIGNET_WRITER_PATH", file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(
        io::BufReader::new(child.stdout.as_mut().unwrap())
            .lines()
            .any(|line| line.unwrap().contains("signet-writer-ready"))
    );
    WriterProcess(child)
}

#[test]
fn file_hash_fails_closed_while_a_writer_or_writable_mapping_exists() {
    let fixture = new_fixture("hash-writer-exclusion");
    for mode in ["handle", "mapping"] {
        let file = fixture.join(format!("{mode}.bin"));
        fs::write(&file, vec![b'x'; 4096]).unwrap();
        {
            let _writer = writer_process(&file, mode);
            assert!(fs::File::open(&file).is_ok(), "{mode} read control failed");
            let error = hash_path(&file).err().unwrap();
            assert_eq!(error.reason(), "sharing-violation");
            let output = hash(&file);
            assert_eq!(output.status.code(), Some(3), "{mode}: {}", stderr(&output));
            assert!(stderr(&output).contains("sharing-violation"));
        }
        let input = open_read_only_excluding_writers(&file).unwrap();
        assert!(fs::OpenOptions::new().write(true).open(&file).is_err());
        drop(input);
        assert!(hash(&file).status.success(), "{mode} cleanup failed");
    }
}

fn identity_list(path: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command
        .args(["identity", "list"])
        .env("SIGNET_TEST_CATALOG_DIR", path);
    if json {
        command.arg("--json");
    }
    command.output().unwrap()
}

fn write_catalog(directory: &Path, contents: &str) {
    fs::write(directory.join("identity-catalog.json"), contents).unwrap();
}

#[test]
fn identity_list_returns_only_names_and_ids_without_unlocking_vault() {
    let fixture = new_fixture("identity-list");
    write_catalog(
        &fixture,
        concat!(
            r#"{"schema_version":"signet.identity-catalog.v1","identities":["#,
            r#"{"id":"id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Personal"},"#,
            r#"{"id":"id:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","name":"Business"}]}"#,
        ),
    );
    let vault = fixture.join("identity-vault.bin");
    fs::write(&vault, b"synthetic locked vault marker").unwrap();
    let _vault_guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&vault)
        .unwrap();

    let human = identity_list(&fixture, false);
    let machine = identity_list(&fixture, true);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(machine.status.code(), Some(0));
    let human_text = String::from_utf8(human.stdout).unwrap();
    assert!(human_text.contains("identity.1.name=Personal"));
    assert!(human_text.contains("identity.2.name=Business"));
    assert!(human_text.contains("warning=catalog-hints-not-authorization"));

    let json: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    let entries = json["data"]["identities"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["id"], "id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(entries[0]["name"], "Personal");
    assert_eq!(entries[1]["name"], "Business");
    for entry in entries {
        let keys: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["id", "name"]);
    }
    let output = String::from_utf8_lossy(&machine.stdout);
    assert!(!output.contains("token"));
    assert!(!output.contains("pin"));
    assert!(!output.contains("synthetic locked vault marker"));
    drop(_vault_guard);
    assert_eq!(fs::read(&vault).unwrap(), b"synthetic locked vault marker");
}

#[test]
fn inconsistent_catalog_fails_closed_without_path_or_details() {
    let cases = [
        ("schema", r#"{"schema_version":"other","identities":[]}"#),
        (
            "duplicate-name",
            r#"{"schema_version":"signet.identity-catalog.v1","identities":[{"id":"id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Personal"},{"id":"id:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","name":"PERSONAL"}]}"#,
        ),
        (
            "duplicate-id",
            r#"{"schema_version":"signet.identity-catalog.v1","identities":[{"id":"id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Personal"},{"id":"id:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Business"}]}"#,
        ),
        (
            "secret-field",
            r#"{"schema_version":"signet.identity-catalog.v1","identities":[],"pin":"synthetic-pin-canary-3f9a"}"#,
        ),
    ];
    for (name, contents) in cases {
        let fixture = new_fixture(name);
        write_catalog(&fixture, contents);
        let output = identity_list(&fixture, false);
        assert_eq!(output.status.code(), Some(6));
        let text = stderr(&output);
        assert!(text.contains("catalog-unavailable"));
        assert!(!text.contains(&fixture.display().to_string()));
        assert!(!text.contains(PIN_CANARY));
    }
}

#[test]
fn catalog_path_junction_fails_closed() {
    let fixture = new_fixture("catalog-junction");
    let real = fixture.join("real");
    fs::create_dir(&real).unwrap();
    write_catalog(
        &real,
        r#"{"schema_version":"signet.identity-catalog.v1","identities":[]}"#,
    );
    let link = fixture.join("link");
    make_junction(&real, &link);

    let output = identity_list(&link, false);
    assert_eq!(output.status.code(), Some(6));
    assert!(stderr(&output).contains("catalog-unavailable"));
}
fn pdf_parse_mode(path: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command.args(["pdf", "parse-check"]);
    if json {
        command.arg("--json");
    }
    command.arg(path).output().unwrap()
}
fn pdf_parse(path: &Path) -> Output {
    pdf_parse_mode(path, false)
}
fn pdf_inspect_mode(path: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command.args(["pdf", "inspect"]);
    if json {
        command.arg("--json");
    }
    command.arg(path).output().unwrap()
}
fn signature_pdf(value: &str) -> Vec<u8> {
    let objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Annots [6 0 R] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        b"<< /FT /Sig /T (Parent) /Kids [6 0 R] >>".to_vec(),
        format!("<< /Type /Annot /Subtype /Widget /T (Child) /Rect [0 0 0 0]{value} >>").into_bytes(),
        b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /M (D:20260101120000Z) /ByteRange [0 10 20 30] /Contents <0102> >>".to_vec(),
    ];
    build_pdf(&objects, "")
}
fn build_pdf(objects: &[Vec<u8>], trailer_extra: &str) -> Vec<u8> {
    let mut pdf = b"%PDF-1.3\n".to_vec();
    let mut offsets = Vec::new();
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        writeln!(pdf, "{} 0 obj", index + 1).unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer\n<< /Size {} /Root 1 0 R {trailer_extra} >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf
}
fn base_objects(catalog_extra: Vec<u8>) -> Vec<Vec<u8>> {
    let mut catalog = b"<< /Type /Catalog /Pages 2 0 R".to_vec();
    catalog.extend_from_slice(&catalog_extra);
    catalog.extend_from_slice(b" >>");
    vec![
        catalog,
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>".to_vec(),
    ]
}
fn valid_pdf() -> Vec<u8> {
    build_pdf(&base_objects(Vec::new()), "")
}
fn stream_pdf(payload: &[u8]) -> Vec<u8> {
    let mut objects = base_objects(Vec::new());
    objects[2] = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Contents 4 0 R >>".to_vec();
    let mut stream = format!("<< /Length {} >>\nstream\n", payload.len()).into_bytes();
    stream.extend_from_slice(payload);
    stream.extend_from_slice(b"\nendstream");
    objects.push(stream);
    build_pdf(&objects, "")
}
fn counted_objects_pdf(count: usize) -> Vec<u8> {
    let mut objects = base_objects(Vec::new());
    objects.resize(count, b"null".to_vec());
    build_pdf(&objects, "")
}
fn encrypted_pdf(empty: bool) -> Vec<u8> {
    let material = if empty {
        "36451bd39d753b7c1d10922c28e6665aa4f3353fb0348b536893e3b1db5c579bf73b4c4b93c1a967065460b1a6ccaaaa28bf4e5e4e758a4164004e56fffa0108"
    } else {
        "6ef3764ad26cfe3cab68706fc26c9413d80d47b053374529a32e1405eeba42c157274ef0a0863b6ceb1b8365850e925328bf4e5e4e758a4164004e56fffa0108"
    };
    let (owner, user) = material.split_at(64);
    let mut objects = base_objects(Vec::new());
    objects.push(
        format!(
            "<< /V 2 /R 3 /Length 128 /P 4294967292 /Filter /Standard /O <{owner}> /U <{user}> >>"
        )
        .into_bytes(),
    );
    let trailer = "/Encrypt 4 0 R /ID [<6466636166353432373930333230366464313134343164306235626139363162><6466636166353432373930333230366464313134343164306235626139363162>]";
    build_pdf(&objects, trailer)
}
fn nested_pdf(depth: usize) -> Vec<u8> {
    let nested = format!(" /X {}1{}", "[".repeat(depth), "]".repeat(depth)).into_bytes();
    build_pdf(&base_objects(nested), "")
}
fn run_length_stream(prefix: &[u8], zeros: usize) -> Vec<u8> {
    let mut encoded = Vec::new();
    if !prefix.is_empty() {
        encoded.push(prefix.len() as u8 - 1);
        encoded.extend_from_slice(prefix);
    }
    encoded.extend([129, 0].repeat(zeros / 128));
    encoded.push(128);
    encoded
}
fn stream_object(payload: Vec<u8>, object_type: &str) -> Vec<u8> {
    let mut object = format!(
        "<< {object_type}/Length {} /Filter /RunLengthDecode >>\nstream\n",
        payload.len()
    )
    .into_bytes();
    object.extend_from_slice(&payload);
    object.extend_from_slice(b"\nendstream");
    object
}
fn compressed_bomb_pdf() -> Vec<u8> {
    let part = 40 * 1024 * 1024;
    let mut objects = base_objects(Vec::new());
    objects[2] = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Contents 5 0 R >>".to_vec();
    objects.push(stream_object(
        run_length_stream(b"5 0 null", part),
        "/Type /ObjStm /N 1 /First 4 ",
    ));
    objects.push(stream_object(run_length_stream(b"", part), ""));
    build_pdf(&objects, "")
}

fn filter_shape_pdf(filter: &str) -> Vec<u8> {
    let payload = [0, b'x', 128];
    let mut objects = base_objects(Vec::new());
    objects[2] = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Contents 4 0 R >>".to_vec();
    let mut stream = format!(
        "<< /Length {} /Filter {} >>\nstream\n",
        payload.len(),
        filter
    )
    .into_bytes();
    stream.extend_from_slice(&payload);
    stream.extend_from_slice(b"\nendstream");
    objects.push(stream);
    build_pdf(&objects, "")
}

#[test]
fn pdf_parse_check_accepts_a_supported_unencrypted_pdf() {
    let fixture = new_fixture("pdf-parse-valid");
    let file = fixture.join("valid.pdf");
    let bytes = valid_pdf();
    fs::write(&file, &bytes).unwrap();
    let output = pdf_parse(&file);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(text.contains("operation=pdf-parse-check"));
    assert!(text.contains("parseable=true"));
    assert!(text.contains("pdf-structure-only-not-validation"));
    assert!(text.contains("signature-validation-and-trust-not-performed"));
    assert!(!text.contains("MediaBox"));
    let machine = pdf_parse_mode(&file, true);
    let json = stdout(&machine);
    assert!(json.contains("\"parseable\":true"));
    let dense = format!("{}x{}", "[".repeat(70), "]".repeat(70));
    for payload in [b"/Encrypt".as_slice(), dense.as_bytes()] {
        fs::write(&file, stream_pdf(payload)).unwrap();
        assert!(pdf_parse(&file).status.success(), "stream payload rejected");
    }
}
#[test]
fn pdf_parse_check_rejects_malformed_truncated_and_unsupported_inputs() {
    let fixture = new_fixture("pdf-parse-invalid");
    let valid = valid_pdf();
    let mut unsupported = valid.clone();
    unsupported[5] = b'9';
    let mut damaged = valid.clone();
    let xref = damaged
        .windows(5)
        .position(|w| {
            w == b"xref
"
        })
        .unwrap()
        + 5;
    let count = xref + damaged[xref..].iter().position(|b| *b == b'\n').unwrap() + 1;
    let entry = count + damaged[count..].iter().position(|b| *b == b'\n').unwrap() + 1;
    damaged[entry + 9] += 1;
    for (name, bytes, reason) in [
        ("damaged-xref.pdf", damaged, "pdf-malformed"),
        (
            "malformed.pdf",
            b"%PDF-1.4\nnot a structure\n".to_vec(),
            "pdf-malformed",
        ),
        (
            "truncated.pdf",
            valid[..valid.len() / 2].to_vec(),
            "pdf-malformed",
        ),
        ("unsupported.pdf", unsupported, "pdf-unsupported"),
    ] {
        let file = fixture.join(name);
        fs::write(&file, bytes).unwrap();
        let output = pdf_parse(&file);
        assert_eq!(output.status.code(), Some(2), "{name}");
        let error = stderr(&output);
        assert!(error.contains("operation=pdf-parse-check"));
        assert!(error.contains(reason), "{name}: {error}");
    }
}
#[test]
fn pdf_parse_check_rejects_password_and_empty_password_encryption() {
    let fixture = new_fixture("pdf-parse-encrypted");
    for (name, empty) in [("empty.pdf", true), ("secret.pdf", false)] {
        let file = fixture.join(name);
        fs::write(&file, encrypted_pdf(empty)).unwrap();
        let output = pdf_parse(&file);
        assert_eq!(output.status.code(), Some(3), "{name}");
        let error = stderr(&output);
        assert!(
            error.contains("pdf-encrypted-unsupported"),
            "{name}: {error}"
        );
        assert!(!error.contains("36451bd3"));
    }
}
#[test]
fn pdf_parse_check_uses_the_local_boundary_and_input_limit() {
    let fixture = new_fixture("pdf-parse-boundary");
    let mut exact_bytes = valid_pdf();
    let insert = exact_bytes
        .windows(10)
        .position(|w| {
            w == b"startxref
"
        })
        .unwrap();
    exact_bytes.splice(
        insert..insert,
        std::iter::repeat_n(b' ', MAX_INPUT_BYTES as usize - exact_bytes.len()),
    );
    let exact = fixture.join("exact-64-mib.pdf");
    fs::write(&exact, exact_bytes).unwrap();
    assert!(pdf_parse(&exact).status.success());
    let large = fixture.join("large.pdf");
    fs::File::create(&large)
        .unwrap()
        .set_len(MAX_INPUT_BYTES + 1)
        .unwrap();
    let output = pdf_parse(&large);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("input-exceeds-64-mib"));
}
#[test]
fn pdf_parse_check_enforces_the_exact_object_count_boundary() {
    let fixture = new_fixture("pdf-parse-objects");
    for (count, accepted) in [(1024, true), (1025, false)] {
        let file = fixture.join(format!("objects-{count}.pdf"));
        fs::write(&file, counted_objects_pdf(count)).unwrap();
        let output = pdf_parse(&file);
        assert_eq!(output.status.success(), accepted, "count {count}");
        if !accepted {
            assert!(stderr(&output).contains("pdf-parser-limit-exceeded"));
        }
    }
}
#[test]
fn pdf_parse_check_enforces_the_exact_nesting_boundary() {
    let fixture = new_fixture("pdf-parse-nesting");
    for (depth, accepted) in [(63, true), (64, false)] {
        let file = fixture.join(format!("nested-{depth}.pdf"));
        fs::write(&file, nested_pdf(depth)).unwrap();
        let output = pdf_parse(&file);
        assert_eq!(output.status.success(), accepted, "depth {depth}");
        if !accepted {
            assert_eq!(output.status.code(), Some(2));
            assert!(stderr(&output).contains("pdf-parser-limit-exceeded"));
        }
    }
}
#[test]
fn stream_dictionary_nesting_is_counted() {
    let fixture = new_fixture("pdf-parse-stream-nesting");
    let nested = format!(" /X {}1{}", "[".repeat(64), "]".repeat(64));
    let payload = b"x".to_vec();
    let mut stream = format!(
        "<< /Length {}{} >>
stream
",
        payload.len(),
        nested
    )
    .into_bytes();
    stream.extend_from_slice(&payload);
    stream.extend_from_slice(
        b"
endstream",
    );
    let mut objects = base_objects(Vec::new());
    objects[2] = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Contents 4 0 R >>".to_vec();
    objects.push(stream);
    let file = fixture.join("nested-stream.pdf");
    fs::write(&file, build_pdf(&objects, "")).unwrap();
    let output = pdf_parse(&file);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("pdf-parser-limit-exceeded"));
}

#[test]
fn pdf_parse_check_enforces_the_aggregate_decoded_stream_limit() {
    let fixture = new_fixture("pdf-parse-bomb");
    let file = fixture.join("compressed-bomb.pdf");
    let bytes = compressed_bomb_pdf();
    fs::write(&file, &bytes).unwrap();
    let output = pdf_parse(&file);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("pdf-decompressed-limit-exceeded"));
}

#[test]
fn pdf_parse_check_rejects_invalid_filter_shapes_but_accepts_a_filter_array() {
    let fixture = new_fixture("pdf-parse-filter-shapes");
    for (name, filter, accepted) in [
        ("array.pdf", "[/RunLengthDecode]", true),
        ("integer.pdf", "12", false),
        ("mixed-array.pdf", "[/RunLengthDecode 12]", false),
        ("string.pdf", "(RunLengthDecode)", false),
    ] {
        let file = fixture.join(name);
        fs::write(&file, filter_shape_pdf(filter)).unwrap();
        let output = pdf_parse(&file);
        assert_eq!(output.status.success(), accepted, "{name}");
        if !accepted {
            assert_eq!(output.status.code(), Some(2), "{name}");
            assert!(stderr(&output).contains("pdf-unsupported"), "{name}");
        }
    }
}

#[test]
fn pdf_parse_check_human_and_json_results_are_equivalent() {
    let fixture = new_fixture("pdf-parse-result-parity");
    let file = fixture.join("valid.pdf");
    fs::write(&file, valid_pdf()).unwrap();
    let human = pdf_parse(&file);
    let machine = pdf_parse_mode(&file, true);
    assert!(human.stderr.is_empty());
    assert!(machine.stderr.is_empty());
    assert_eq!(human.status.code(), machine.status.code());
    let text = stdout(&human);
    let fields = key_values(&text);
    let json: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(
        json["schema_version"].as_str().unwrap(),
        fields["schema_version"]
    );
    assert_eq!(json["operation"].as_str().unwrap(), fields["operation"]);
    assert_eq!(json["status"].as_str().unwrap(), fields["status"]);
    assert_eq!(
        json["data"]["parseable"].as_bool().unwrap(),
        fields["parseable"].parse::<bool>().unwrap()
    );
    assert_eq!(
        json["data"]["byte_length"].as_u64().unwrap(),
        fields["byte_length"].parse::<u64>().unwrap()
    );
    assert_eq!(
        json["data"]["limit_bytes"].as_u64().unwrap(),
        fields["limit_bytes"].parse::<u64>().unwrap()
    );
    let human_warnings: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("warning="))
        .collect();
    let json_warnings: Vec<&str> = json["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|warning| warning.as_str().unwrap())
        .collect();
    assert_eq!(human_warnings, json_warnings);

    fs::write(&file, b"%PDF-1.4\nnot a structure\n").unwrap();
    let human = pdf_parse(&file);
    let machine = pdf_parse_mode(&file, true);
    assert!(human.stdout.is_empty());
    assert!(machine.stderr.is_empty());
    assert_eq!(human.status.code(), machine.status.code());
    let fields = key_values(&stderr(&human));
    let json: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(
        json["schema_version"].as_str().unwrap(),
        fields["schema_version"]
    );
    assert_eq!(json["operation"].as_str().unwrap(), fields["operation"]);
    assert_eq!(json["status"].as_str().unwrap(), fields["status"]);
    assert_eq!(json["error"]["code"].as_str().unwrap(), fields["reason"]);
    assert_eq!(
        json["error"]["message"].as_str().unwrap(),
        fields["message"]
    );
    assert_eq!(
        json["error"]["retryable"].as_bool().unwrap(),
        fields["retryable"].parse::<bool>().unwrap()
    );
}

#[test]
fn pdf_inspect_distinguishes_unsigned_empty_and_filled_fields() {
    let fixture = new_fixture("pdf-inspect-states");
    for (name, bytes, state) in [
        ("unsigned.pdf", valid_pdf(), "unsigned"),
        ("empty.pdf", signature_pdf(""), "empty-signature-fields"),
        ("indeterminate.pdf", signature_pdf(" /V 7"), "indeterminate"),
    ] {
        let file = fixture.join(name);
        fs::write(&file, bytes).unwrap();
        let output = pdf_inspect_mode(&file, false);
        assert!(output.status.success(), "{name}: {}", stderr(&output));
        assert!(stdout(&output).contains(&format!("signature_state={state}")));
    }

    let file = fixture.join("filled.pdf");
    let bytes = signature_pdf(" /V 7 0 R");
    fs::write(&file, &bytes).unwrap();
    let human = pdf_inspect_mode(&file, false);
    let machine = pdf_inspect_mode(&file, true);
    let fields = key_values(&stdout(&human));
    let json: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(json["operation"], "pdf-inspect");
    assert_eq!(json["data"]["pdf_state"], "parseable");
    assert_eq!(json["data"]["signature_state"], "filled-signature-fields");
    assert_eq!(json["data"]["byte_length"], bytes.len() as u64);
    assert_eq!(json["data"]["sha256"], hash_path(&file).unwrap().sha256);
    let human_fields: serde_json::Value =
        serde_json::from_str(&fields["signature_fields"]).unwrap();
    assert_eq!(json["data"]["signature_fields"], human_fields);
    let field = &json["data"]["signature_fields"][0];
    assert_eq!(field["name"], "Parent.Child");
    assert_eq!(field["filled"], true);
    assert_eq!(field["byte_range"], serde_json::json!([0, 10, 20, 30]));
    assert_eq!(field["subfilter"], "adbe.pkcs7.detached");
    assert_eq!(field["signing_time"], "D:20260101120000Z");
    assert_eq!(fs::read(&file).unwrap(), bytes);
    assert_eq!(fs::read_dir(&fixture).unwrap().count(), 4);
}

#[test]
fn pdf_inspect_failure_states_are_typed_and_not_unsigned() {
    let fixture = new_fixture("pdf-inspect-failures");
    let malformed = b"%PDF-1.4\nnot a structure\n".to_vec();
    let encrypted = encrypted_pdf(true);
    for (name, bytes, exit, pdf_state, reason) in [
        ("malformed.pdf", malformed, 2, "malformed", "pdf-malformed"),
        (
            "encrypted.pdf",
            encrypted,
            3,
            "encrypted",
            "pdf-encrypted-unsupported",
        ),
    ] {
        let file = fixture.join(name);
        fs::write(&file, &bytes).unwrap();
        let output = pdf_inspect_mode(&file, true);
        assert_eq!(output.status.code(), Some(exit), "{name}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["data"]["pdf_state"], pdf_state, "{name}");
        assert_eq!(json["data"]["signature_state"], "not-established", "{name}");
        assert!(json["data"]["signature_fields"].is_null(), "{name}");
        let sha256 = hash_path(&file).unwrap().sha256;
        assert_eq!(json["data"]["sha256"], sha256, "{name}");
        assert_eq!(json["data"]["byte_length"], bytes.len() as u64, "{name}");
        assert_eq!(json["error"]["code"], reason, "{name}");
    }

    let missing = fixture.join("missing.pdf");
    let output = pdf_inspect_mode(&missing, false);
    assert_eq!(output.status.code(), Some(3));
    let error = stderr(&output);
    assert!(error.contains("path-not-found"));
    assert!(!error.contains("signature_state=unsigned"));
}

#[test]
fn identity_setup_rejects_noninteractive_standard_input() {
    let fixture = new_fixture("identity-setup-noninteractive");
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
        command
            .args(["identity", "setup"])
            .env("SIGNET_TEST_CATALOG_DIR", &fixture);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(6));
        let text = if json {
            assert!(output.stderr.is_empty());
            String::from_utf8(output.stdout).unwrap()
        } else {
            assert!(output.stdout.is_empty());
            stderr(&output)
        };
        assert!(text.contains("private-console-unavailable"));
        assert!(!text.contains(&fixture.display().to_string()));
    }
    assert!(!fixture.join("identity-catalog.json").exists());
}

fn doctor_preview(fixture: &Path, args: &[&str], json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command
        .args(["doctor", "preview"])
        .args(args)
        .current_dir(fixture)
        .env("LOCALAPPDATA", fixture)
        .env("TEMP", fixture)
        .env("TMP", fixture);
    if json {
        command.arg("--json");
    }
    command.output().unwrap()
}

#[test]
fn doctor_preview_is_offline_by_default() {
    let fixture = new_fixture("doctor-offline");
    let default = doctor_preview(&fixture, &[], false);
    let explicit = doctor_preview(&fixture, &["--offline"], false);
    assert_eq!(default.status.code(), Some(0));
    assert_eq!(explicit.status.code(), Some(0));
    assert!(default.stderr.is_empty());
    assert_eq!(default.stdout, explicit.stdout);

    let text = String::from_utf8(default.stdout).unwrap();
    assert!(text.contains("operation=doctor-preview"));
    assert!(text.contains("checks_run=false"));
    assert!(text.contains("network_mode=offline-default"));
    assert!(text.contains("network_contact=false"));
    assert!(text.contains("network_authorization=separate-online-opt-in-required"));
    for id in [
        "pkcs11-module",
        "token-visibility",
        "certificate-selection",
        "clock",
        "trust-source",
    ] {
        assert!(text.contains(&format!(".id={id}")));
    }
    assert!(!text.contains(".id=output-directory"));
    assert!(!text.contains("kind=network"));
}

#[test]
fn doctor_preview_human_and_json_are_equivalent() {
    let fixture = new_fixture("doctor-equivalent");
    let target = "http://127.0.0.1:9/ocsp";
    let args = [
        "--checks",
        "pkcs11-module,clock,output-directory",
        "--network-target",
        target,
        "--network-target",
        "http://127.0.0.1:9/tsa",
    ];
    let human = doctor_preview(&fixture, &args, false);
    let machine = doctor_preview(&fixture, &args, true);
    assert_eq!(human.status.code(), Some(0));
    assert_eq!(machine.status.code(), Some(0));
    assert!(human.stderr.is_empty());
    assert!(machine.stderr.is_empty());

    let text = String::from_utf8(human.stdout).unwrap();
    let fields = key_values(&text);
    let json: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
    assert_eq!(fields["schema_version"], json["schema_version"]);
    assert_eq!(fields["operation"], json["operation"]);
    assert_eq!(fields["status"], json["status"]);
    let data = json["data"].as_object().unwrap();
    assert_eq!(data.len(), 9);
    for (key, value) in data {
        if key == "checks" {
            continue;
        }
        let expected = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_string);
        assert_eq!(fields[key.as_str()], expected);
    }
    let checks = json["data"]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 5);
    for (index, check) in checks.iter().enumerate() {
        let prefix = format!("check.{}", index + 1);
        let object = check.as_object().unwrap();
        assert_eq!(object.len(), 8);
        for (key, value) in object {
            assert_eq!(
                fields[format!("{prefix}.{key}").as_str()],
                value.as_str().unwrap()
            );
        }
    }
    assert_eq!(
        text.matches("warning=").count(),
        json["warnings"].as_array().unwrap().len()
    );
}

#[test]
fn doctor_preview_displays_target_without_contact_login_or_write() {
    let fixture = new_fixture("doctor-effects");
    let sentinel = fixture.join("sentinel.txt");
    let module = fixture.join("eTPKCS11.dll");
    fs::write(&sentinel, b"synthetic sentinel").unwrap();
    fs::write(&module, b"synthetic locked module").unwrap();
    let module_guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&module)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let target = format!("http://{}/ocsp", listener.local_addr().unwrap());
    let args = [
        "--checks",
        "output-directory",
        "--network-target",
        target.as_str(),
    ];

    let output = doctor_preview(&fixture, &args, false);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains(".id=output-directory"));
    assert!(text.contains("kind=network"));
    assert!(text.contains(&format!("target={target}")));
    assert!(text.contains("network_contact=false"));
    assert!(text.contains("token_access=false"));
    assert!(text.contains("token_login=false"));
    assert!(text.contains("browser_launch=false"));
    assert!(text.contains("persistent_write=false"));
    assert!(text.contains("state=proposed-not-run"));
    assert!(text.contains("network-destinations-require-separate-authorization"));
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"synthetic sentinel");
    drop(module_guard);
    assert_eq!(fs::read(&module).unwrap(), b"synthetic locked module");
    assert_eq!(fs::read_dir(&fixture).unwrap().count(), 2);
}

#[test]
fn doctor_preview_rejects_invalid_and_extra_arguments() {
    let fixture = new_fixture("doctor-invalid");
    let cases: &[&[&str]] = &[
        &["extra"],
        &["--online"],
        &["--offline", "--offline"],
        &["--checks"],
        &["--checks", "unknown-check"],
        &["--checks", "clock,clock"],
        &["--checks", "clock", "--checks", "clock"],
        &["--network-target"],
        &["--network-target", "ftp://127.0.0.1/"],
        &["--network-target", "http://127.0.0.1/?secret=1"],
        &["--network-target", "http://127.0.0.1:0/"],
        &["--network-target", "http://127.0.0.1:abc/"],
        &["--network-target", "http://127.0.0.1:65536/"],
        &["--network-target", "http://127.0.0.1:/"],
        &["--network-target", "http://127.0.0.1/\nwarning=fake"],
        &[
            "--network-target",
            "http://127.0.0.1/",
            "--network-target",
            "http://127.0.0.1/",
        ],
    ];
    for args in cases {
        let output = doctor_preview(&fixture, args, false);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let text = stderr(&output);
        assert!(text.contains("operation=doctor-preview"));
        assert!(text.contains("invalid-arguments"));
        let machine = doctor_preview(&fixture, args, true);
        assert_eq!(machine.status.code(), Some(2));
        assert!(machine.stderr.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&machine.stdout).unwrap();
        assert_eq!(json["operation"], "doctor-preview");
        assert_eq!(json["status"], "invalid");
        assert_eq!(json["error"]["code"], "invalid-arguments");
    }
    assert_eq!(fs::read_dir(&fixture).unwrap().count(), 0);
}

fn pdf_verify_mode(path: &Path, json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command.args(["pdf", "verify-integrity"]);
    if json {
        command.arg("--json");
    }
    command.arg(path).output().unwrap()
}

// Synthetic self-signed PKCS#7/CMS (RSA-2048, SHA-256) produced offline with
// OpenSSL over the exact byte ranges of signed_fixture below; no private key
// or real identity exists in this fixture.
const VERIFY_CMS_HEX: &str = "3082055406092a864886f70d010702a082054530820541020101310d300b0609608648016503040201300b06092a864886f70d010701a08203413082033d30820225a003020102021413b0a2fb4fed71236454a4995240b5529fb0b835300d06092a864886f70d01010b0500302d312b302906035504030c225369676e65742053796e74686574696320496e7465677269747920466978747572653020170d3236313231313031333833365a180f32313236313131373031333833365a302d312b302906035504030c225369676e65742053796e74686574696320496e74656772697479204669787475726530820122300d06092a864886f70d01010105000382010f003082010a0282010100b3578f404fdd392e96064c716d8fc83bfaf2fb481606564fadf973786a7766b2999952f69d6c609d6d16a6ad11f8830454d574acc90049dcf92e14dfdc11b3e9683aca9f4b05609540a75c21cbcae4dbab08baa9e7d55f55c9f03fd429dc8204038cdc2f028b43587310bfedcd5bea259ddbfd5fa62f2fac769a5626c83e5a0d123b3d7ec6be1c06b1736e88d32e55a40abadbd49651dd189614a9655d0117716f324d3624de181847f84c07a4c2f0c96c3c5ff3275ff89ecd7374e3399bba0cebad096728ce2a1069c85369bc5cadefdda626c2e9293a90bdc0f007864645cfe49344a771a9833eafd13e723c4a0aab6f0b611f1ea14f35f082f31e87a93e9b0203010001a3533051301d0603551d0e04160414c8dddf2ff8e90c1212e56d11d56f741140d434b1301f0603551d23041830168014c8dddf2ff8e90c1212e56d11d56f741140d434b1300f0603551d130101ff040530030101ff300d06092a864886f70d01010b05000382010100764046485b090c877677e15c213c6c882ad69e8a9e132b689cd3fd91816d9454dc6af0d06659ba44c3a13f1f9e4f6d5e6c5bdbfbaf34fbb94d6a42ecdeb484a068f9655fe1b5c4b34c590b75dff30473543d24b16c46c0530e7b130f295e9e7ff7ad8269c66a679a55c84c450311729c071a165d25c8a23d110822555e28cdf29b924fac85fb537db2b3efeab7c8f895e9a34b7838c1a38af67d1afb00a1ea3092cf4c19b3eab8bbebb2c43c81a6bcef11046aa0febb1b8991171ccd09bf092a9cbe0d70ed09b75c21de5c3ed64b8e4e529aff1f993b69f0299572cd8280b3c9a6eacb0bcfa8e59877f8b44210899db9115b4a29e4b327eed04172ef7ef2ba79318201d9308201d50201013045302d312b302906035504030c225369676e65742053796e74686574696320496e746567726974792046697874757265021413b0a2fb4fed71236454a4995240b5529fb0b835300b0609608648016503040201a069301806092a864886f70d010903310b06092a864886f70d010701301c06092a864886f70d010905310f170d3236313231313031333833365a302f06092a864886f70d01090431220420bbdab6f3e6c302dbd999ac62d7d12c5968073afebf095b42acc814007c4bc646300d06092a864886f70d010101050004820100874c1e455dc75c6262b838a3c2ebbd859db4c7847fbaf964728ec01ca3e681ca7587d4751f254b9dc7f8740fd4967faca238d9cd50708936f5c7e0941ea83d4be929e22b7f4464ba4081e56cfc5e1923f5c7ca5fab57a1d98f14bb6fe8a7b7da6f733891d4e3918f2f2721aa0b489f4e93408e9174b9b1063cccf92aa27ee41b1c2a20e474f7172cbd77440cb911a4d32c0a72e7f911fa4a368dd6326e94f514c26be39f71dc63b9905b02784cb761fefe5a3deb58e3de1be672fa1797cf689c3a65b4b4156858f9d3c79582a68fa64b35785f619d1ff9e7d52b7f9d6e602146dae28a841f1eeb33f5b72d396d175e3f7f105bf9dfa3a3e2e13be93b574286a5";
// Self-signed signer certificate embedded in VERIFY_CMS_HEX; anchoring it explicitly
// keeps positive verdicts valid once chain evaluation is enforced.
const VERIFY_SIGNER_CERT_HEX: &str = "3082033d30820225a003020102021413b0a2fb4fed71236454a4995240b5529fb0b835300d06092a864886f70d01010b0500302d312b302906035504030c225369676e65742053796e74686574696320496e7465677269747920466978747572653020170d3236313231313031333833365a180f32313236313131373031333833365a302d312b302906035504030c225369676e65742053796e74686574696320496e74656772697479204669787475726530820122300d06092a864886f70d01010105000382010f003082010a0282010100b3578f404fdd392e96064c716d8fc83bfaf2fb481606564fadf973786a7766b2999952f69d6c609d6d16a6ad11f8830454d574acc90049dcf92e14dfdc11b3e9683aca9f4b05609540a75c21cbcae4dbab08baa9e7d55f55c9f03fd429dc8204038cdc2f028b43587310bfedcd5bea259ddbfd5fa62f2fac769a5626c83e5a0d123b3d7ec6be1c06b1736e88d32e55a40abadbd49651dd189614a9655d0117716f324d3624de181847f84c07a4c2f0c96c3c5ff3275ff89ecd7374e3399bba0cebad096728ce2a1069c85369bc5cadefdda626c2e9293a90bdc0f007864645cfe49344a771a9833eafd13e723c4a0aab6f0b611f1ea14f35f082f31e87a93e9b0203010001a3533051301d0603551d0e04160414c8dddf2ff8e90c1212e56d11d56f741140d434b1301f0603551d23041830168014c8dddf2ff8e90c1212e56d11d56f741140d434b1300f0603551d130101ff040530030101ff300d06092a864886f70d01010b05000382010100764046485b090c877677e15c213c6c882ad69e8a9e132b689cd3fd91816d9454dc6af0d06659ba44c3a13f1f9e4f6d5e6c5bdbfbaf34fbb94d6a42ecdeb484a068f9655fe1b5c4b34c590b75dff30473543d24b16c46c0530e7b130f295e9e7ff7ad8269c66a679a55c84c450311729c071a165d25c8a23d110822555e28cdf29b924fac85fb537db2b3efeab7c8f895e9a34b7838c1a38af67d1afb00a1ea3092cf4c19b3eab8bbebb2c43c81a6bcef11046aa0febb1b8991171ccd09bf092a9cbe0d70ed09b75c21de5c3ed64b8e4e529aff1f993b69f0299572cd8280b3c9a6eacb0bcfa8e59877f8b44210899db9115b4a29e4b327eed04172ef7ef2ba79";

#[path = "fixture_data/mod.rs"]
mod fixture_data;
#[path = "revocation_data/mod.rs"]
mod revocation_data;

fn signed_fixture(subfilter: &str) -> Vec<u8> {
    let capacity = 4096usize;
    let signature = format!(
        "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /{subfilter} /M (D:20260101120000Z) /ByteRange [0 0000000000 0000000000 0000000000] /Contents <{}> >>",
        "0".repeat(capacity)
    );
    let objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Annots [6 0 R] >>".to_vec(),
        b"<< /Fields [5 0 R] >>".to_vec(),
        b"<< /FT /Sig /T (Parent) /Kids [6 0 R] >>".to_vec(),
        b"<< /Type /Annot /Subtype /Widget /T (Child) /Rect [0 0 0 0] /V 7 0 R >>".to_vec(),
        signature.into_bytes(),
    ];
    let mut pdf = build_pdf(&objects, "");
    let open = pdf.windows(10).position(|w| w == b"/Contents ").unwrap() + 10;
    let close = open + capacity + 2;
    let range = format!("[0 {open:010} {close:010} {:010}]", pdf.len() - close);
    let at = pdf.windows(11).position(|w| w == b"/ByteRange ").unwrap() + 11;
    pdf[at..at + range.len()].copy_from_slice(range.as_bytes());
    pdf[open + 1..open + 1 + VERIFY_CMS_HEX.len()].copy_from_slice(VERIFY_CMS_HEX.as_bytes());
    pdf
}

fn rewrite_byte_range(pdf: &mut [u8], range: [u64; 3]) {
    let at = pdf.windows(11).position(|w| w == b"/ByteRange ").unwrap() + 11;
    let text = format!("[0 {:010} {:010} {:010}]", range[0], range[1], range[2]);
    pdf[at..at + text.len()].copy_from_slice(text.as_bytes());
}

fn verify_bytes(fixture: &Path, name: &str, bytes: &[u8]) -> (i32, HashMap<String, String>) {
    let file = fixture.join(name);
    fs::write(&file, bytes).unwrap();
    let output = pdf_verify_mode(&file, false);
    // Every verify_bytes case is a failure outcome, which human mode writes to stderr.
    (
        output.status.code().unwrap_or(-1),
        key_values(&stderr(&output)),
    )
}

#[test]
fn pdf_verify_valid_signature_integrity_holds_but_verdict_needs_revocation() {
    let fixture = new_fixture("pdf-verify-valid");
    let file = fixture.join("signed.pdf");
    let bytes = signed_fixture("adbe.pkcs7.detached");
    fs::write(&file, &bytes).unwrap();
    let anchor = anchor_file(&fixture);
    let anchor = anchor.as_path();
    let anchor = [anchor];
    for json in [true, false] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
        command.args(["pdf", "verify-integrity"]);
        if json {
            command.arg("--json");
        }
        let output = command
            .arg(&file)
            .arg("--trust-anchor")
            .arg(anchor[0])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(4));
        let text = stdout(&output);
        assert!(!text.contains("certificate-trust-not-checked"));
        assert!(!text.contains(&file.display().to_string()));
        assert!(!text.contains(VERIFY_CMS_HEX));
    }
    let (code, json) = verify_json_with_anchors(&file, &anchor);
    assert_eq!(code, 4);
    assert_eq!(json["data"]["document_integrity"], "indeterminate");
    let signature = &json["data"]["signatures"][0];
    assert_eq!(signature["integrity"], "valid");
    assert_eq!(signature["coverage"], "complete");
    assert_eq!(signature["certificate_path"], "trusted");
    assert_eq!(signature["revocation"], "unknown");
    assert_eq!(fs::read(&file).unwrap(), bytes);
}

#[test]
fn pdf_verify_rejects_tampering_and_bad_ranges() {
    let fixture = new_fixture("pdf-verify-invalid");
    let valid = signed_fixture("adbe.pkcs7.detached");
    let mut tampered = valid.clone();
    tampered[100] ^= 1;
    let (code, out) = verify_bytes(&fixture, "tampered.pdf", &tampered);
    assert_eq!(code, 3);
    assert_eq!(out["document_integrity"], "invalid");
    assert!(out["signatures"].contains("signature-or-digest-mismatch"));
    for (name, range) in [
        ("overlap.pdf", [600, 500, 100]),
        ("out-of-file.pdf", [552, 4650, 99999]),
    ] {
        let mut bytes = valid.clone();
        rewrite_byte_range(&mut bytes, range);
        let (code, out) = verify_bytes(&fixture, name, &bytes);
        assert_eq!(code, 3);
        assert_eq!(out["document_integrity"], "invalid");
        assert!(out["signatures"].contains("byte-range-invalid"));
    }
    let mut shifted = valid.clone();
    rewrite_byte_range(&mut shifted, [553, 4650, 236]);
    let (code, out) = verify_bytes(&fixture, "shifted.pdf", &shifted);
    assert_eq!(code, 3);
    assert_eq!(out["document_integrity"], "invalid");
}

#[test]
fn pdf_verify_unsupported_and_malformed_are_never_valid() {
    let fixture = new_fixture("pdf-verify-never-valid");
    let valid = signed_fixture("adbe.pkcs7.detached");
    let unsupported = signed_fixture("adbe.x509.rsa_sha1");
    let (code, out) = verify_bytes(&fixture, "subfilter.pdf", &unsupported);
    assert_eq!(code, 4);
    assert_eq!(out["document_integrity"], "indeterminate");
    assert!(out["signatures"].contains("subfilter-unsupported"));
    let mut corrupt = valid.clone();
    corrupt[2953] = if corrupt[2953] == b'f' { b'e' } else { b'f' }; // inside CMS RSA signature value
    let (code, out) = verify_bytes(&fixture, "corrupt-cms.pdf", &corrupt);
    assert_eq!(code, 3);
    assert_eq!(out["document_integrity"], "invalid");
    let (code, out) = verify_bytes(&fixture, "unsigned.pdf", &valid_pdf());
    assert_eq!(code, 3);
    assert_eq!(out["document_integrity"], "unsigned");
}

fn append_update(pdf: &mut Vec<u8>, objects: &[(u32, Vec<u8>)]) {
    let marker = b"startxref\n";
    let at = pdf
        .windows(marker.len())
        .rposition(|w| w == marker)
        .unwrap()
        + marker.len();
    let end = at + pdf[at..].iter().position(|b| !b.is_ascii_digit()).unwrap();
    let prev: usize = std::str::from_utf8(&pdf[at..end]).unwrap().parse().unwrap();
    let mut offsets = Vec::new();
    for (num, body) in objects {
        offsets.push((*num, pdf.len()));
        writeln!(pdf, "{num} 0 obj").unwrap();
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    writeln!(pdf, "xref").unwrap();
    for (num, offset) in &offsets {
        writeln!(pdf, "{num} 1").unwrap();
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    let size = objects
        .iter()
        .map(|(num, _)| *num + 1)
        .max()
        .unwrap()
        .max(8);
    write!(
        pdf,
        "trailer\n<< /Size {size} /Root 1 0 R /Prev {prev} >>\nstartxref\n{xref}\n%%EOF\n"
    )
    .unwrap();
}

fn verify_json_with_anchors(path: &Path, anchors: &[&Path]) -> (i32, serde_json::Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
    command.args(["pdf", "verify-integrity", "--json"]);
    command.arg(path);
    for anchor in anchors {
        command.arg("--trust-anchor").arg(anchor);
    }
    let output = command.output().expect("signet run");
    (
        output.status.code().unwrap_or(-1),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn anchor_file(fixture: &Path) -> PathBuf {
    let file = fixture.join("anchor.der");
    fs::write(&file, hex_bytes(VERIFY_SIGNER_CERT_HEX)).unwrap();
    file
}

fn verify_json(path: &Path) -> (i32, serde_json::Value) {
    let fixture = path.parent().unwrap().to_path_buf();
    let anchor = fixture.join("anchor.der");
    if anchor.exists() {
        verify_json_with_anchors(path, &[&anchor])
    } else {
        let output = pdf_verify_mode(path, true);
        (
            output.status.code().unwrap_or(-1),
            serde_json::from_slice(&output.stdout).unwrap(),
        )
    }
}

fn obj(num: u32, body: &str) -> (u32, Vec<u8>) {
    (num, body.as_bytes().to_vec())
}

fn revised(fixture: &Path, name: &str, objects: &[(u32, Vec<u8>)]) -> (i32, serde_json::Value) {
    let mut bytes = signed_fixture("adbe.pkcs7.detached");
    append_update(&mut bytes, objects);
    let file = fixture.join(name);
    fs::write(&file, &bytes).unwrap();
    anchor_file(fixture);
    verify_json(&file)
}

#[test]
fn pdf_verify_classifies_later_revision_changes() {
    let fixture = new_fixture("pdf-verify-revisions");
    // Confined cases must pass; forbidden invalidates; anything else degrades.
    let cases: [(&str, u32, &str, i32, &str); 3] = [
        (
            "permitted.pdf",
            5,
            "<< /FT /Sig /T (Parent) /Kids [6 0 R] /V 7 0 R >>",
            4,
            "permitted",
        ),
        (
            "forbidden.pdf",
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 9 9] /Annots [6 0 R] >>",
            3,
            "forbidden",
        ),
        (
            "unknown.pdf",
            5,
            "<< /FT /Sig /T (Parent) /Kids [6 0 R] /V 7 0 R /Ff 1 >>",
            4,
            "unknown",
        ),
    ];
    for (name, number, body, code, modifications) in cases {
        let (actual, json) = revised(&fixture, name, &[obj(number, body)]);
        assert_eq!(actual, code, "{json}");
        let sig = &json["data"]["signatures"][0];
        assert_eq!(sig["later_modifications"], modifications);
        let reasons = sig["reasons"].to_string();
        assert_eq!(
            reasons.contains("later-modification-forbidden"),
            modifications == "forbidden"
        );
    }
}

#[test]
fn pdf_verify_multiple_signatures_keep_results_and_invalid_dominates() {
    let fixture = new_fixture("pdf-verify-multisig");
    // Second signature wired in through a confined /Fields prefix extension,
    // carrying garbage CMS bytes so its integrity is invalid.
    let (code, json) = revised(
        &fixture,
        "multisig.pdf",
        &[
            obj(8, "<< /FT /Sig /T (Second) /V 9 0 R >>"),
            obj(
                9,
                "<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange [0 10 20 30] /Contents <deadbeef> >>",
            ),
            obj(4, "<< /Fields [5 0 R 8 0 R] >>"),
        ],
    );
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["data"]["document_integrity"], "invalid");
    let sigs = json["data"]["signatures"].as_array().unwrap();
    assert_eq!(sigs.len(), 2, "{json}");
    assert_eq!(sigs[0]["integrity"], "valid", "{json}");
    assert_eq!(sigs[0]["later_modifications"], "permitted", "{json}");
    assert_ne!(sigs[1]["integrity"], "valid", "{json}");
}

#[test]
fn pdf_verify_certificate_chain_verdicts_are_distinct() {
    use fixture_data::*;
    let fixture = new_fixture("pdf-verify-chains");
    let root = fixture.join("root.der");
    fs::write(&root, hex_bytes(SYNTHETIC_ROOT_CA)).unwrap();
    let write = |name: &str, hex: &str| {
        let file = fixture.join(name);
        fs::write(&file, hex_bytes(hex)).unwrap();
        file
    };
    let valid = write("valid.pdf", CHAIN_VALID_PDF);
    let expired = write("expired.pdf", CHAIN_EXPIRED_PDF);
    let untrusted = write("untrusted.pdf", CHAIN_UNTRUSTED_PDF);

    // Trusted chain without revocation evidence is indeterminate: the path
    // is trusted but full-valid additionally requires good revocation evidence.
    let (code, json) = verify_json_with_anchors(&valid, &[&root]);
    assert_eq!(code, 4);
    assert_eq!(json["data"]["document_integrity"], "indeterminate");
    let signature = &json["data"]["signatures"][0];
    assert_eq!(signature["integrity"], "valid");
    assert_eq!(signature["certificate_path"], "trusted");

    // Expired signer: path is invalid and dominates; trust never reads valid.
    let (code, json) = verify_json_with_anchors(&expired, &[&root]);
    assert_eq!(code, 3);
    assert_eq!(json["data"]["document_integrity"], "invalid");
    assert_eq!(json["data"]["signatures"][0]["certificate_path"], "invalid");

    // Chain to an unknown root: untrusted, never valid, never invalid.
    let (code, json) = verify_json_with_anchors(&untrusted, &[&root]);
    assert_eq!(code, 4);
    assert_eq!(json["data"]["document_integrity"], "indeterminate");
    assert_eq!(
        json["data"]["signatures"][0]["certificate_path"],
        "untrusted"
    );

    // Without anchors even a well-formed chain is untrusted, never valid.
    let (code, json) = verify_json_with_anchors(&valid, &[]);
    assert_eq!(code, 4);
    assert_eq!(
        json["data"]["signatures"][0]["certificate_path"],
        "untrusted"
    );

    // Trust state never bleeds into the integrity dimension.
    assert_eq!(json["data"]["signatures"][0]["integrity"], "valid");
}

#[test]
fn pdf_verify_online_retrieval_fetches_crl_evidence_end_to_end() {
    use revocation_data::*;
    use std::sync::{Arc, Mutex};
    let fixture = new_fixture("pdf-verify-online");
    let file = fixture.join("revac.pdf");
    fs::write(&file, hex_bytes(REVAC_PDF)).unwrap();
    let root = fixture.join("root.der");
    fs::write(&root, hex_bytes(REVAC_ROOT_CA)).unwrap();
    let crl_bytes = hex_bytes(CRL_GOOD);
    // Harness-backed fetcher serving the valid CRL for any requested URL,
    // recording exactly which URLs were requested.
    let requested: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log = requested.clone();
    let serve = move |url: &str| -> Result<Vec<u8>, &'static str> {
        log.lock().unwrap().push(url.to_string());
        Ok(crl_bytes.clone())
    };
    let report = signet::pdf_verify::verify_path_with_fetcher(
        &file,
        &[hex_bytes(REVAC_ROOT_CA)],
        &[],
        &[],
        Some(&serve),
    )
    .unwrap();
    // Evidence retrieved from the disclosed CRL endpoint joins validation:
    // the document reaches full-valid without any locally supplied CRL.
    assert_eq!(report.document_integrity, "valid");
    assert!(report.online);
    let requests = requested.lock().unwrap();
    assert_eq!(
        requests.as_slice(),
        ["http://crl.example.com/ca.crl".to_string()].as_slice(),
        "{requests:?}"
    );
    let crl_endpoint = report
        .endpoints
        .iter()
        .find(|e| e.url == "http://crl.example.com/ca.crl")
        .unwrap();
    assert_eq!(crl_endpoint.retrieval, Some("fetched"));
    assert!(report.online);
    // The https-less ldap endpoint is never attempted; OCSP endpoints are
    // disclosure-only in this slice.
    let ldap = report
        .endpoints
        .iter()
        .find(|e| e.url.starts_with("ldap"))
        .unwrap();
    assert_eq!(ldap.retrieval, Some("skipped-url-rejected"));
    let ocsp = report.endpoints.iter().find(|e| e.kind == "ocsp").unwrap();
    assert_eq!(ocsp.retrieval, Some("skipped-ocsp-unsupported"));
}

#[test]
fn pdf_verify_offline_mode_makes_zero_network_requests() {
    use revocation_data::*;
    use std::sync::{Arc, Mutex};
    let fixture = new_fixture("pdf-verify-offline-zero");
    let file = fixture.join("revac.pdf");
    fs::write(&file, hex_bytes(REVAC_PDF)).unwrap();
    // Differential evidence over the injectable provider seam: the same
    // input, same anchors, no local CRL evidence. Offline mode must not
    // produce the valid verdict the online run reaches, because it cannot
    // fetch — and endpoint disclosures must carry no retrieval outcome.
    let offline =
        signet::pdf_verify::verify_path(&file, &[hex_bytes(REVAC_ROOT_CA)], &[], &[]).unwrap();
    assert_eq!(offline.document_integrity, "indeterminate");
    assert!(!offline.online);
    assert!(offline.endpoints.iter().all(|e| e.retrieval.is_none()));
    assert_eq!(offline.signatures[0].revocation, "unknown");
    // The recording provider proves the injection seam itself is live: when
    // present, it IS consulted; therefore its absence offline is meaningful.
    let requested: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let log = requested.clone();
    let recorder = move |url: &str| -> Result<Vec<u8>, &'static str> {
        log.lock().unwrap().push(url.to_string());
        Err("harness-no-evidence")
    };
    let online = signet::pdf_verify::verify_path_with_fetcher(
        &file,
        &[hex_bytes(REVAC_ROOT_CA)],
        &[],
        &[],
        Some(&recorder),
    )
    .unwrap();
    assert!(
        !requested.lock().unwrap().is_empty(),
        "online mode must consult the provider"
    );
    assert_eq!(online.document_integrity, "indeterminate");
    let crl_endpoint = online
        .endpoints
        .iter()
        .find(|e| e.url == "http://crl.example.com/ca.crl")
        .unwrap();
    assert_eq!(crl_endpoint.retrieval, Some("harness-no-evidence"));
}

#[test]
fn pdf_verify_discloses_discovered_endpoints_as_untrusted() {
    use revocation_data::*;
    let fixture = new_fixture("pdf-verify-endpoints");
    let file = fixture.join("revac.pdf");
    fs::write(&file, hex_bytes(REVAC_PDF)).unwrap();
    let root = fixture.join("root.der");
    fs::write(&root, hex_bytes(REVAC_ROOT_CA)).unwrap();
    let crl = fixture.join("good.crl");
    fs::write(&crl, hex_bytes(CRL_GOOD)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["pdf", "verify-integrity", "--json"])
        .arg(&file)
        .arg("--trust-anchor")
        .arg(&root)
        .arg("--crl")
        .arg(&crl)
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["data"]["network_mode"], "offline");
    let endpoints = json["data"]["endpoints"].as_array().unwrap();
    // The signer certificate carries an OCSP AIA URL and a CRLDP with one
    // http URL plus one ldap URL; all are disclosed untrusted and uncontacted.
    let ocsp = endpoints.iter().find(|e| e["kind"] == "ocsp").unwrap();
    assert_eq!(ocsp["url"], "http://ocsp.example.com/");
    assert_eq!(ocsp["policy"], "valid-endpoint-untrusted");
    assert_eq!(ocsp["trust"], "untrusted");
    assert_eq!(ocsp["contacted"], false);
    let http_crl = endpoints
        .iter()
        .find(|e| e["kind"] == "crl" && e["url"].as_str().unwrap().starts_with("http"))
        .unwrap();
    assert_eq!(http_crl["url"], "http://crl.example.com/ca.crl");
    assert_eq!(http_crl["policy"], "valid-endpoint-untrusted");
    // The ldap URL is disclosed but flagged scheme-rejected, never contacted.
    let ldap = endpoints
        .iter()
        .find(|e| e["url"].as_str().unwrap().starts_with("ldap"))
        .unwrap();
    assert_eq!(ldap["policy"], "rejected-unsupported-scheme");
    assert_eq!(ldap["contacted"], false);
    // Offline verification is unaffected by discovery: evidence-based verdict.
    assert_eq!(json["data"]["document_integrity"], "valid");
}

#[test]
fn pdf_verify_revocation_evidence_verdicts_are_distinct() {
    use revocation_data::*;
    let fixture = new_fixture("pdf-verify-revocation");
    let file = fixture.join("revac.pdf");
    fs::write(&file, hex_bytes(REVAC_PDF)).unwrap();
    let root = fixture.join("root.der");
    fs::write(&root, hex_bytes(REVAC_ROOT_CA)).unwrap();
    let evidence = |label: &str, hex: &str| {
        let path = fixture.join(label);
        fs::write(&path, hex_bytes(hex)).unwrap();
        path
    };
    let good = evidence("good.crl", CRL_GOOD);
    let revoked = evidence("revoked.crl", CRL_REVOKED);
    let stale = evidence("stale.crl", CRL_STALE);
    let wrong_scope = evidence("wrong.crl", CRL_WRONG_SCOPE);
    let run = |input: &Path, crl: Option<&Path>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
        command.args(["pdf", "verify-integrity", "--json"]);
        command.arg(input);
        command.arg("--trust-anchor").arg(&root);
        if let Some(crl) = crl {
            command.arg("--crl").arg(crl);
        }
        let output = command.output().unwrap();
        (
            output.status.code().unwrap_or(-1),
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        )
    };
    let run_ocsp = |ocsp: &str| {
        let path = fixture.join("evidence.ocsp");
        fs::write(&path, hex_bytes(ocsp)).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
        command.args(["pdf", "verify-integrity", "--json"]);
        command.arg(&file);
        command.arg("--trust-anchor").arg(&root);
        command.arg("--ocsp").arg(&path);
        let output = command.output().unwrap();
        (
            output.status.code().unwrap_or(-1),
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        )
    };

    // Authenticated good evidence with a trusted chain yields full valid.
    let (code, json) = run(&file, Some(&good));
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["data"]["document_integrity"], "valid");
    let sig = json["data"]["signatures"][0].clone();
    assert_eq!(sig["revocation"], "good");
    assert_eq!(sig["certificate_path"], "trusted");

    // Verified revoked evidence dominates to invalid.
    let (code, json) = run(&file, Some(&revoked));
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "revoked");
    assert_eq!(json["data"]["document_integrity"], "invalid");

    // Stale evidence is unknown - never good, never valid.
    let (code, json) = run(&file, Some(&stale));
    assert_eq!(code, 4, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "unknown");
    assert!(
        json["data"]["signatures"][0]["reasons"]
            .to_string()
            .contains("revocation-evidence-stale")
    );

    // Out-of-scope evidence is rejected as evidence; verdict indeterminate.
    let (code, json) = run(&file, Some(&wrong_scope));
    assert_eq!(code, 4, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "unknown");

    // OCSP evidence produces the same distinct verdicts.
    let (code, json) = run_ocsp(OCSP_GOOD);
    assert_eq!(code, 0, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "good");
    assert_eq!(json["data"]["document_integrity"], "valid");
    let (code, json) = run_ocsp(OCSP_REVOKED);
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "revoked");
    let (code, json) = run_ocsp(OCSP_STALE);
    assert_eq!(code, 4, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "unknown");

    // Unauthorized OCSP signer is rejected as evidence.
    let (code, json) = run_ocsp(OCSP_UNAUTHORIZED);
    assert_eq!(code, 4, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "unknown");
    assert!(
        json["data"]["signatures"][0]["reasons"]
            .to_string()
            .contains("revocation-ocsp-signer-unauthorized")
    );

    // Absent evidence is indeterminate under the default policy.
    let (code, json) = run(&file, None);
    assert_eq!(code, 4, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "unknown");
    assert_eq!(json["data"]["signatures"][0]["integrity"], "valid");
}

#[test]
fn pdf_verify_ocsp_response_without_response_bytes_is_rejected() {
    use revocation_data::*;
    let fixture = new_fixture("probe-nb");
    let file = fixture.join("signed.pdf");
    fs::write(&file, hex_bytes(REVAC_PDF)).unwrap();
    let root = fixture.join("root.der");
    fs::write(&root, hex_bytes(REVAC_ROOT_CA)).unwrap();
    let ocsp = fixture.join("nb.ocsp");
    fs::write(&ocsp, [0x30u8, 0x03, 0x0A, 0x01, 0x00]).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_signet"))
        .args(["pdf", "verify-integrity", "--json"])
        .arg(&file)
        .arg("--trust-anchor")
        .arg(&root)
        .arg("--ocsp")
        .arg(&ocsp)
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        json["data"]["signatures"][0]["revocation"], "unknown",
        "{json}"
    );
}
#[test]
fn pdf_verify_revocation_rejects_rogue_issuer_impersonation() {
    use revocation_data::*;
    let fixture = new_fixture("pdf-verify-rogue");
    // The CMS embeds an impersonator certificate copying the issuer name
    // verbatim under an attacker key, ahead of the genuine intermediate.
    let file = fixture.join("rogue.pdf");
    fs::write(&file, hex_bytes(REVAC_ROGUE_PDF)).unwrap();
    let root = fixture.join("root.der");
    fs::write(&root, hex_bytes(REVAC_ROOT_CA)).unwrap();
    let forged = fixture.join("forged.crl");
    fs::write(&forged, hex_bytes(CRL_ROGUE_SIGNED)).unwrap();
    let real_revoked = fixture.join("real.crl");
    fs::write(&real_revoked, hex_bytes(CRL_REVOKED)).unwrap();
    let run = |crl: &Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_signet"));
        command.args(["pdf", "verify-integrity", "--json"]);
        command.arg(&file);
        command.arg("--trust-anchor").arg(&root);
        command.arg("--crl").arg(crl);
        let output = command.output().unwrap();
        (
            output.status.code().unwrap_or(-1),
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        )
    };

    // A forged CRL signed by the impersonator key must never read as good.
    let (code, json) = run(&forged);
    assert_eq!(code, 4, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "unknown");
    assert_ne!(json["data"]["document_integrity"], "valid");

    // Genuine revoked evidence still dominates despite the embedded decoy.
    let (code, json) = run(&real_revoked);
    assert_eq!(code, 3, "{json}");
    assert_eq!(json["data"]["signatures"][0]["revocation"], "revoked");
}

#[test]
fn pdf_verify_revision_evasion_regressions() {
    let fixture = new_fixture("pdf-verify-evasion");
    // Newline-delimited object header must not hide a forbidden redefinition.
    let mut bytes = signed_fixture("adbe.pkcs7.detached");
    append_update(
        &mut bytes,
        &[obj(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 9 9] /Annots [6 0 R] >>",
        )],
    );
    let at = bytes.windows(7).rposition(|w| w == b"3 0 obj").unwrap();
    bytes[at + 3] = b'\n';
    let file = fixture.join("newline-header.pdf");
    fs::write(&file, &bytes).unwrap();
    let (code, json) = verify_json(&file);
    assert_eq!(code, 3, "{json}");
    assert_eq!(
        json["data"]["signatures"][0]["later_modifications"],
        "forbidden"
    );
    // An escaped /ObjS#74m object-stream name must degrade to unknown.
    let (code, json) = revised(
        &fixture,
        "escaped-objstm.pdf",
        &[obj(8, "<< /Type /ObjS#74m /N 1 /First 4 >>")],
    );
    assert_eq!(code, 4, "{json}");
    assert_eq!(
        json["data"]["signatures"][0]["later_modifications"],
        "unknown"
    );
    // Duplicate dictionary keys are reader-dependent: never a valid verdict.
    let (code, json) = revised(
        &fixture,
        "duplicate-keys.pdf",
        &[obj(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 9 9] /Annots [6 0 R] /Annots [] >>",
        )],
    );
    assert!(code != 0, "{json}");
    assert_ne!(
        json["data"]["signatures"][0]["later_modifications"],
        "permitted"
    );
    // A bare closing parenthesis must terminate and never pass.
    let (code, json) = revised(&fixture, "bare-paren.pdf", &[obj(3, "<< /K 1 ) >>")]);
    assert!(code != 0, "{json}");
    assert_ne!(
        json["data"]["signatures"][0]["later_modifications"],
        "permitted"
    );
}

#[test]
fn pdf_verify_revision_stream_and_xref_regressions() {
    let fixture = new_fixture("pdf-verify-stream-xref");
    // Redefining a dictionary object into stream form is never confined:
    // stream bytes cannot be diffed, so modification is forbidden.
    let (code, json) = revised(
        &fixture,
        "streamed.pdf",
        &[obj(
            3,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 9 9] /Length 4 >>\nstream\nabcd\nendstream",
        )],
    );
    assert_eq!(code, 3, "{json}");
    assert_eq!(
        json["data"]["signatures"][0]["later_modifications"],
        "forbidden"
    );
    // An xref entry pointing back into the signed region must never yield
    // a valid verdict, regardless of how far parsing degrades.
    let mut bytes = signed_fixture("adbe.pkcs7.detached");
    append_update(
        &mut bytes,
        &[obj(5, "<< /FT /Sig /T (Parent) /Kids [6 0 R] /V 7 0 R >>")],
    );
    let marker = b"xref\n5 1\n";
    let at = bytes
        .windows(marker.len())
        .rposition(|w| w == marker)
        .unwrap()
        + marker.len();
    bytes[at..at + 10].copy_from_slice(b"0000000009");
    let file = fixture.join("xref-backref.pdf");
    fs::write(&file, &bytes).unwrap();
    let (code, json) = verify_json(&file);
    assert!(code != 0, "{json}");
    assert_ne!(
        json["data"]["signatures"][0]["later_modifications"],
        "permitted"
    );
}

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn revocation_fixtures_are_wellformed_and_signed() {
    use revocation_data::*;
    let fixture = new_fixture("revac-fixture-probe");
    let file = fixture.join("revac.pdf");
    fs::write(&file, hex_bytes(REVAC_PDF)).unwrap();
    let (_code, json) = verify_json(&file);
    assert_eq!(json["data"]["signatures"][0]["integrity"], "valid");
    for hex in [
        CRL_GOOD,
        CRL_REVOKED,
        CRL_STALE,
        CRL_WRONG_SCOPE,
        OCSP_GOOD,
        OCSP_REVOKED,
        OCSP_STALE,
        OCSP_UNAUTHORIZED,
    ] {
        assert!(hex_bytes(hex).len() > 100);
    }
    // Revoked membership differs between good and revoked CRLs by construction;
    // detailed validation semantics land with the evidence engine.
    assert_ne!(CRL_GOOD, CRL_REVOKED);
    assert_ne!(OCSP_GOOD, OCSP_REVOKED);
}

#[test]
fn chain_fixtures_carry_valid_integrity() {
    let fixture = new_fixture("chain-fixture-probe");
    for (label, hex) in [
        ("valid", fixture_data::CHAIN_VALID_PDF),
        ("expired", fixture_data::CHAIN_EXPIRED_PDF),
        ("untrusted", fixture_data::CHAIN_UNTRUSTED_PDF),
    ] {
        let file = fixture.join(format!("chain-{label}.pdf"));
        fs::write(&file, hex_bytes(hex)).unwrap();
        let (_code, json) = verify_json(&file);
        assert_eq!(
            json["data"]["signatures"][0]["integrity"], "valid",
            "{label}: {json}"
        );
    }
}
