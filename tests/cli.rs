#![cfg(windows)]

use std::{
    env, fs, io,
    mem::size_of,
    net::{Ipv4Addr, TcpListener, TcpStream},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::{Path, PathBuf},
    process::{Command, Output},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use signet::local_boundary::open_read_only;
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER},
    NetworkManagement::IpHelper::{GetTcpTable2, MIB_TCPROW2},
    Storage::FileSystem::{
        DDD_EXACT_MATCH_ON_REMOVE, DDD_NO_BROADCAST_SYSTEM, DDD_RAW_TARGET_PATH,
        DDD_REMOVE_DEFINITION, DefineDosDeviceW, QueryDosDeviceW,
    },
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

fn tcp_rows() -> Vec<MIB_TCPROW2> {
    for _ in 0..4 {
        let mut size = 0u32;
        let probe = unsafe { GetTcpTable2(ptr::null_mut(), &mut size, 0) };
        assert_eq!(
            probe, ERROR_INSUFFICIENT_BUFFER,
            "TCP table size probe failed"
        );
        let mut backing = vec![0u32; (size as usize + 16 * size_of::<MIB_TCPROW2>()) / 4 + 1];
        let result = unsafe { GetTcpTable2(backing.as_mut_ptr().cast(), &mut size, 0) };
        if result == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        assert_eq!(result, 0, "TCP table read failed with {result}");
        assert!(
            size as usize <= backing.len() * size_of::<u32>(),
            "TCP table output exceeded its buffer"
        );
        let count = backing[0] as usize;
        let row_size = size_of::<MIB_TCPROW2>();
        let rows_size = (size as usize).saturating_sub(size_of::<u32>());
        assert!(
            count <= rows_size / row_size,
            "truncated TCP table: {count} rows in {size} bytes"
        );
        let base = backing.as_ptr().cast::<u8>();
        return (0..count)
            .map(|index| unsafe {
                ptr::read_unaligned(
                    base.add(size_of::<u32>() + index * row_size)
                        .cast::<MIB_TCPROW2>(),
                )
            })
            .collect();
    }
    panic!("TCP table size did not stabilize");
}

fn tcp_ipv4_endpoint_seen(remote_ip: [u8; 4], remote_port: Option<u16>) -> bool {
    tcp_rows().iter().any(|row| {
        row.dwRemoteAddr.to_ne_bytes() == remote_ip
            && remote_port
                .is_none_or(|port| u16::from_be((row.dwRemotePort & 0xffff) as u16) == port)
    })
}

fn watch_tcp_ipv4_endpoint<T>(
    remote_ip: [u8; 4],
    remote_port: Option<u16>,
    operation: impl FnOnce() -> T,
) -> (T, bool) {
    let stop = AtomicBool::new(false);
    let seen = AtomicBool::new(false);
    thread::scope(|scope| {
        let monitor = scope.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                if tcp_ipv4_endpoint_seen(remote_ip, remote_port) {
                    seen.store(true, Ordering::Relaxed);
                }
                thread::yield_now();
            }
        });
        let result = catch_unwind(AssertUnwindSafe(operation));
        if tcp_ipv4_endpoint_seen(remote_ip, remote_port) {
            seen.store(true, Ordering::Relaxed);
        }
        stop.store(true, Ordering::Relaxed);
        monitor.join().unwrap();
        match result {
            Ok(value) => (value, seen.load(Ordering::Relaxed)),
            Err(payload) => resume_unwind(payload),
        }
    })
}

#[test]
fn tcp_ipv4_table_observer_detects_loopback_control_connection() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let ((client, server, _peer), watched) =
        watch_tcp_ipv4_endpoint([127, 0, 0, 1], Some(address.port()), || {
            let client = TcpStream::connect(address).unwrap();
            let (server, peer) = listener.accept().unwrap();
            assert!(
                tcp_ipv4_endpoint_seen([127, 0, 0, 1], Some(address.port())),
                "IPv4 TCP connection table did not report the loopback control connection"
            );
            (client, server, peer)
        });
    assert!(
        watched,
        "IPv4 TCP connection watcher missed the loopback control connection"
    );
    assert!(
        tcp_ipv4_endpoint_seen([127, 0, 0, 1], None),
        "IPv4 TCP connection table host-only filtering missed the control connection"
    );
    drop(server);
    drop(client);
}

fn wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn query_dos_device_mappings(name: &str) -> io::Result<Vec<Vec<u16>>> {
    let name = wide_nul(name);
    let mut buffer = vec![0u16; 1024];
    let length =
        unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    assert!(
        length as usize <= buffer.len(),
        "QueryDosDeviceW reported more data than its buffer"
    );
    Ok(buffer[..length as usize]
        .split(|unit| *unit == 0)
        .filter(|mapping| !mapping.is_empty())
        .map(<[u16]>::to_vec)
        .collect())
}

fn free_drive_letter() -> u8 {
    for letter in (b'Q'..=b'Z').rev() {
        let name = format!("{}:", letter as char);
        match query_dos_device_mappings(&name) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                return letter;
            }
            Err(error) => panic!("query candidate drive {name}: {error}"),
        }
    }
    panic!("no unused drive letter in Q: through Z:");
}

struct TemporaryDosDevice {
    name: String,
    target: String,
}

impl TemporaryDosDevice {
    fn create(letter: u8, target: &str) -> Self {
        let name = format!("{}:", letter as char);
        let name_wide = wide_nul(&name);
        let target_wide = wide_nul(target);
        let created = unsafe {
            DefineDosDeviceW(
                DDD_RAW_TARGET_PATH | DDD_NO_BROADCAST_SYSTEM,
                name_wide.as_ptr(),
                target_wide.as_ptr(),
            )
        };
        assert!(
            created != 0,
            "DefineDosDeviceW create failed: {}",
            io::Error::last_os_error()
        );
        Self {
            name,
            target: target.to_owned(),
        }
    }
}

impl Drop for TemporaryDosDevice {
    fn drop(&mut self) {
        let name = wide_nul(&self.name);
        let target = wide_nul(&self.target);
        let removed = unsafe {
            DefineDosDeviceW(
                DDD_RAW_TARGET_PATH
                    | DDD_REMOVE_DEFINITION
                    | DDD_EXACT_MATCH_ON_REMOVE
                    | DDD_NO_BROADCAST_SYSTEM,
                name.as_ptr(),
                target.as_ptr(),
            )
        };
        if removed == 0 && !thread::panicking() {
            panic!(
                "failed to remove temporary DOS device {}: {}",
                self.name,
                io::Error::last_os_error()
            );
        }
    }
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
    assert!(stdout.contains("warning=physical-locality-and-os-network-unverified"));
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

#[test]
fn directory_is_blocked_instead_of_accepted_as_a_file() {
    let fixture = new_fixture("directory");
    let output = inspect(&fixture);
    assert_eq!(output.status.code(), Some(3));
    assert!(stderr(&output).contains("not-a-file"));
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

#[test]
#[ignore = "temporarily creates and removes a session-local DOS device link"]
fn session_local_redirector_drive_link_is_blocked_before_network_access() {
    const TEST_NET_1: [u8; 4] = [192, 0, 2, 1];

    assert!(
        !tcp_ipv4_endpoint_seen(TEST_NET_1, None),
        "TCP table already had the reserved documentation endpoint"
    );
    let letter = free_drive_letter();
    let target = format!(
        r"\Device\LanmanRedirector\;{}:0\192.0.2.1\signet-fixture",
        letter as char
    );
    let name = format!("{}:", letter as char);
    {
        let _link = TemporaryDosDevice::create(letter, &target);
        let expected: Vec<u16> = target.encode_utf16().collect();
        assert_eq!(
            query_dos_device_mappings(&name).unwrap(),
            vec![expected],
            "the exact temporary redirector mapping was not visible through QueryDosDeviceW"
        );

        let probe = PathBuf::from(format!(r"{}:\signet-fixture-file.txt", letter as char));
        let (output, network_seen) = watch_tcp_ipv4_endpoint(TEST_NET_1, None, || inspect(&probe));
        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        assert!(stderr(&output).contains("reason=non-local-volume"));
        assert!(
            !network_seen,
            "IPv4 TCP table observed the TCP endpoint during the blocked probe"
        );
    }
    let cleanup_error = query_dos_device_mappings(&name).unwrap_err();
    assert_eq!(
        cleanup_error.raw_os_error(),
        Some(ERROR_FILE_NOT_FOUND as i32),
        "temporary DOS device link remained visible after exact removal"
    );
    assert!(
        !tcp_ipv4_endpoint_seen(TEST_NET_1, None),
        "IPv4 TCP table observed the TCP endpoint after mapping cleanup"
    );
}
