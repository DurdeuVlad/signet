#![cfg(windows)]

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
    sync::Barrier,
    thread,
};

use signet::publish::{PublishErrorKind, publish_new_file};

fn fixture(name: &str) -> PathBuf {
    for attempt in 0..100u32 {
        let path = env::temp_dir().join(format!(
            "signet-publish-test-{}-{name}-{attempt}",
            std::process::id()
        ));
        match fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create fixture: {error}"),
        }
    }
    panic!("could not allocate a unique test fixture");
}

#[test]
fn publishes_exact_bytes_to_a_new_destination() {
    let directory = fixture("unicode-文件 success");
    let destination = directory.join("unicode-文件 output.bin");
    publish_new_file(&destination, b"synthetic output").unwrap();
    assert_eq!(fs::read(&destination).unwrap(), b"synthetic output");
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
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

#[test]
fn existing_and_concurrent_collisions_never_replace_content() {
    let directory = fixture("collision");
    let occupied = directory.join("occupied.bin");
    fs::write(&occupied, b"sentinel").unwrap();
    let error = publish_new_file(&occupied, b"replacement").unwrap_err();
    assert_eq!(error.kind, PublishErrorKind::Collision);
    assert_eq!(error.reason, "destination-exists");
    assert_eq!(fs::read(&occupied).unwrap(), b"sentinel");
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

    let race_directory = fixture("race");
    let destination = race_directory.join("new.bin");
    let barrier = Barrier::new(8);
    let outcomes = thread::scope(|scope| {
        let mut joins = Vec::new();
        for index in 0..8u8 {
            let destination = &destination;
            let barrier = &barrier;
            joins.push(scope.spawn(move || {
                barrier.wait();
                publish_new_file(destination, &[index])
            }));
        }
        joins
            .into_iter()
            .map(|join| join.join().unwrap())
            .collect::<Vec<_>>()
    });
    let successes = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
    let collisions = outcomes
        .iter()
        .filter_map(|outcome| outcome.as_ref().err())
        .filter(|error| error.kind == PublishErrorKind::Collision)
        .count();
    assert_eq!((successes, collisions), (1, 7));
    assert_eq!(fs::read(&destination).unwrap().len(), 1);
    assert_eq!(fs::read_dir(&race_directory).unwrap().count(), 1);
}

#[test]
fn junction_parent_is_blocked_without_touching_redirected_content() {
    let directory = fixture("junction");
    let target = directory.join("target");
    fs::create_dir(&target).unwrap();
    let redirected = target.join("out.bin");
    fs::write(&redirected, b"sentinel").unwrap();
    let link = directory.join("link");
    make_junction(&target, &link);

    let error = publish_new_file(&link.join("out.bin"), b"replacement").unwrap_err();
    assert_eq!(error.kind, PublishErrorKind::Blocked);
    assert_eq!(error.reason, "reparse-point");
    assert_eq!(fs::read(&redirected).unwrap(), b"sentinel");
    assert_eq!(fs::read_dir(&target).unwrap().count(), 1);
}
