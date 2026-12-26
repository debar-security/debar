#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use std::io::{Seek as _, SeekFrom, Write as _};
use std::time::{Duration, UNIX_EPOCH};

use debar_platform::input::{FileChange, InputError, PartOfTheFileState, ScannedFile};

fn scanned_file(test: &str, contents: &[u8]) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("scanned");
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn a_read_returns_the_bytes_at_its_offset() {
    let contents: Vec<u8> = (0..=255u8).cycle().take(10_000).collect();
    let file = ScannedFile::open(&scanned_file("read_at", &contents), u64::MAX).unwrap();
    let mut read = [0u8; 100];

    file.read_at(5_000, &mut read).unwrap();

    assert_eq!(file.length(), 10_000);
    assert_eq!(read.as_slice(), &contents[5_000..5_100]);
}

#[test]
fn a_read_beyond_the_length_when_opened_is_refused() {
    let file = ScannedFile::open(&scanned_file("beyond", b"0123456789"), u64::MAX).unwrap();
    let mut read = [0u8; 4];

    let refused = file.read_at(8, &mut read);

    assert!(matches!(
        refused,
        Err(InputError::BeyondTheEnd {
            offset: 8,
            wanted: 4,
            length: 10
        })
    ));
}

#[test]
fn every_read_is_counted_against_the_allowance() {
    let file = ScannedFile::open(&scanned_file("allowance", b"0123456789"), 15).unwrap();
    let mut read = [0u8; 10];

    file.read_at(0, &mut read).unwrap();
    let refused = file.read_at(0, &mut read);

    assert_eq!(file.bytes_read(), 10);
    assert!(matches!(
        refused,
        Err(InputError::AllowanceSpent { allowance: 15 })
    ));
}

#[test]
fn a_read_again_is_counted_apart_from_the_allowance() {
    let file = ScannedFile::open(&scanned_file("read-again", b"0123456789"), 10).unwrap();
    let mut read = [0u8; 10];

    file.read_at(0, &mut read).unwrap();
    file.read_again_at(0, &mut read).unwrap();
    file.read_again_at(0, &mut read).unwrap();

    assert_eq!(read.as_slice(), b"0123456789");
    assert_eq!(file.bytes_read(), 10);
    assert_eq!(file.bytes_read_again(), 20);
}

#[test]
fn a_read_again_beyond_the_length_when_opened_is_refused() {
    let file = ScannedFile::open(&scanned_file("again-beyond", b"0123456789"), u64::MAX).unwrap();
    let mut read = [0u8; 4];

    let refused = file.read_again_at(8, &mut read);

    assert!(matches!(
        refused,
        Err(InputError::BeyondTheEnd {
            offset: 8,
            wanted: 4,
            length: 10
        })
    ));
}

#[test]
fn a_file_cut_short_while_scanned_is_a_failure_not_a_shorter_object() {
    let path = scanned_file("truncated", b"0123456789");
    let file = ScannedFile::open(&path, u64::MAX).unwrap();
    std::fs::write(&path, b"01234").unwrap();
    let mut read = [0u8; 10];

    let refused = file.read_at(0, &mut read);

    assert!(matches!(
        refused,
        Err(InputError::ChangedWhileScanned(
            FileChange::EndedBeforeItsLength {
                length_when_opened: 10,
                ended_at: 5
            }
        ))
    ));
}

fn rewritten_in_place_keeping_its_length(path: &std::path::Path, contents: &[u8]) {
    let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(contents).unwrap();
    file.set_modified(
        UNIX_EPOCH
            .checked_add(Duration::from_secs(1_000_000))
            .unwrap(),
    )
    .unwrap();
}

#[test]
fn a_file_left_as_it_was_opened_is_unchanged() {
    let path = scanned_file("unchanged", b"0123456789");
    let file = ScannedFile::open(&path, u64::MAX).unwrap();
    let mut read = [0u8; 10];
    file.read_at(0, &mut read).unwrap();

    assert!(file.as_stated_when_opened().is_ok());
}

#[test]
fn a_file_rewritten_in_place_keeping_its_length_is_changed_while_scanned() {
    let path = scanned_file("rewritten_in_place", b"0123456789");
    let file = ScannedFile::open(&path, u64::MAX).unwrap();

    rewritten_in_place_keeping_its_length(&path, b"9876543210");

    assert!(matches!(
        file.as_stated_when_opened(),
        Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
            PartOfTheFileState::ModificationTime
        )))
    ));
}

#[test]
fn a_file_grown_after_it_was_opened_is_changed_while_scanned() {
    let path = scanned_file("grown", b"0123456789");
    let file = ScannedFile::open(&path, u64::MAX).unwrap();

    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"more")
        .unwrap();

    assert!(matches!(
        file.as_stated_when_opened(),
        Err(InputError::ChangedWhileScanned(FileChange::StateDiffers(
            PartOfTheFileState::Size
        )))
    ));
}

#[test]
fn a_stream_held_whole_is_never_changed() {
    let file = ScannedFile::from_stream(&mut &b"0123456789"[..], u64::MAX, None).unwrap();

    assert!(file.as_stated_when_opened().is_ok());
}

#[test]
fn a_directory_is_not_scanned_as_a_file() {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("directory_input");
    std::fs::create_dir_all(&directory).unwrap();

    let refused = ScannedFile::open(&directory, u64::MAX);

    assert!(matches!(refused, Err(InputError::Directory { .. })));
}

#[test]
#[cfg(target_os = "linux")]
#[cfg_attr(miri, ignore = "Miri cannot open what the system serves under /proc")]
fn an_error_of_the_read_at_the_stated_end_is_said_as_one_and_never_taken_for_the_end() {
    let file = ScannedFile::open(std::path::Path::new("/proc/self/mem"), u64::MAX).unwrap();
    assert_eq!(file.length(), 0);

    for _ in 0..2 {
        assert!(matches!(
            file.as_stated_when_opened(),
            Err(InputError::StateUnreadable { .. })
        ));
    }
}
