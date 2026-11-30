#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use debar_platform::filesystem::{FileNamedWhenWritten, Operation};

fn empty_directory(test: &str) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn names_in(directory: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_file_written_in_pieces_holds_them_in_order_under_the_name_given_last() {
    let directory = empty_directory("file_named_when_written");
    let mut file = FileNamedWhenWritten::create_in(&directory).unwrap();

    file.append(b"first, ").unwrap();
    file.append(b"").unwrap();
    file.append(b"then second").unwrap();
    file.name("written").unwrap();

    assert_eq!(names_in(&directory), ["written"]);
    assert_eq!(
        std::fs::read(directory.join("written")).unwrap(),
        b"first, then second"
    );
}

#[test]
fn naming_a_file_after_one_already_there_replaces_it() {
    let directory = empty_directory("file_named_when_written_twice");
    for contents in [b"one".as_slice(), b"two"] {
        let mut file = FileNamedWhenWritten::create_in(&directory).unwrap();
        file.append(contents).unwrap();
        file.name("same").unwrap();
    }

    assert_eq!(names_in(&directory), ["same"]);
    assert_eq!(std::fs::read(directory.join("same")).unwrap(), b"two");
}

#[test]
fn a_directory_that_does_not_exist_is_refused_with_its_path() {
    let directory = empty_directory("file_named_when_written_missing").join("missing");

    let error = FileNamedWhenWritten::create_in(&directory).err().unwrap();

    assert_eq!(error.operation, Operation::Write);
    assert!(error.path.starts_with(&directory));
}
