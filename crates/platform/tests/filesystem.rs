#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use debar_platform::filesystem::{
    BoundedReadError, FileNamedWhenWritten, Operation, PlainFileName, PreparedFile,
    PrivateFileRefused, folders_in, make_file_read_only_by_all, read_file_of_at_most,
    read_private_file, real_path_of,
};

fn empty_directory(test: &str) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn plain(name: &str) -> PlainFileName {
    PlainFileName::new(name).unwrap()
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
    file.name(&plain("written")).unwrap();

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
        file.name(&plain("same")).unwrap();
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

#[test]
fn two_files_being_written_in_one_directory_do_not_disturb_each_other() {
    let directory = empty_directory("file_named_when_written_alongside");
    let mut first = FileNamedWhenWritten::create_in(&directory).unwrap();
    let mut second = FileNamedWhenWritten::create_in(&directory).unwrap();

    first.append(b"first").unwrap();
    second.append(b"second").unwrap();
    first.name(&plain("one")).unwrap();
    second.name(&plain("two")).unwrap();

    assert_eq!(names_in(&directory), ["one", "two"]);
    assert_eq!(std::fs::read(directory.join("one")).unwrap(), b"first");
    assert_eq!(std::fs::read(directory.join("two")).unwrap(), b"second");
}

#[test]
fn a_file_dropped_without_a_name_leaves_nothing_behind() {
    let directory = empty_directory("file_named_when_written_dropped");
    let mut file = FileNamedWhenWritten::create_in(&directory).unwrap();
    file.append(b"abandoned").unwrap();

    drop(file);

    assert_eq!(names_in(&directory), Vec::<String>::new());
}

#[test]
fn a_name_that_is_not_one_plain_path_component_is_not_accepted() {
    for name in [
        "",
        ".",
        "..",
        "../escaped",
        "inner/escaped",
        "/absolute",
        ".hidden",
        "a b",
        "nul\0",
    ] {
        assert!(PlainFileName::new(name).is_err(), "{name:?} was accepted");
    }
}

#[test]
fn the_names_a_sha256_digest_is_written_with_are_accepted() {
    let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    assert!(PlainFileName::new(digest).is_ok());
}

#[test]
fn a_file_whose_naming_fails_leaves_nothing_behind() {
    let directory = empty_directory("file_named_when_written_rename_fails");
    let mut file = FileNamedWhenWritten::create_in(&directory).unwrap();
    file.append(b"contents").unwrap();
    std::fs::create_dir(directory.join("taken")).unwrap();
    std::fs::write(directory.join("taken").join("inside"), b"").unwrap();

    let error = file.name(&plain("taken")).err().unwrap();

    assert_eq!(error.operation, Operation::Rename);
    assert_eq!(names_in(&directory), ["taken"]);
}

#[test]
fn a_bounded_read_returns_a_file_of_at_most_its_bound_and_refuses_a_larger_one() {
    let directory = empty_directory("bounded_read");
    let path = directory.join("three-bytes");
    std::fs::write(&path, b"abc").unwrap();
    assert_eq!(read_file_of_at_most(&path, 3).unwrap(), b"abc");
    assert!(matches!(
        read_file_of_at_most(&path, 2),
        Err(BoundedReadError::LargerThan { most_bytes: 2, .. })
    ));
    assert!(matches!(
        read_file_of_at_most(&directory.join("absent"), 3),
        Err(BoundedReadError::Unreadable(_))
    ));
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open with O_NONBLOCK")]
fn a_file_made_read_only_by_all_loses_every_other_mode_bit_and_a_link_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = empty_directory("read-only-by-all");
    let image = directory.join("image");
    std::fs::write(&image, b"image").unwrap();
    std::fs::set_permissions(&image, std::fs::Permissions::from_mode(0o4777)).unwrap();
    assert_eq!(make_file_read_only_by_all(&image).unwrap(), 5);
    let mode = std::fs::metadata(&image).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o444);

    let link = directory.join("link");
    std::os::unix::fs::symlink(&image, &link).unwrap();
    let refused = make_file_read_only_by_all(&link).unwrap_err();
    assert_eq!(refused.operation, Operation::Inspect);
}

#[test]
fn folders_in_lists_only_folders_and_follows_no_link() {
    let directory = empty_directory("folders_in");
    std::fs::create_dir(directory.join("folder")).unwrap();
    std::fs::write(directory.join("file"), b"").unwrap();
    std::os::unix::fs::symlink(directory.join("folder"), directory.join("link")).unwrap();

    assert_eq!(folders_in(&directory).unwrap(), ["folder"]);
}

#[test]
fn the_real_path_of_a_path_through_a_link_names_the_folder_it_reaches() {
    let directory = empty_directory("real_path_of");
    std::fs::create_dir(directory.join("folder")).unwrap();
    std::os::unix::fs::symlink(directory.join("folder"), directory.join("link")).unwrap();

    assert_eq!(
        real_path_of(&directory.join("link")).unwrap(),
        real_path_of(&directory.join("folder")).unwrap()
    );
    assert!(real_path_of(&directory.join("absent")).is_err());
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open with O_NONBLOCK")]
fn a_private_file_is_read_only_while_no_other_user_may_read_or_write_it() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = empty_directory("private-file");
    let secret = directory.join("secret");
    std::fs::write(&secret, b"user:password\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_private_file(&secret, 64).unwrap().as_slice(),
        b"user:password\n"
    );
    assert!(matches!(
        read_private_file(&secret, 4),
        Err(PrivateFileRefused::LargerThan { most_bytes: 4, .. })
    ));

    for mode in [0o640, 0o604, 0o620] {
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            matches!(
                read_private_file(&secret, 64),
                Err(PrivateFileRefused::OpenToOthers { .. })
            ),
            "{mode:o}"
        );
    }

    let link = directory.join("link");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    assert!(matches!(
        read_private_file(&link, 64),
        Err(PrivateFileRefused::Unreadable(_))
    ));

    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let second_name = directory.join("second-name");
    std::fs::hard_link(&secret, &second_name).unwrap();
    for name in [&secret, &second_name] {
        assert!(
            matches!(
                read_private_file(name, 64),
                Err(PrivateFileRefused::MoreThanOneName { links: 2, .. })
            ),
            "{}",
            name.display()
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot flush a file to disk")]
fn an_output_path_that_stops_being_a_file_before_it_is_published_is_refused_and_left() {
    use std::os::unix::fs::symlink;

    type Change = fn(&std::path::Path);
    let changes: [(&str, Change); 2] = [
        ("a folder", |path| std::fs::create_dir(path).unwrap()),
        ("a link", |path| symlink("elsewhere", path).unwrap()),
    ];
    for (what, change) in changes {
        let directory = empty_directory("changed-before-publishing");
        let path = directory.join("output");
        std::fs::write(&path, b"old").unwrap();
        let mut prepared = PreparedFile::to_write(&path).unwrap();
        assert!(prepared.refuse_unless_still_replaceable().is_ok());
        std::fs::remove_file(&path).unwrap();
        change(&path);

        let judged = prepared.refuse_unless_still_replaceable().unwrap_err();
        let refused = prepared.move_into_place(b"new").unwrap_err();

        for error in [judged, refused] {
            assert_eq!(error.operation, Operation::Rename, "{what}");
            assert!(
                error.to_string().contains("left as it is"),
                "{what}: {error}"
            );
        }
        let found = std::fs::symlink_metadata(&path).unwrap();
        assert!(!found.is_file(), "{what}");
        prepared.abandon().unwrap();
        assert_eq!(names_in(&directory), ["output"], "{what}");
    }
}
