use acceptance::{native_scan, write_file};

use super::default_password_document::{
    ANOTHER_SALT, EntryChange, Information, KEY_OF_ANOTHER_PASSWORD, KEY_OF_THE_DEFAULT_PASSWORD,
    KEY_WITH_A_SALT_OF_100_BYTES, KEY_WITH_ANOTHER_SALT, Layout, chain_of_an_entry, document,
    package, package_stating, package_under, protected_document, with_an_entry_changed,
};
use super::references_reading::{read_in_two_places, read_in_two_places_beside};
use super::{
    ENCRYPTED, Named, Scanned, databases, hash_line, hashes_reported, left_unsaid_in, marked,
    scanned, sorted_hashes, text, zlib,
};

const MOST_TRIED: usize = 8;
const EXTRA_CONTENT: &str = "extra-content";

fn under_another_password() -> Information {
    Information {
        key: KEY_OF_ANOTHER_PASSWORD,
        ..Information::default()
    }
}

fn with_another_salt() -> Information {
    Information {
        salt: ANOTHER_SALT,
        key: KEY_WITH_ANOTHER_SALT,
        ..Information::default()
    }
}

fn under_another_salt(plain: &[u8]) -> Vec<u8> {
    let length = u64::try_from(plain.len()).unwrap();
    package_under(&KEY_WITH_ANOTHER_SALT, length, plain)
}

pub fn the_same_document_in_storages(
    storages: usize,
    information: &[u8],
    package: &[u8],
) -> Vec<u8> {
    let names: Vec<[String; 2]> = (0..storages)
        .map(|number| {
            ["EncryptionInfo", "EncryptedPackage"].map(|name| format!("Held{number}/{name}"))
        })
        .collect();
    let streams: Vec<(&str, &[u8])> = names
        .iter()
        .flat_map(|[of_the_information, of_the_package]| {
            [
                (of_the_information.as_str(), information),
                (of_the_package.as_str(), package),
            ]
        })
        .collect();
    document(&streams)
}

fn documents_opened(plain: &[u8]) -> Vec<Named> {
    let ciphered = package(plain);
    let information = Information::default().bytes();
    let another_salt = with_another_salt().bytes();
    let before = text("before", 900);
    let small = plain.len() + 24 < 4096;
    let another = under_another_password().bytes();
    let mut opened_by_the_last_information_tried =
        vec![("EncryptionInfo", another.as_slice()); MOST_TRIED - 1];
    opened_by_the_last_information_tried.extend([
        ("EncryptionInfo", information.as_slice()),
        ("EncryptedPackage", ciphered.as_slice()),
    ]);
    let mut opened = vec![
        (
            "opened by the last information tried",
            document(&opened_by_the_last_information_tried),
        ),
        (
            "information elsewhere",
            document(&[
                ("Before", &before),
                ("EncryptionInfo", &information),
                ("EncryptedPackage", &ciphered),
            ]),
        ),
        (
            "both in one storage",
            document(&[
                ("Held/EncryptionInfo", &information),
                ("Held/EncryptedPackage", &ciphered),
            ]),
        ),
        (
            "information planted four sectors in",
            document(&[
                ("Notes", &information),
                ("EncryptionInfo", &another_salt),
                ("EncryptedPackage", &under_another_salt(plain)),
            ]),
        ),
        (
            "sectors of 4,096 bytes",
            Layout {
                sector: 4096,
                ..Layout::default()
            }
            .document(&[
                ("EncryptionInfo", &information),
                ("EncryptedPackage", &ciphered),
            ]),
        ),
        (
            "as many storages as are tried",
            the_same_document_in_storages(MOST_TRIED, &information, &ciphered),
        ),
        (
            "information in another storage",
            document(&[
                ("EncryptionInfo", &information),
                ("Held/EncryptedPackage", &ciphered),
            ]),
        ),
        (
            "two storages of two keys",
            document(&[
                ("EncryptionInfo", &information),
                ("EncryptedPackage", &package(&text("another package", 5000))),
                ("Held/EncryptionInfo", &another_salt),
                ("Held/EncryptedPackage", &under_another_salt(plain)),
            ]),
        ),
        (
            "two storages of one key",
            document(&[
                ("EncryptionInfo", &information),
                ("EncryptedPackage", &ciphered),
                ("Held/EncryptionInfo", &information),
                (
                    "Held/EncryptedPackage",
                    &package(&text("another package", 5000)),
                ),
            ]),
        ),
    ];
    if small {
        opened.push((
            "a package in the mini stream",
            protected_document(&Information::default(), &ciphered, &[]),
        ));
    }
    opened
}

fn documents_not_opened(plain: &[u8]) -> Vec<Named> {
    let length = u64::try_from(plain.len()).unwrap();
    let before = text("before", 900);
    let opened_by_what_its_name_ends_at = Information {
        behind_the_name: Information::default().verifier(),
        ..under_another_password()
    }
    .bytes();
    let with_a_salt_the_format_does_not_allow = Information {
        salt_size: 100,
        key: KEY_WITH_A_SALT_OF_100_BYTES,
        ..Information::default()
    }
    .bytes();
    let of_another_version = Information {
        version: [3, 3],
        ..Information::default()
    }
    .bytes();
    let another = under_another_password().bytes();
    let information = Information::default().bytes();
    let ciphered = package(plain);
    let mut opened_after_as_many_as_are_tried =
        vec![("EncryptionInfo", another.as_slice()); MOST_TRIED];
    opened_after_as_many_as_are_tried.extend([
        ("EncryptionInfo", information.as_slice()),
        ("EncryptedPackage", ciphered.as_slice()),
    ]);
    vec![
        (
            "a verifier where the header does not end",
            document(&[
                ("Before", &before),
                ("EncryptionInfo", &opened_by_what_its_name_ends_at),
                ("EncryptedPackage", &ciphered),
            ]),
        ),
        (
            "a longer salt than the format allows",
            document(&[
                ("Before", &before),
                ("EncryptionInfo", &with_a_salt_the_format_does_not_allow),
                (
                    "EncryptedPackage",
                    &package_under(&KEY_WITH_A_SALT_OF_100_BYTES, length, plain),
                ),
            ]),
        ),
        (
            "another version",
            document(&[
                ("Before", &before),
                ("EncryptionInfo", &of_another_version),
                ("EncryptedPackage", &ciphered),
            ]),
        ),
        (
            "more information than is tried",
            document(&opened_after_as_many_as_are_tried),
        ),
    ]
}

pub fn assert_every_package_is_tried(requirement: &str) {
    for length in [900, 6001, 600_000] {
        let plain = marked("a package", length);
        let hash = hash_line(&plain, "Test.WholePackage");
        let (directory, compiled) = databases(
            &format!("default-password-own-{length}"),
            &[("whole.hsb", &hash)],
        );
        for (case, document) in documents_opened(&plain) {
            let result = scanned(&directory, &compiled.image, &document);
            assert_eq!(
                result.found,
                ["Test.Mark.UNOFFICIAL", "Test.WholePackage.UNOFFICIAL"],
                "{requirement}: {case}: {length}"
            );
            assert_eq!(
                result.left_out,
                [ENCRYPTED],
                "{requirement}: {case}: {length}"
            );
        }
        let short_to_the_header = Layout {
            stated_cutoff: 1_000_000,
            ..Layout::default()
        }
        .document(&[
            ("EncryptionInfo", &Information::default().bytes()),
            ("EncryptedPackage", &package(&plain)),
        ]);
        let result = scanned(&directory, &compiled.image, &short_to_the_header);
        assert_eq!(result.found.len(), 2, "{requirement}: {length}");
        assert!(result.is_named_encrypted(), "{requirement}: {result:?}");
    }

    let (directory, compiled) = databases("default-password-not-opened", &[]);
    for (case, document) in documents_not_opened(&marked("a package", 6000)) {
        let result = scanned(&directory, &compiled.image, &document);
        assert_eq!(result.left_out, [ENCRYPTED], "{requirement}: {case}");
        assert_eq!(result.verdict, "incomplete", "{requirement}: {case}");
    }

    assert_every_disguise_is_seen_through(requirement);
    assert_one_key_opens_a_package_once(requirement);
    assert_a_package_not_read_again_names_the_limit(requirement);
    assert_packages_without_room_name_the_limit(requirement);
    assert_the_search_alone_names_nothing_encrypted(requirement);
    assert_what_the_header_puts_elsewhere_is_read(requirement);

    let own = marked("the package itself", 1008);
    let elsewhere = package(&text("a package of the same length", 1008));
    let hash = hash_line(&own, "Test.WholePackage");
    let (directory, compiled) = databases("default-password-places", &[("own.hsb", &hash)]);
    let placed = read_in_two_places(
        ("EncryptedPackage", &package(&own)),
        &elsewhere,
        "EncryptionInfo",
    );
    let result = scanned(&directory, &compiled.image, &placed);
    assert_eq!(
        result.found,
        ["Test.Mark.UNOFFICIAL", "Test.WholePackage.UNOFFICIAL"],
        "{requirement}: another package where the header puts it"
    );

    let mut inflating = 9000u32.to_le_bytes().to_vec();
    inflating.extend(zlib(&marked("a compressed package", 9000)));
    inflating.extend(text("behind what is compressed", 5000));
    let hash = hash_line(&inflating, "Test.AsDecrypted");
    let (directory, compiled) = databases("default-password-inflates", &[("own.hsb", &hash)]);
    let protected = protected_document(&Information::default(), &package(&inflating), &[]);
    let result = scanned(&directory, &compiled.image, &protected);
    assert_eq!(
        result.found,
        ["Test.AsDecrypted.UNOFFICIAL", "Test.Mark.UNOFFICIAL"],
        "{requirement}"
    );
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disguised {
    Information,
    Package,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    AmongTheOthers,
    LinkedByNothing,
    InAStorage,
}

fn disguises_of(name: &str) -> Vec<(String, Option<u16>)> {
    let size_of_the_name = u16::try_from(2 * name.len() + 2).unwrap();
    vec![
        (name.to_owned(), None),
        (name.to_lowercase(), None),
        (name.to_uppercase(), None),
        (format!("{name}X"), Some(size_of_the_name)),
        (format!("{name}\0behind"), None),
        (name.to_owned(), Some(0)),
        (name.to_owned(), Some(size_of_the_name - 1)),
        (name.to_owned(), Some(66)),
    ]
}

fn assert_every_disguise_is_seen_through(requirement: &str) {
    let plain = marked("the package itself", 5000);
    let length = u64::try_from(plain.len()).unwrap();
    let keys = [
        (Information::default(), KEY_OF_THE_DEFAULT_PASSWORD),
        (with_another_salt(), KEY_WITH_ANOTHER_SALT),
        (under_another_password(), KEY_OF_ANOTHER_PASSWORD),
    ];
    let mut hidden = Vec::new();
    let mut left_ciphered = Vec::new();
    for (information, key) in &keys {
        let information = information.bytes();
        let package = package_under(key, length, &plain);
        for disguised in [Disguised::Information, Disguised::Package] {
            let name = match disguised {
                Disguised::Information => "EncryptionInfo",
                Disguised::Package => "EncryptedPackage",
            };
            for (name, name_size) in disguises_of(name) {
                for place in [
                    Place::AmongTheOthers,
                    Place::LinkedByNothing,
                    Place::InAStorage,
                ] {
                    for kind in [0, 1, 2, 5] {
                        let case = format!("{disguised:?} {name:?} {name_size:?} {place:?} {kind}");
                        let change = EntryChange {
                            name_size,
                            kind: Some(kind),
                            ..EntryChange::default()
                        };
                        let real = (information.as_slice(), package.as_slice());
                        let document = beside_a_decoy(real, (disguised, &name), place, change);
                        if *key == KEY_OF_ANOTHER_PASSWORD {
                            left_ciphered.push((case, document));
                        } else {
                            hidden.push((case, document));
                        }
                    }
                }
            }
        }
    }
    let (directory, compiled) = databases("default-password-hidden", &[]);
    let not_found = left_unsaid_in(&directory, &compiled.image, &hidden, |result| {
        result.found == ["Test.Mark.UNOFFICIAL"] && result.is_named_encrypted()
    });
    assert!(not_found.is_empty(), "{requirement}: {not_found:#?}");
    let (directory, compiled) = databases("default-password-ciphered", &[]);
    let not_named = left_unsaid_in(&directory, &compiled.image, &left_ciphered, |result| {
        result.verdict == "incomplete" && result.is_named_encrypted()
    });
    assert!(not_named.is_empty(), "{requirement}: {not_named:#?}");
}

fn beside_a_decoy(
    (information, package_itself): (&[u8], &[u8]),
    (disguised, name): (Disguised, &str),
    place: Place,
    change: EntryChange,
) -> Vec<u8> {
    let name = match place {
        Place::AmongTheOthers | Place::LinkedByNothing => name.to_owned(),
        Place::InAStorage => format!("Held/{name}"),
    };
    let (name_of_the_information, name_of_the_package, entry) = match disguised {
        Disguised::Information => (name.as_str(), "EncryptedPackage", 2),
        Disguised::Package => ("EncryptionInfo", name.as_str(), 4),
    };
    let entry = match place {
        Place::AmongTheOthers | Place::LinkedByNothing => entry,
        Place::InAStorage => entry + 1,
    };
    let document = with_an_entry_changed(
        document(&[
            ("EncryptionInfo", &Information::default().bytes()),
            (name_of_the_information, information),
            ("EncryptedPackage", &package(&text("a decoy", 6000))),
            (name_of_the_package, package_itself),
            ("Notes", &text("notes", 700)),
        ]),
        entry,
        change,
    );
    match place {
        Place::AmongTheOthers | Place::InAStorage => document,
        Place::LinkedByNothing => with_an_entry_changed(
            document,
            entry - 1,
            EntryChange {
                next: Some(u32::try_from(entry + 1).unwrap()),
                ..EntryChange::default()
            },
        ),
    }
}

fn assert_one_key_opens_a_package_once(requirement: &str) {
    let plain = text("a package", 6000);
    let before = text("before", 900);
    let information = Information::default().bytes();
    let of_another_version = Information {
        version: [4, 2],
        ..Information::default()
    }
    .bytes();
    let (directory, compiled) = databases("default-password-once", &[]);
    let twice = document(&[
        ("Before", &before),
        ("EncryptionInfo", &information),
        ("EncryptionInfo", &of_another_version),
        ("EncryptedPackage", &package(&plain)),
    ]);
    assert_eq!(
        hashes_reported(&directory, &compiled.image, &twice, true),
        sorted_hashes(&[
            &before,
            &information,
            &of_another_version,
            &package(&plain),
            &plain,
        ]),
        "{requirement}: two pieces of information of one key"
    );
}

fn assert_a_package_not_read_again_names_the_limit(requirement: &str) {
    const PACKAGES: usize = 40;
    let information = Information::default().bytes();
    let package = package_stating(100, &text("a package", 200_000));
    let mut streams = vec![
        ("EncryptionInfo", information.as_slice()),
        ("EncryptedPackage", package.as_slice()),
    ];
    streams.resize(PACKAGES + 2, ("EncryptedPackage", [].as_slice()));
    let mut document = document(&streams);
    let (start, size) = chain_of_an_entry(&document, 2);
    for package in 1..=PACKAGES {
        let shorter = size - u32::try_from(16 * package).unwrap();
        document = with_an_entry_changed(
            document,
            package + 2,
            EntryChange {
                kind: Some(0),
                chain: Some((start, shorter)),
                ..EntryChange::default()
            },
        );
    }
    let (directory, compiled) = databases("default-password-shared", &[]);
    let input = directory.join("shared");
    write_file(&input, &document).unwrap();
    let result = native_scan(&compiled.image, &["--memory.extra-content=1MiB"], &input).unwrap();
    let result = Scanned::of(&result);
    assert!(
        result.left_out.iter().any(|named| named == EXTRA_CONTENT),
        "{requirement}: {result:?}"
    );
}

fn assert_the_search_alone_names_nothing_encrypted(requirement: &str) {
    let ciphered = package(&marked("a package", 6000));
    let information = Information::default().bytes();
    let longer_names = document(&[
        ("EncryptionInfoOfAnother", &information),
        ("EncryptedPackageOfAnother", &ciphered),
    ]);
    let mut deleted = document(&[
        ("Notes", &text("notes", 700)),
        ("EncryptionInfo", &information),
        ("EncryptedPackage", &ciphered),
    ]);
    deleted = with_an_entry_changed(
        deleted,
        1,
        EntryChange {
            next: Some(u32::MAX),
            ..EntryChange::default()
        },
    );
    for entry in [2, 3] {
        deleted = with_an_entry_changed(
            deleted,
            entry,
            EntryChange {
                kind: Some(0),
                ..EntryChange::default()
            },
        );
    }
    let (directory, compiled) = databases("default-password-search", &[]);
    for (case, document) in [("longer names", longer_names), ("deleted", deleted)] {
        let result = scanned(&directory, &compiled.image, &document);
        assert_eq!(
            result.found,
            ["Test.Mark.UNOFFICIAL"],
            "{requirement}: {case}"
        );
        assert!(
            !result.is_named_encrypted(),
            "{requirement}: {case}: {result:?}"
        );
    }
}

fn assert_what_the_header_puts_elsewhere_is_read(requirement: &str) {
    let (directory, compiled) = databases("default-password-header", &[]);
    let decoy = Information::default().bytes();
    let placed = read_in_two_places_beside(
        ("EncryptionInfo", &decoy),
        &with_another_salt().bytes(),
        "Notes",
        &[(
            "EncryptedPackage",
            &under_another_salt(&marked("a package", 6000)),
        )],
    );
    let result = scanned(&directory, &compiled.image, &placed);
    assert_eq!(
        result.found,
        ["Test.Mark.UNOFFICIAL"],
        "{requirement}: other information where the header puts it"
    );
    let placed = read_in_two_places(
        ("EncryptedPackage", &package(&text("a decoy", 1008))),
        &package(&marked("where the header puts it", 1008)),
        "EncryptionInfo",
    );
    let result = scanned(&directory, &compiled.image, &placed);
    assert_eq!(
        result.found,
        ["Test.Mark.UNOFFICIAL"],
        "{requirement}: the package itself where the header puts it"
    );
}

fn assert_packages_without_room_name_the_limit(requirement: &str) {
    const UNIT: usize = 64;
    const UNITS_IN_A_STREAM: usize = 60;
    const STREAMS: usize = 50;
    const PACKAGE_BYTES: u32 = 24;
    let unit = [&16u64.to_le_bytes()[..], &[0x5a; UNIT - 8]].concat();
    let units = unit.repeat(UNITS_IN_A_STREAM);
    let information = Information::default().bytes();
    let mut streams = vec![("Units", units.as_slice()); STREAMS];
    streams.push(("EncryptionInfo", information.as_slice()));
    streams.resize(
        streams.len() + STREAMS * UNITS_IN_A_STREAM,
        ("EncryptedPackage", [].as_slice()),
    );
    let mut document = document(&streams);
    for package in 0..STREAMS * UNITS_IN_A_STREAM {
        document = with_an_entry_changed(
            document,
            package + STREAMS + 2,
            EntryChange {
                kind: Some(0),
                chain: Some((u32::try_from(package).unwrap(), PACKAGE_BYTES)),
                ..EntryChange::default()
            },
        );
    }
    let (directory, compiled) = databases("default-password-room", &[]);
    let input = directory.join("many");
    write_file(&input, &document).unwrap();
    for (memory, is_left_out) in [("64KiB", true), ("16MiB", false)] {
        let memory = format!("--memory.extra-content={memory}");
        let result = native_scan(&compiled.image, &[&memory], &input).unwrap();
        let result = Scanned::of(&result);
        assert_eq!(
            result.left_out.iter().any(|named| named == EXTRA_CONTENT),
            is_left_out,
            "{requirement}: {memory}: {result:?}"
        );
    }
}
