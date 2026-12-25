use super::default_password_document::{
    ANOTHER_SALT, Information, KEY_OF_ANOTHER_PASSWORD, KEY_WITH_A_SALT_OF_100_BYTES,
    KEY_WITH_ANOTHER_SALT, Layout, document, package, package_under, protected_document,
};
use super::references_reading::read_in_two_places;
use super::{ENCRYPTED, Named, databases, hash_line, marked, scanned, text, zlib};

const MOST_TRIED: usize = 8;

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

fn agile_information() -> Vec<u8> {
    let mut agile = [4u16, 4, 0x40, 0].map(u16::to_le_bytes).concat();
    agile.extend(b"<?xml version=\"1.0\"?><encryption/>");
    agile.resize(700, b' ');
    agile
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
    let mut opened = vec![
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
                (
                    "EncryptedPackage",
                    &package_under(
                        &KEY_WITH_ANOTHER_SALT,
                        u64::try_from(plain.len()).unwrap(),
                        plain,
                    ),
                ),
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
            "a storage of information without a package",
            document(&[
                ("EncryptionInfo", &information),
                ("EncryptedPackage", &ciphered),
                ("Held/EncryptionInfo", &agile_information()),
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

fn documents_misleading(plain: &[u8]) -> Vec<Named> {
    let length = u64::try_from(plain.len()).unwrap();
    let information = Information::default().bytes();
    let another = under_another_password().bytes();
    let ciphered = package(plain);
    let not_opened = package_under(&KEY_OF_ANOTHER_PASSWORD, length, plain);
    let planted = |real: &[u8]| {
        document(&[
            ("Notes", &information),
            ("EncryptionInfo", real),
            ("EncryptedPackage", &not_opened),
        ])
    };
    let opened_by_what_its_name_ends_at = Information {
        behind_the_name: Information::default().verifier(),
        ..under_another_password()
    };
    let with_a_salt_the_format_does_not_allow = Information {
        salt_size: 100,
        key: KEY_WITH_A_SALT_OF_100_BYTES,
        ..Information::default()
    };
    let of_another_version = Information {
        version: [3, 3],
        ..Information::default()
    };
    let opened_too_often = the_same_document_in_storages(MOST_TRIED + 1, &information, &ciphered);
    vec![
        (
            "another password behind planted information",
            planted(&another),
        ),
        (
            "another method behind planted information",
            planted(&agile_information()),
        ),
        (
            "no information beside the package",
            document(&[("Notes", &information), ("EncryptedPackage", &not_opened)]),
        ),
        (
            "information in another storage",
            document(&[
                ("EncryptionInfo", &information),
                ("Held/EncryptedPackage", &not_opened),
            ]),
        ),
        (
            "two pieces of information in one storage",
            document(&[
                ("EncryptionInfo", &information),
                ("EncryptionInfo", &another),
                ("EncryptedPackage", &not_opened),
            ]),
        ),
        (
            "a second package under another password",
            document(&[
                ("EncryptionInfo", &information),
                ("EncryptedPackage", &ciphered),
                ("Held/EncryptionInfo", &another),
                ("Held/EncryptedPackage", &not_opened),
            ]),
        ),
        (
            "a verifier where the header does not end",
            protected_document(&opened_by_what_its_name_ends_at, &not_opened, &[]),
        ),
        (
            "a longer salt than the format allows",
            document(&[
                ("Before", &text("before", 900)),
                (
                    "EncryptionInfo",
                    &with_a_salt_the_format_does_not_allow.bytes(),
                ),
                (
                    "EncryptedPackage",
                    &package_under(&KEY_WITH_A_SALT_OF_100_BYTES, length, plain),
                ),
            ]),
        ),
        (
            "another version",
            protected_document(&of_another_version, &ciphered, &[]),
        ),
        ("more information than is tried", opened_too_often),
    ]
}

pub fn assert_only_its_own_information_opens_a_package(requirement: &str) {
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
                Vec::<String>::new(),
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
        assert!(
            result.left_out.iter().all(|named| named != ENCRYPTED),
            "{requirement}: {length}: {:?}",
            result.left_out
        );
    }

    let (directory, compiled) = databases("default-password-misleading", &[]);
    for (case, document) in documents_misleading(&text("a package", 6000)) {
        let result = scanned(&directory, &compiled.image, &document);
        assert_eq!(result.left_out, [ENCRYPTED], "{requirement}: {case}");
        assert_eq!(result.verdict, "incomplete", "{requirement}: {case}");
    }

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
    assert_eq!(result.left_out, Vec::<String>::new(), "{requirement}");
}
