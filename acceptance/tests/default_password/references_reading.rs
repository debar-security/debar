use super::default_password_document::{
    Information, KEY_OF_ANOTHER_PASSWORD, Layout, SECTOR, document,
};
use super::{
    ENCRYPTED, databases, deciphered_as_a_package, hash_line, hashes_reported, marked, scanned,
    sorted_hashes, text, zlib,
};

const ENTRY: usize = 128;
const DECLARED_SIZE_AT: usize = 120;

fn information_not_read() -> Vec<(&'static str, Information)> {
    let mut not_read: Vec<(&str, Information)> = [
        ("the first reserved flag", 0x25),
        ("the second reserved flag", 0x26),
        ("properties in the clear", 0x2c),
        ("external beside others", 0x34),
        ("AES without its interface", 0x20),
    ]
    .into_iter()
    .map(|(case, flags)| {
        let stated = Information {
            flags,
            header_flags: flags,
            ..Information::default()
        };
        (case, stated)
    })
    .collect();
    not_read.extend([
        (
            "other flags in the header",
            Information {
                header_flags: 4,
                ..Information::default()
            },
        ),
        (
            "an extra size",
            Information {
                extra_size: 1,
                ..Information::default()
            },
        ),
        (
            "a last reserved field",
            Information {
                reserved: 1,
                ..Information::default()
            },
        ),
        (
            "another provider",
            Information {
                provider_type: 1,
                ..Information::default()
            },
        ),
        (
            "a hash of one block",
            Information {
                hash_size: 16,
                ..Information::default()
            },
        ),
    ]);
    not_read
}

fn information_read() -> Vec<(&'static str, Information)> {
    vec![
        ("as Office writes it", Information::default()),
        (
            "external alone",
            Information {
                flags: 0x10,
                header_flags: 0x10,
                ..Information::default()
            },
        ),
        (
            "a longer hash",
            Information {
                hash_size: 1000,
                ..Information::default()
            },
        ),
        (
            "a long provider name",
            Information {
                provider: "x".repeat(5001),
                ..Information::default()
            },
        ),
    ]
}

pub fn assert_the_reference_decrypts(requirement: &str) {
    let (directory, compiled) = databases("default-password-reference", &[]);
    let stream = marked("a stream", 8192 + 8);
    let noise = deciphered_as_a_package(&stream);
    let given = |document: &[u8]| hashes_reported(&directory, &compiled.image, document, false);

    for (case, information) in information_read() {
        let information = information.bytes();
        let read = document(&[("Notes", &information), ("Text", &stream)]);
        let of_the_information = if information.len() < 4096 {
            information.clone()
        } else {
            deciphered_as_a_package(&information)
        };
        assert_eq!(
            given(&read),
            sorted_hashes(&[&of_the_information, &noise]),
            "{requirement}: {case}"
        );
        let result = scanned(&directory, &compiled.image, &read);
        assert_eq!(result.found, ["Test.Mark.UNOFFICIAL"], "{requirement}");
        assert_eq!(result.left_out, Vec::<String>::new(), "{requirement}");
    }
    for (case, information) in information_not_read() {
        let information = information.bytes();
        let not_read = document(&[("Notes", &information), ("Text", &stream)]);
        assert_eq!(
            given(&not_read),
            sorted_hashes(&[&information, &stream]),
            "{requirement}: {case}"
        );
    }

    let information = Information::default().bytes();
    let of_4096_bytes = Layout {
        sector: 4096,
        ..Layout::default()
    }
    .document(&[("Notes", &information), ("Text", &stream)]);
    assert_eq!(
        given(&of_4096_bytes),
        sorted_hashes(&[&information, &noise]),
        "{requirement}: sectors of 4,096 bytes"
    );

    let ending_in_half_a_block = text("half a block more", 4096 + 8 + 8);
    let read_past = document(&[
        ("Notes", &information),
        ("Half", &ending_in_half_a_block),
        ("Text", &stream),
    ]);
    assert_eq!(
        given(&read_past),
        sorted_hashes(&[
            &information,
            &deciphered_as_a_package(&ending_in_half_a_block),
            &noise
        ]),
        "{requirement}: eight bytes behind the last block"
    );

    let shorter = text("a chain cut short", 4096);
    let mut cut_short = document(&[
        ("Notes", &information),
        ("Cut", &shorter),
        ("Text", &stream),
    ]);
    let declared: u32 = 8192 + 8 + 9;
    cut_short[SECTOR + 2 * ENTRY + DECLARED_SIZE_AT..][..4]
        .copy_from_slice(&declared.to_le_bytes());
    assert_eq!(
        given(&cut_short),
        sorted_hashes(&[&information, &deciphered_as_a_package(&shorter), &noise]),
        "{requirement}: a chain cut short"
    );

    let another = Information {
        key: KEY_OF_ANOTHER_PASSWORD,
        ..Information::default()
    };
    let locked = document(&[("Notes", &another.bytes()), ("Text", &stream)]);
    let result = scanned(&directory, &compiled.image, &locked);
    assert_eq!(result.left_out, [ENCRYPTED], "{requirement}");
}

pub fn assert_what_two_readings_put_at_one_place_is_scanned_both_ways(requirement: &str) {
    let stored = marked("short to one reading", 1016);
    let deciphered = deciphered_as_a_package(&stored);
    let hashes = [
        hash_line(&stored, "Test.Stored"),
        hash_line(&deciphered, "Test.Deciphered"),
    ]
    .concat();
    let (directory, compiled) = databases("default-password-place", &[("both.hsb", &hashes)]);
    let information = Information::default().bytes();
    let placed = Layout {
        mini_sector: SECTOR,
        stated_cutoff: 32,
        begins_with_the_mini_stream: true,
        ..Layout::default()
    }
    .document(&[
        ("Text", &stored),
        ("Beside", &text("beside", 512)),
        ("Notes", &information),
    ]);
    let result = scanned(&directory, &compiled.image, &placed);
    assert_eq!(
        result.found,
        [
            "Test.Deciphered.UNOFFICIAL",
            "Test.Mark.UNOFFICIAL",
            "Test.Stored.UNOFFICIAL"
        ],
        "{requirement}"
    );
}

pub fn read_in_two_places(
    named: (&str, &[u8]),
    by_the_header: &[u8],
    name_of_the_information: &str,
) -> Vec<u8> {
    read_in_two_places_beside(named, by_the_header, name_of_the_information, &[])
}

pub fn read_in_two_places_beside(
    (name, by_the_format): (&str, &[u8]),
    by_the_header: &[u8],
    name_of_the_information: &str,
    beside: &[(&str, &[u8])],
) -> Vec<u8> {
    const MINI_SECTOR: usize = 64;
    const FIRST_SECTOR_THE_HEADER_GIVES: usize = 8;
    let layout = Layout {
        mini_sector: MINI_SECTOR,
        stated_cutoff: MINI_SECTOR,
        begins_with_the_mini_stream: true,
        ..Layout::default()
    };
    let before = text("before", SECTOR);
    let between = text(
        "between",
        2 * SECTOR - by_the_format.len().next_multiple_of(64),
    );
    let information = Information::default().bytes();
    let held_before = 3 * SECTOR + information.len().next_multiple_of(MINI_SECTOR);
    let mut behind = text(
        "behind",
        FIRST_SECTOR_THE_HEADER_GIVES * SECTOR - held_before,
    );
    behind.extend(by_the_header);
    let mut streams = vec![("Before", before.as_slice()), (name, by_the_format)];
    if !between.is_empty() {
        streams.push(("Between", &between));
    }
    streams.push((name_of_the_information, &information));
    streams.push(("Behind", &behind));
    streams.extend(beside);
    layout.document(&streams)
}

pub fn assert_what_only_the_reference_reads_is_scanned_as_it_is_stored(requirement: &str) {
    let short = text("short by the format", 1016);
    let inflated = text("compressed where the header puts it", 700);
    let mut stored = 700u32.to_le_bytes().to_vec();
    stored.extend(zlib(&inflated));
    stored.resize(short.len(), 0);
    let hashes = [
        hash_line(&stored, "Test.Stored"),
        hash_line(&inflated, "Test.Inflated"),
        hash_line(&deciphered_as_a_package(&stored), "Test.Deciphered"),
        hash_line(&short, "Test.ByTheFormat"),
    ]
    .concat();
    let (directory, compiled) = databases("default-password-only-one", &[("all.hsb", &hashes)]);
    let placed = read_in_two_places(("Short", &short), &stored, "Notes");
    let result = scanned(&directory, &compiled.image, &placed);
    assert_eq!(
        result.found,
        [
            "Test.ByTheFormat.UNOFFICIAL",
            "Test.Deciphered.UNOFFICIAL",
            "Test.Inflated.UNOFFICIAL",
            "Test.Stored.UNOFFICIAL"
        ],
        "{requirement}"
    );
}

pub fn assert_the_streams_of_a_hangul_document_are_still_inflated(requirement: &str) {
    let mut header = b"HWP Document File".to_vec();
    header.resize(32, 0);
    header.extend(0x0500_0000u32.to_le_bytes());
    header.extend(1u32.to_le_bytes());
    header.resize(256, 0);
    let deflated = |tag: &str| {
        use std::io::Write as _;
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::none());
        encoder.write_all(&marked(tag, 9000)).unwrap();
        encoder.finish().unwrap()
    };
    let inflated = marked("a section", 9000);
    let (directory, compiled) = databases(
        "default-password-hangul",
        &[("inflated.hsb", &hash_line(&inflated, "Test.Section"))],
    );
    let mut section = deflated("a section");
    section.resize((section.len() - 8).next_multiple_of(16) + 8, 0);
    let read = document(&[
        ("Notes", &Information::default().bytes()),
        ("FileHeader", &header),
        ("BodyText/Section0", &section),
    ]);
    let result = scanned(&directory, &compiled.image, &read);
    assert_eq!(
        result.found,
        ["Test.Mark.UNOFFICIAL", "Test.Section.UNOFFICIAL"],
        "{requirement}"
    );
    assert_eq!(result.left_out, Vec::<String>::new(), "{requirement}");
}
