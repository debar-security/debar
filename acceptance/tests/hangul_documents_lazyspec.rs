#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::process::Command;

mod distribution;

use acceptance::hangul_document::{
    BYTES_BEFORE_THE_CIPHERED, COMPRESSED, DISTRIBUTED, PASSWORD, RIGHTS_MANAGED, binary_item,
    document_information, header, raw_deflate, zlib,
};
use acceptance::ole2_document::{
    Node, directory_entry_offset, ole2_document, ole2_document_with_layout,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, lowercase_hex,
    native_scan, release_binaries, run, scratch_directory, write_file,
};
use distribution::distributed;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:4:d0cf11e0a1b11ae1:OLE2 container behind its size:CL_TYPE_ANY:CL_TYPE_HWPOLE2
";
const SIGNATURES: &str = "Test.Body:0:*:424f4459544f46494e44\n";
const DIRECTORY_START_FIELD: usize = 116;
const DIRECTORY_SIZE_FIELD: usize = 120;
const DAMAGED: &str = "damaged-structure";
const MARKER: &[u8] = b"BODYTOFIND";
const BYTES_INFLATED_AT_ONCE: usize = 8_192;
const MOST_TIMES_THE_WORK_FOR_TWICE_THE_FILE: f64 = 2.5;

struct Scanned {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

impl Scanned {
    fn by(test: &str) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
        write_file(&databases.join("local.ndb"), SIGNATURES.as_bytes()).unwrap();
        let compiled = compile(&databases, &directory, "hangul").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn objects(&self, document: &[u8], options: &[&str]) -> Vec<Value> {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let all = [&["--every-match"], options].concat();
        comparison_report_objects(&self.compiled.image, &all, &input, &self.directory).unwrap()
    }

    fn children(&self, document: &[u8], options: &[&str]) -> Vec<String> {
        let found = self.objects(document, options);
        let top = found[0]["id"].clone();
        sorted(
            found
                .iter()
                .filter(|object| object["parent"] == top)
                .map(|object| object["sha256"].as_str().unwrap().to_owned()),
        )
    }

    fn as_the_reference(&self, document: &[u8]) -> Vec<String> {
        self.children(document, &[])
    }

    fn natively(&self, document: &[u8]) -> Vec<String> {
        self.children(document, &["--unproved-extra-content"])
    }

    fn findings(&self, document: &[u8]) -> Vec<String> {
        self.findings_under(&[], document)
    }

    fn findings_under(&self, settings: &[&str], document: &[u8]) -> Vec<String> {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let result = native_scan(&self.compiled.image, settings, &input).unwrap();
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| {
                ["limit", "what"]
                    .iter()
                    .find_map(|named| finding[*named].as_str())
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    fn detects(&self, document: &[u8]) -> bool {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let result = native_scan(&self.compiled.image, &[], &input).unwrap();
        !result["detections"].as_array().unwrap().is_empty()
    }

    fn work(&self, document: &[u8]) -> f64 {
        let input = self.directory.join("input");
        write_file(&input, document).unwrap();
        let output = run(Command::new(&release_binaries().unwrap().debar)
            .arg("measure-scan")
            .arg("--image")
            .arg(&self.compiled.image)
            .arg(&input))
        .unwrap();
        let measured: Value = serde_json::from_slice(&output).unwrap();
        measured["work_units"].as_f64().unwrap()
    }
}

fn sorted(hashes: impl Iterator<Item = String>) -> Vec<String> {
    let mut hashes: Vec<String> = hashes.collect();
    hashes.sort();
    hashes
}

fn hashes(objects: &[&[u8]]) -> Vec<String> {
    sorted(
        objects
            .iter()
            .map(|object| lowercase_hex(&Sha256::digest(object))),
    )
}

fn text(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(length)
        .collect()
}

fn noise(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|part| Sha256::digest(format!("{part} of {name}")))
        .take(length)
        .collect()
}

fn header_stream(flags: u32) -> Node {
    Node::stream("FileHeader", &header(flags))
}

#[test]
fn a_compressed_hwp_5_documents_streams_are_scanned_as_their_inflated_bytes() {
    const REQUIREMENT: &str =
        "A Compressed HWP 5 Document's Streams Are Scanned As Their Inflated Bytes";
    let scanned = Scanned::by("hangul-inflated");
    let names = [
        "DocInfo",
        "Section0",
        "ViewText",
        "BIN0001.jpg",
        "DefaultJScript",
        "JScriptVersion",
        "SECTION12",
    ];
    let contents: Vec<Vec<u8>> = names.iter().map(|name| text(name, 9_000)).collect();
    let summary = raw_deflate(&text("summary", 5_000));
    let streams = |flags: u32| -> Vec<Node> {
        let compressed = names
            .iter()
            .zip(&contents)
            .map(|(name, contents)| Node::stream(name, &raw_deflate(contents)));
        std::iter::once(header_stream(flags))
            .chain(compressed)
            .chain([Node::stream("PrvText", &summary)])
            .collect()
    };

    let compressed = header(COMPRESSED);
    let mut expected: Vec<&[u8]> = vec![&compressed, &summary];
    expected.extend(contents.iter().map(Vec::as_slice));
    assert_eq!(
        scanned.as_the_reference(&ole2_document(&streams(COMPRESSED))),
        hashes(&expected),
        "{REQUIREMENT}"
    );

    for flags in [0, COMPRESSED | PASSWORD] {
        let stored: Vec<Vec<u8>> = contents.iter().map(|one| raw_deflate(one)).collect();
        let header = header(flags);
        let mut expected: Vec<&[u8]> = vec![&header, &summary];
        expected.extend(stored.iter().map(Vec::as_slice));
        assert_eq!(
            scanned.as_the_reference(&ole2_document(&streams(flags))),
            hashes(&expected),
            "{REQUIREMENT}: flags {flags:#x}"
        );
    }

    let whole = noise("a cut stream", 30_000);
    let mut cut = raw_deflate(&whole);
    cut.truncate(20_000);
    let document = ole2_document(&[
        header_stream(COMPRESSED),
        Node::stream("Section0", &cut),
        Node::stream("Section1", &[0xff; 300]),
    ]);
    let found = scanned.objects(&document, &[]);
    let sizes: Vec<u64> = found[1..]
        .iter()
        .map(|object| object["size"].as_u64().unwrap())
        .collect();
    assert_eq!(sizes.len(), 2, "{REQUIREMENT}: {sizes:?}");
    assert!(
        sizes.iter().any(|size| (15_000..20_000).contains(size)),
        "{REQUIREMENT}: {sizes:?}"
    );
    assert_eq!(
        scanned.findings(&document),
        [DAMAGED],
        "{REQUIREMENT}: damage is named"
    );
}

#[test]
fn an_ole2_document_behind_its_size_is_scanned_as_an_object_of_its_own() {
    const REQUIREMENT: &str = "An OLE2 Document Behind Its Size Is Scanned As An Object Of Its Own";
    let scanned = Scanned::by("hangul-behind-its-size");
    let inner = ole2_document(&[Node::stream(
        "Contents",
        b"BODYTOFIND in an embedded object",
    )]);
    for size in [u32::try_from(inner.len()).unwrap(), 0, u32::MAX] {
        let behind = [&size.to_le_bytes()[..], &inner].concat();
        assert_eq!(
            scanned.as_the_reference(&behind),
            hashes(&[&inner]),
            "{REQUIREMENT}: alone, declaring {size}"
        );
        let document = ole2_document(&[
            header_stream(COMPRESSED),
            Node::storage(
                "BinData",
                vec![Node::stream("BIN0001.OLE", &raw_deflate(&behind))],
            ),
        ]);
        let found = scanned.objects(&document, &[]);
        assert_eq!(
            found.last().unwrap()["depth"],
            3,
            "{REQUIREMENT}: in a document"
        );
        assert_eq!(
            found.last().unwrap()["detections"][0],
            "Test.Body.UNOFFICIAL",
            "{REQUIREMENT}"
        );
    }
}

#[test]
fn no_stream_of_an_hwp_5_document_goes_unscanned_in_native_mode() {
    const REQUIREMENT: &str = "No Stream Of An HWP 5 Document Goes Unscanned In Native Mode";
    let scanned = Scanned::by("hangul-native");
    let section = text("section", 9_000);
    let history = text("history", 9_000);
    let after = b"what follows the compressed data".to_vec();
    let after_history = b"what follows a compressed entry of the history".to_vec();
    let stream = |contents: &[u8]| raw_deflate(contents);
    let nodes = |header: Vec<u8>| {
        vec![
            Node::stream("FileHeader", &header),
            Node::stream("DocInfo", &stream(&document_information(&[]))),
            Node::storage(
                "BodyText",
                vec![Node::stream(
                    "Section0",
                    &[stream(&section), after.clone()].concat(),
                )],
            ),
            Node::storage(
                "DocHistory",
                vec![Node::stream(
                    "VersionLog0",
                    &[stream(&history), after_history.clone()].concat(),
                )],
            ),
        ]
    };
    let holds = |document: &[u8], what: &[u8], why: &str| {
        let found = scanned.natively(document);
        assert!(found.contains(&hashes(&[what])[0]), "{REQUIREMENT}: {why}");
        assert_eq!(
            scanned.findings(document),
            Vec::<String>::new(),
            "{REQUIREMENT}: {why}"
        );
    };

    let sound = ole2_document(&nodes(header(COMPRESSED)));
    for (what, why) in [
        (&section, "a section"),
        (&after, "what follows a section"),
        (&history, "a compressed stream of another name"),
        (&after_history, "what follows such a stream"),
    ] {
        holds(&sound, what, why);
    }
    assert_eq!(
        scanned.as_the_reference(&sound).len(),
        4,
        "{REQUIREMENT}: a comparison report"
    );

    let mut unsigned = header(COMPRESSED);
    unsigned[3] ^= 1;
    for (header, why) in [
        (header(0), "a header that says it is not compressed"),
        (unsigned, "a header whose signature is damaged"),
    ] {
        let document = ole2_document(&nodes(header));
        for what in [&section, &history, &after] {
            holds(&document, what, why);
        }
    }

    let mut with_a_macro_streams_name = nodes(header(COMPRESSED));
    with_a_macro_streams_name.push(Node::stream("WordDocument", b"none of Word"));
    holds(
        &ole2_document(&with_a_macro_streams_name),
        &section,
        "beside a stream of a Word document",
    );
    let cut_short = nodes(header(COMPRESSED)[..37].to_vec());
    let without_one = &nodes(header(COMPRESSED))[1..];
    for (nodes, what, why) in [
        (
            &cut_short[..],
            &section,
            "a header cut short behind its flags",
        ),
        (
            without_one,
            &history,
            "without a header, beside two entries of a document",
        ),
    ] {
        holds(&ole2_document(nodes), what, why);
    }
    a_stream_not_scanned_whole_is_named(&scanned, REQUIREMENT);
    more_streams_sharing_sectors_than_may_be_read_again_are_named(&scanned, REQUIREMENT);
    a_whole_stream_is_whole_wherever_its_last_copy_ends(&scanned, REQUIREMENT);
    what_inflates_before_the_damage_is_scanned_and_the_damage_named(&scanned, REQUIREMENT);
}

fn a_stream_not_scanned_whole_is_named(scanned: &Scanned, requirement: &str) {
    assert!(
        scanned
            .findings(&ole2_document(&[
                header_stream(COMPRESSED),
                Node::storage(
                    "DocHistory",
                    vec![Node::stream("VersionLog0", &[0xff; 300])],
                ),
            ]))
            .contains(&DAMAGED.to_owned()),
        "{requirement}: a history that does not inflate"
    );
    for (name, document) in
        in_a_section_and_in_another_stream(COMPRESSED, &raw_deflate(&vec![0; 3_000_000]))
    {
        assert_eq!(
            scanned.findings_under(&["--limits.file-size=1MiB"], &document),
            ["file-size"],
            "{requirement}: a {name} larger than the largest file"
        );
    }
}

fn more_streams_sharing_sectors_than_may_be_read_again_are_named(
    scanned: &Scanned,
    requirement: &str,
) {
    const STREAMS: u32 = 40;
    const FIRST_SHARED_ENTRY: usize = 2;
    const LENGTH: usize = 20_000;
    let shared = [
        &[3, 0][..],
        &noise("a stream many entries name", LENGTH - 2),
    ]
    .concat();
    let mut streams = vec![header_stream(COMPRESSED)];
    streams.push(Node::stream("Other", &shared));
    streams.extend((1..STREAMS).map(|number| Node::stream(&format!("Other{number}"), &[])));
    let (mut document, layout) = ole2_document_with_layout(&streams);
    let field = |index: usize, field: usize| directory_entry_offset(layout, index) + field;
    let start = field(FIRST_SHARED_ENTRY, DIRECTORY_START_FIELD);
    let start: [u8; 4] = document[start..start + 4].try_into().unwrap();
    for (index, fewer) in (FIRST_SHARED_ENTRY + 1..).zip(1..STREAMS) {
        let length = u32::try_from(LENGTH).unwrap() - fewer;
        for (at, bytes) in [
            (DIRECTORY_START_FIELD, start),
            (DIRECTORY_SIZE_FIELD, length.to_le_bytes()),
        ] {
            document[field(index, at)..][..4].copy_from_slice(&bytes);
        }
    }
    assert_eq!(
        scanned.findings_under(&["--limits.extra-size=256KiB"], &document),
        ["extra-size"],
        "{requirement}: more shared than may be read again"
    );
}

fn in_a_section_and_in_another_stream(flags: u32, stream: &[u8]) -> [(&'static str, Vec<u8>); 2] {
    [
        (
            "Section0",
            ole2_document(&[
                header_stream(flags),
                Node::storage("BodyText", vec![Node::stream("Section0", stream)]),
            ]),
        ),
        (
            "MemoExtended",
            ole2_document(&[header_stream(flags), Node::stream("MemoExtended", stream)]),
        ),
    ]
}

fn a_whole_stream_is_whole_wherever_its_last_copy_ends(scanned: &Scanned, requirement: &str) {
    let ending_at = |length: usize| {
        let mut contents = noise("a section", 900);
        contents.resize(length, 0);
        contents
    };
    for length in [0, 1, 7, 63, 64, 129, 130, 200, 257].map(|past| BYTES_INFLATED_AT_ONCE + past) {
        let contents = ending_at(length);
        for (name, document) in
            in_a_section_and_in_another_stream(COMPRESSED, &raw_deflate(&contents))
        {
            assert!(
                scanned
                    .natively(&document)
                    .contains(&hashes(&[&contents])[0]),
                "{requirement}: {length} bytes of {name}"
            );
            assert_eq!(
                scanned.findings(&document),
                Vec::<String>::new(),
                "{requirement}: {length} bytes of {name}"
            );
        }
    }
}

fn what_inflates_before_the_damage_is_scanned_and_the_damage_named(
    scanned: &Scanned,
    requirement: &str,
) {
    let contents = [
        text("a section", 3_000).as_slice(),
        MARKER,
        &noise("a section", 9_000),
    ]
    .concat();
    let cut_short = &raw_deflate(&contents)[..6_000];
    for flags in [COMPRESSED, 0, COMPRESSED | PASSWORD] {
        for (name, document) in in_a_section_and_in_another_stream(flags, cut_short) {
            assert!(
                scanned.detects(&document),
                "{requirement}: {name} under flags {flags:#x}"
            );
        }
        let unmarked = &raw_deflate(&noise("a section", 9_000))[..6_000];
        for (name, document) in in_a_section_and_in_another_stream(flags, unmarked) {
            assert!(
                scanned.findings(&document).contains(&DAMAGED.to_owned()),
                "{requirement}: {name} under flags {flags:#x} is damaged"
            );
        }
    }
}

#[test]
fn what_an_hwp_5_document_keeps_uncompressed_is_no_damage() {
    const REQUIREMENT: &str = "What An HWP 5 Document Keeps Uncompressed Is No Damage";
    let scanned = Scanned::by("hangul-kept-as-it-is");
    let bitmap = |length: usize| {
        let mut bitmap = b"BM".to_vec();
        bitmap.extend(u32::try_from(length).unwrap().to_le_bytes());
        bitmap.extend(noise("a bitmap", length - bitmap.len()));
        bitmap
    };
    let document = |items: &[u16], name: &str, contents: &[u8]| {
        ole2_document(&[
            header_stream(COMPRESSED),
            Node::stream("DocInfo", &raw_deflate(&document_information(items))),
            Node::storage("BinData", vec![Node::stream(name, contents)]),
        ])
    };
    let picture = bitmap(7_000);
    let begins_with = |beginning: &[u8]| [beginning, &noise("a file", 3_000)].concat();
    let files = [
        begins_with(b"\xff\xd8\xff\xe0"),
        begins_with(b"\x89PNG\r\n\x1a\n"),
        begins_with(b"GIF89a"),
        [
            &9u32.to_le_bytes()[..],
            &ole2_document(&[Node::stream("Contents", &noise("an object", 5_000))]),
        ]
        .concat(),
    ];
    for file in &files {
        assert_eq!(
            scanned.findings(&document(&[], "BIN0001.xyz", file)),
            Vec::<String>::new(),
            "{REQUIREMENT}: a file begins as {:?}",
            &file[..8]
        );
    }
    let of_no_known_kind = [&[0x01u8][..], &noise("a picture", 7_000)].concat();
    for (items, name, contents) in [
        (&[0x1a][..], "BIN001A.xyz", &of_no_known_kind),
        (&[0x1a], "bin001a.xyz", &picture),
        (&[], "BIN0001.bmp", &picture),
    ] {
        let document = document(items, name, contents);
        assert!(
            scanned
                .natively(&document)
                .contains(&hashes(&[contents])[0]),
            "{REQUIREMENT}: {name} is scanned as it is"
        );
        assert_eq!(
            scanned.findings(&document),
            Vec::<String>::new(),
            "{REQUIREMENT}: {name}"
        );
    }
    for (items, name) in [(&[0x1b][..], "BIN001A.xyz"), (&[], "BIN001A.xyz")] {
        assert_eq!(
            scanned.findings(&document(items, name, &of_no_known_kind)),
            [DAMAGED],
            "{REQUIREMENT}: {name} is compressed by what the document says"
        );
    }
    let behind_a_long_record = [
        &(0x10u32 | (0xfff << 20)).to_le_bytes()[..],
        &5_000u32.to_le_bytes(),
        &[7; 5_000],
        &document_information(&[0x1a]),
    ]
    .concat();
    assert_eq!(
        scanned.findings(&ole2_document(&[
            header_stream(COMPRESSED),
            Node::stream("DocInfo", &raw_deflate(&behind_a_long_record)),
            Node::storage(
                "BinData",
                vec![Node::stream("BIN001A.xyz", &of_no_known_kind)]
            ),
        ])),
        Vec::<String>::new(),
        "{REQUIREMENT}: an item listed behind a long record"
    );
    let begins_as_a_whole_stream =
        [raw_deflate(b"x").as_slice(), &noise("a program", 900)].concat();
    for items in [&[0x1a][..], &[]] {
        assert!(
            scanned
                .natively(&document(items, "BIN001A.xyz", &begins_as_a_whole_stream))
                .contains(&hashes(&[&begins_as_a_whole_stream])[0]),
            "{REQUIREMENT}: an item that begins as a whole compressed stream"
        );
    }
    what_a_document_lists_decides_only_what_is_damage(&scanned, REQUIREMENT);
    let behind_its_size = [&9u32.to_le_bytes()[..], &zlib(&picture)].concat();
    for items in [&[0x1a][..], &[]] {
        assert!(
            scanned
                .natively(&document(items, "BIN001A.xyz", &behind_its_size))
                .contains(&hashes(&[&picture])[0]),
            "{REQUIREMENT}: zlib data behind its size"
        );
    }
}

fn a_list_there_is_no_memory_for_is_no_damage(scanned: &Scanned, requirement: &str) {
    let document = ole2_document(&[
        header_stream(COMPRESSED),
        Node::stream("DocInfo", &raw_deflate(&document_information(&[1]))),
        Node::storage(
            "BinData",
            vec![Node::stream("BIN0001.dat", &noise("a file", 3_000))],
        ),
    ]);
    for kibibytes in 1..80 {
        let memory = format!("--memory.regenerated-reading={kibibytes}KiB");
        let findings = scanned.findings_under(&[&memory], &document);
        assert!(
            !findings.contains(&DAMAGED.to_owned()),
            "{requirement}: {memory}: {findings:?}"
        );
    }
}

fn what_a_document_lists_decides_only_what_is_damage(scanned: &Scanned, requirement: &str) {
    const LINK: u16 = 0;
    const EMBEDDED: u16 = 1;
    const NEVER_COMPRESSED: u16 = 0x20;
    const ITEM: u16 = 1;
    let never = binary_item(EMBEDDED | NEVER_COMPRESSED, ITEM);
    let compressed = binary_item(EMBEDDED, ITEM);
    let link = binary_item(LINK | NEVER_COMPRESSED, ITEM);
    let list = |records: &[&[u8]]| Node::stream("DocInfo", &raw_deflate(&records.concat()));
    let said: [(&str, Vec<Node>, bool); 6] = [
        ("never compressed", vec![list(&[&never])], true),
        ("both", vec![list(&[&never, &compressed])], false),
        (
            "both, the other way",
            vec![list(&[&compressed, &never])],
            false,
        ),
        ("a link", vec![list(&[&link])], false),
        (
            "a second list in a folder that says otherwise",
            vec![
                list(&[&never]),
                Node::storage("Another", vec![list(&[&compressed])]),
            ],
            false,
        ),
        (
            "a second list in a folder",
            vec![
                list(&[&compressed]),
                Node::storage("Another", vec![list(&[&never])]),
            ],
            false,
        ),
    ];
    let marked = text("what is at both ends", 120);
    let mut across_the_last_copy = marked.clone();
    across_the_last_copy.resize(BYTES_INFLATED_AT_ONCE - 60, 0);
    across_the_last_copy.extend(&marked);
    let stored = raw_deflate(&across_the_last_copy);
    let does_not_inflate = [&[0x01u8][..], &noise("a picture", 7_000)].concat();
    for (what, lists, names_nothing) in said {
        let holding = |contents: &[u8]| {
            let mut nodes = vec![header_stream(COMPRESSED)];
            nodes.extend(lists.clone());
            nodes.push(Node::storage(
                "BinData",
                vec![Node::stream("BIN0001.xyz", contents)],
            ));
            ole2_document(&nodes)
        };
        let found = scanned.natively(&holding(&stored));
        for (object, form) in [(&across_the_last_copy, "inflated"), (&stored, "stored")] {
            assert!(
                found.contains(&hashes(&[object])[0]),
                "{requirement}: {form}, listed as {what}"
            );
        }
        assert_eq!(
            scanned.findings(&holding(&does_not_inflate)).is_empty(),
            names_nothing,
            "{requirement}: listed as {what}"
        );
    }
    a_list_there_is_no_memory_for_is_no_damage(scanned, requirement);
}

#[test]
fn the_streams_of_a_distribution_copy_are_scanned_deciphered_in_native_mode() {
    const REQUIREMENT: &str =
        "The Streams Of A Distribution Copy Are Scanned Deciphered In Native Mode";
    let scanned = Scanned::by("hangul-distributed");
    let contents = text("a section only readers see", 20_000);
    for seed in [0u32, 1, 0xf, 0x1234_567d, u32::MAX] {
        for flags in [COMPRESSED | DISTRIBUTED, DISTRIBUTED] {
            let plain = if flags & COMPRESSED == 0 {
                contents.clone()
            } else {
                raw_deflate(&contents)
            };
            let stream = distributed(&plain, seed);
            let document = |stream: &[u8]| {
                ole2_document(&[
                    header_stream(flags),
                    Node::storage("ViewText", vec![Node::stream("Section0", stream)]),
                    Node::storage("Scripts", vec![Node::stream("DefaultJScript", stream)]),
                ])
            };
            let whole = document(&stream);
            let found = scanned.natively(&whole);
            assert_eq!(
                found
                    .iter()
                    .filter(|hash| **hash == hashes(&[&contents])[0])
                    .count(),
                2,
                "{REQUIREMENT}: seed {seed:#x}, flags {flags:#x}"
            );
            assert_eq!(
                scanned.findings(&whole),
                Vec::<String>::new(),
                "{REQUIREMENT}: seed {seed:#x}, flags {flags:#x}"
            );
            assert!(
                !scanned
                    .as_the_reference(&whole)
                    .contains(&hashes(&[&contents])[0]),
                "{REQUIREMENT}: a comparison report"
            );
        }
    }
    for behind in [&b"behind"[..], &noise("behind", 5_000)] {
        let plain = [raw_deflate(&contents).as_slice(), MARKER, behind].concat();
        let document = ole2_document(&[
            header_stream(COMPRESSED | DISTRIBUTED),
            Node::storage(
                "ViewText",
                vec![Node::stream("Section0", &distributed(&plain, 7))],
            ),
        ]);
        assert!(
            scanned.detects(&document),
            "{REQUIREMENT}: what lies behind the compressed data"
        );
    }
    let mut damaged = distributed(&raw_deflate(&contents), 7);
    damaged[BYTES_BEFORE_THE_CIPHERED + 3] ^= 1;
    let document = ole2_document(&[
        header_stream(COMPRESSED | DISTRIBUTED),
        Node::storage("ViewText", vec![Node::stream("Section0", &damaged)]),
    ]);
    assert_eq!(
        scanned.findings(&document),
        [DAMAGED],
        "{REQUIREMENT}: damage"
    );
}

#[test]
fn an_hwp_5_document_that_needs_a_password_or_a_licence_is_named_as_encrypted() {
    const REQUIREMENT: &str =
        "An HWP 5 Document That Needs A Password Or A Licence Is Named As Encrypted";
    let scanned = Scanned::by("hangul-encrypted");
    for flags in [PASSWORD, RIGHTS_MANAGED, 0x100, 0x400] {
        let document = ole2_document(&[
            header_stream(COMPRESSED | flags),
            Node::stream("DocInfo", &noise("ciphered", 3_000)),
            Node::storage(
                "BodyText",
                vec![Node::stream(
                    "Section0",
                    &noise("a ciphered section", 9_000),
                )],
            ),
        ]);
        assert!(
            scanned
                .findings(&document)
                .contains(&"encrypted-document".to_owned()),
            "{REQUIREMENT}: {flags:#x}"
        );
        for limit in ["--limits.extra-size=1KiB", "--limits.added-scan-time=0ms"] {
            let findings = scanned.findings_under(&[limit], &document);
            assert!(
                findings.contains(&"encrypted-document".to_owned()) && findings.len() > 1,
                "{REQUIREMENT}: {flags:#x} under {limit}: {findings:?}"
            );
        }
    }
}

type DocumentOf = fn(usize) -> Vec<u8>;

fn documents_that_multiply_work() -> [(&'static str, DocumentOf); 6] {
    fn of(name: &str, contents: &[u8], streams: usize) -> Vec<u8> {
        let named = |number: usize| Node::stream(&format!("{name}{number:04X}"), contents);
        ole2_document(
            &[
                header_stream(COMPRESSED),
                Node::stream("DocInfo", &raw_deflate(&document_information(&[1, 2, 3]))),
            ]
            .into_iter()
            .chain((0..streams).map(named))
            .collect::<Vec<_>>(),
        )
    }
    [
        ("streams that inflate to nothing", |scale| {
            of("BIN", &[0xff; 8], 64 * scale)
        }),
        ("streams of a few bytes", |scale| {
            of("Section", &raw_deflate(b"some text"), 64 * scale)
        }),
        ("streams of other names", |scale| {
            of("Other", &raw_deflate(&text("other", 2_000)), 32 * scale)
        }),
        ("a bomb", |scale| {
            of("Section", &raw_deflate(&vec![0; 2_000_000 * scale]), 1)
        }),
        ("many blocks of nothing", |scale| {
            of("Section", &[0, 0, 0, 0xff, 0xff].repeat(40_000 * scale), 1)
        }),
        ("items without end", |scale| {
            let items: Vec<u16> = (0..=u16::MAX).cycle().take(20_000 * scale).collect();
            ole2_document(&[
                header_stream(COMPRESSED),
                Node::stream("DocInfo", &raw_deflate(&document_information(&items))),
                Node::stream("BIN0001.x", &[0xff; 100]),
            ])
        }),
    ]
}

#[test]
fn work_on_an_hwp_5_document_grows_with_the_file_whatever_it_holds() {
    const REQUIREMENT: &str = "Work On An HWP 5 Document Grows With The File, Whatever It Holds";
    let scanned = Scanned::by("hangul-work");
    for (what, document_of) in documents_that_multiply_work() {
        let [one, two, four] = [1, 2, 4].map(|scale| scanned.work(&document_of(scale)));
        for (less, more) in [(one, two), (two, four)] {
            assert!(
                more <= less * MOST_TIMES_THE_WORK_FOR_TWICE_THE_FILE,
                "{REQUIREMENT}: {what}: {one}, {two}, {four} units"
            );
        }
    }
}
