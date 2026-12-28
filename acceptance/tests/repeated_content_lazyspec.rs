#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::io::Write as _;
use std::path::{Path, PathBuf};

use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{ScratchDirectory, compile, lowercase_hex, scratch_directory, write_file};
use flate2::Compression;
use flate2::write::GzEncoder;
use md5::{Digest as _, Md5};

const NOTHING: &str = "Test.Nothing:0:*:6e6f7768657265206174616c6c20686572652131\n";
const MARK: &[u8] = b"the mark inside the copies";
const BEHIND: &[u8] = b"what stands behind the copies";

struct Databases {
    directory: ScratchDirectory,
    image: PathBuf,
}

impl Databases {
    fn of(test: &str, files: &[(&str, String)]) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("nothing.ndb"), NOTHING.as_bytes()).unwrap();
        for (name, contents) in files {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let image = compile(&databases, &directory, "repeated").unwrap().image;
        Self { directory, image }
    }

    fn scan(&self, contents: &[u8], settings: &[&str]) -> NativeScan {
        native_scan(&self.directory, &self.image, contents, settings).unwrap()
    }
}

fn body_signature(name: &str, body: &[u8]) -> String {
    format!("{name}:0:*:{}\n", lowercase_hex(body))
}

fn gzipped(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn holding_objects(count: usize) -> Vec<u8> {
    let members: Vec<Member> = (0..count)
        .map(|number| {
            Member::deflated(
                &format!("{number}.txt"),
                format!("text number {number} of an archive that is met again").as_bytes(),
            )
        })
        .collect();
    zip_archive(&members)
}

fn marked_archive() -> Vec<u8> {
    let marked = [b"some text around ".as_slice(), MARK, b" 4711 and more text"].concat();
    zip_archive(&[
        Member::deflated("first.txt", b"a member beside the marked one"),
        Member::stored("marked.txt", &marked),
    ])
}

#[test]
fn content_met_again_in_a_file_spends_only_its_own_object() {
    const REQUIREMENT: &str = "Content Met Again In A File Spends Only Its Own Object";
    let databases = Databases::of(
        "repeated-content-behind-copies",
        &[(
            "behind.ndb",
            [
                body_signature("Test.Behind", BEHIND),
                body_signature("Test.Mark", MARK),
            ]
            .concat(),
        )],
    );
    let library = holding_objects(4_000);
    let copies_before = |last: Member| {
        let mut members: Vec<Member> = (0..6)
            .map(|copy| Member::deflated(&format!("{copy}.zip"), &library))
            .collect();
        members.push(last);
        zip_archive(&members)
    };

    let scanned = databases.scan(&copies_before(Member::deflated("last.txt", BEHIND)), &[]);
    assert_eq!(scanned.verdict, "detected", "{REQUIREMENT}");
    assert_eq!(scanned.detections, ["Test.Behind.UNOFFICIAL"], "{REQUIREMENT}");

    let scanned = databases.scan(&copies_before(Member::deflated("last.txt", b"nothing")), &[]);
    assert_eq!(
        scanned.verdict, "clean",
        "{REQUIREMENT}: every content was scanned once"
    );

    let detected_inside = zip_archive(&[
        Member::deflated("a.zip", &marked_archive()),
        Member::deflated("b.zip", &marked_archive()),
    ]);
    let once = zip_archive(&[Member::deflated("a.zip", &marked_archive())]);
    let detections_of = |contents: &[u8]| databases.scan(contents, &[]).detections.len();
    assert_eq!(
        detections_of(&detected_inside),
        2 * detections_of(&once),
        "{REQUIREMENT}: content something was told of is scanned at each place"
    );

    let as_many_as_the_scan_counts = "--limits.objects=9";
    let small = holding_objects(2);
    let two_copies_and_two_more = zip_archive(&[
        Member::deflated("a.zip", &small),
        Member::deflated("b.zip", &small),
        Member::deflated("c.zip", &holding_objects(1)),
        Member::deflated("last.txt", BEHIND),
    ]);
    assert_eq!(
        databases
            .scan(&two_copies_and_two_more, &[as_many_as_the_scan_counts])
            .verdict,
        "detected",
        "{REQUIREMENT}: a copy counts one object"
    );
    assert_eq!(
        databases
            .scan(&two_copies_and_two_more, &["--limits.objects=7"])
            .verdict,
        "incomplete",
        "{REQUIREMENT}: a copy is still counted"
    );
}

fn two_places_of(archive: &[u8], first_is_compressed_by_gzip: bool) -> Vec<u8> {
    let in_the_archive = Member::deflated("copy.zip", archive);
    let in_gzip = Member::stored("copy.gz", &gzipped(archive));
    zip_archive(&if first_is_compressed_by_gzip {
        [in_gzip, in_the_archive]
    } else {
        [in_the_archive, in_gzip]
    })
}

#[test]
fn content_met_again_is_detected_wherever_a_signature_asks_where_it_stands() {
    const REQUIREMENT: &str =
        "Content Met Again Is Detected Wherever A Signature Asks Where It Stands";
    let mark = lowercase_hex(MARK);
    for (name, file, signature, case) in [
        (
            "container",
            "local.ldb",
            format!("Test.Placed;Engine:51-255,Target:0,Container:CL_TYPE_GZ;0;{mark}\n"),
            "a signature that asks for the container",
        ),
        (
            "intermediates",
            "local.ldb",
            format!(
                "Test.Placed;Engine:51-255,Target:0,Intermediates:CL_TYPE_GZ>CL_TYPE_ZIP;0;{mark}\n"
            ),
            "a signature that asks for the kinds around a member of it",
        ),
        (
            "expression",
            "local.ldb",
            format!(
                "Test.Placed;Engine:81-255,Target:0,Container:CL_TYPE_GZ;0&1;{mark};0/copies [0-9]+ and/\n"
            ),
            "a regular expression only searched for in its container",
        ),
    ] {
        let databases = Databases::of(
            &format!("repeated-content-{name}"),
            &[(file, signature)],
        );
        for first_is_in_gzip in [false, true] {
            let contents = two_places_of(&marked_archive(), first_is_in_gzip);
            assert_eq!(
                databases.scan(&contents, &[]).detections,
                ["Test.Placed.UNOFFICIAL"],
                "{REQUIREMENT}: {case}, first in gzip: {first_is_in_gzip}"
            );
        }
    }

    let first_place = gzipped(&marked_archive());
    let trusting_the_first_place = Databases::of(
        "repeated-content-trusted-away",
        &[
            ("mark.ndb", body_signature("Test.Mark", MARK)),
            (
                "first.fp",
                format!(
                    "{}:{}:Test.First\n",
                    lowercase_hex(&Md5::digest(&first_place)),
                    first_place.len()
                ),
            ),
        ],
    );
    let trusted_then_not = two_places_of(&marked_archive(), true);
    assert!(
        !trusting_the_first_place
            .scan(&trusted_then_not, &[])
            .detections
            .is_empty(),
        "{REQUIREMENT}: a detection a trusted hash took back at the first place is made at the second"
    );

    let nowhere = Databases::of("repeated-content-depth", &[]);
    let nested = zip_archive(&[Member::deflated("inner.zip", &marked_archive())]);
    let deeper = (0..2).fold(nested.clone(), |held, _| {
        zip_archive(&[Member::deflated("around.zip", &held)])
    });
    let contents = zip_archive(&[
        Member::deflated("near.zip", &nested),
        Member::deflated("far.zip", &deeper),
    ]);
    for (settings, expected) in [("--limits.depth=5", "clean"), ("--limits.depth=4", "incomplete")] {
        let scanned = nowhere.scan(&contents, &[settings]);
        assert_eq!(scanned.verdict, expected, "{REQUIREMENT}: {settings}: {scanned:?}");
    }
}

#[test]
fn a_copy_stored_in_place_is_scanned_where_it_lies() {
    let databases = Databases::of("repeated-content-in-place", &[]);
    let small = holding_objects(2);
    let stored = |settings: &str| {
        let contents = zip_archive(&[
            Member::stored("a.zip", &small),
            Member::stored("b.zip", &small),
        ]);
        databases.scan(&contents, &[settings]).verdict
    };
    assert_eq!(stored("--limits.objects=7"), "clean");
    assert_eq!(stored("--limits.objects=6"), "incomplete");
}
