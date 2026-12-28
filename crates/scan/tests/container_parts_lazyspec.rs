#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use std::alloc::System;
use std::collections::BTreeSet;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use cap::Cap;
use debar_formats::{EncryptedContent, Fact, FormatModule, Limit, MacroLanguage};
use debar_image::{
    Category, ContainerSignature, Digest, HashPurpose, HashSignature, HashedSize, Image,
    ImageBuilder, Indicator, KindCondition, ObjectKind, SizeCondition,
};
use debar_matching::{DigestNeed, ObjectDigests};
use debar_platform::input::InputError;
use debar_scan::{
    Completion, DeepestLevel, Facts, FinishedObject, FormatModules, Limits, Matching, ObjectBytes,
    ObjectFact, ObjectObserver, ScanEnding, ScanReport, ScanSettings, Sight, Verdict,
    matched_content, scan_with_modules,
};
use test_container::{
    ContainerWriter, HEADER_LENGTH, MOST_ENTRIES_AT_ONCE, OWN_BYTES_FIRST_TEST_CONTAINER_MODULE,
    TEST_CONTAINER, TEST_CONTAINER_MODULE, add_body, test_container_image_builder,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

static MEASURING: RwLock<()> = RwLock::new(());

const MEMORY_BOUND_BYTES: u64 = 32 * 1024 * 1024;
const DECODED_PART_BYTES: u64 = 24 * 1024 * 1024;
const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

const ONE_BODY: &[u8] = b"PARTONEBODY";
const TWO_BODY: &[u8] = b"PARTTWOBODY";
const OWN_BODY: &[u8] = b"OWNBYTESBODY";
const VIEW_BODY: &[u8] = b"VIEWEDBODY";
const INNERMOST_BODY: &[u8] = b"INNERMOSTBODY";
const ENTRY_SIZE: u32 = 77;

fn alongside_others() -> RwLockReadGuard<'static, ()> {
    MEASURING.read().unwrap_or_else(PoisonError::into_inner)
}

fn alone() -> RwLockWriteGuard<'static, ()> {
    MEASURING.write().unwrap_or_else(PoisonError::into_inner)
}

fn image() -> Vec<u8> {
    let mut builder: ImageBuilder = test_container_image_builder().unwrap();
    for (name, body) in [
        ("Test.One", ONE_BODY),
        ("Test.Two", TWO_BODY),
        ("Test.Own", OWN_BODY),
        ("Test.View", VIEW_BODY),
        ("Test.Innermost", INNERMOST_BODY),
    ] {
        add_body(&mut builder, name, body).unwrap();
    }
    builder
        .add_container_signature(&ContainerSignature {
            name: "Test.Entry",
            indicator: Indicator::Strong,
            container: KindCondition::Kind(TEST_CONTAINER),
            container_size: SizeCondition::Any,
            entry_name: None,
            compressed_size: SizeCondition::Exactly(ENTRY_SIZE),
            real_size: SizeCondition::Any,
            encrypted: None,
            position: SizeCondition::Any,
            stated_check: None,
        })
        .unwrap();
    builder.finish().unwrap()
}

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Finished {
    id: u64,
    parent: Option<u64>,
    depth: u32,
    kind: Option<ObjectKind>,
    length: u64,
}

#[derive(Default)]
struct Objects(Vec<Finished>);

impl ObjectObserver for Objects {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0.push(Finished {
            id: object.layer.0,
            parent: object.parent.map(|parent| parent.0),
            depth: object.depth,
            kind: object.kind,
            length: object.bytes.length(),
        });
    }
}

struct Scanned {
    report: ScanReport,
    finished: Vec<Finished>,
}

impl Scanned {
    fn names(&self) -> Vec<&str> {
        self.report
            .reported
            .iter()
            .map(|reported| reported.name.as_str())
            .collect()
    }

    fn layer_of(&self, name: &str) -> u64 {
        self.report
            .reported
            .iter()
            .find(|reported| reported.name == name)
            .unwrap()
            .layer
            .0
    }

    fn finished(&self, id: u64) -> &Finished {
        self.finished.iter().find(|object| object.id == id).unwrap()
    }

    fn limits(&self) -> Vec<Limit> {
        self.report.limits.iter().map(|event| event.limit).collect()
    }
}

fn scanned_with(object: &[u8], settings: &ScanSettings<'_>) -> Scanned {
    scanned_in(&image(), object, settings)
}

fn scanned_in(image: &[u8], object: &[u8], settings: &ScanSettings<'_>) -> Scanned {
    scanned_by(MODULES, image, object, settings)
}

fn scanned_by(
    modules: &[&dyn FormatModule],
    image: &[u8],
    object: &[u8],
    settings: &ScanSettings<'_>,
) -> Scanned {
    let image = Image::open(image).unwrap();
    let mut objects = Objects::default();
    let report = scan_with_modules(
        &image,
        &Held(object),
        settings,
        FormatModules::new(modules),
        &mut objects,
    );
    assert!(
        match report.completion {
            Completion::Complete => report.limits.is_empty(),
            Completion::LimitReached => !report.limits.is_empty(),
            Completion::Incomplete(_) => false,
        },
        "{:?} with limits {:?}",
        report.completion,
        report.limits
    );
    Scanned {
        report,
        finished: objects.0,
    }
}

fn every_match() -> ScanSettings<'static> {
    ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    }
}

fn first_match() -> ScanSettings<'static> {
    ScanSettings::default()
}

fn with_limits(limits: &Limits) -> ScanSettings<'static> {
    ScanSettings {
        limits: *limits,
        ..every_match()
    }
}

fn binary(body: &[u8]) -> Vec<u8> {
    let mut bytes = b"\x00\x00\x00\x00binary part ".to_vec();
    bytes.extend_from_slice(body);
    bytes
}

fn two_parts_then_own_bytes() -> Vec<u8> {
    ContainerWriter::new()
        .inverted(&binary(ONE_BODY))
        .inverted(&binary(TWO_BODY))
        .end()
        .raw(OWN_BODY)
        .finish()
}

#[test]
fn each_part_of_a_container_is_scanned_whole_before_the_next_part_is_read() {
    const REQUIREMENT: &str =
        "Each Part Of A Container Is Scanned Whole Before The Next Part Is Read";
    let _shared = alongside_others();
    let container = two_parts_then_own_bytes();

    let every = scanned_with(&container, &every_match());
    let first = scanned_with(&container, &first_match());

    assert_eq!(
        every.names(),
        ["Test.One", "Test.Two", "Test.Own"],
        "{REQUIREMENT}"
    );
    assert_eq!(first.names(), ["Test.One"], "{REQUIREMENT}");
    let parts_read = first
        .finished
        .iter()
        .filter(|object| object.parent.is_some())
        .count();
    assert_eq!(parts_read, 1, "{REQUIREMENT}: no later part is read");
}

#[test]
fn a_containers_parts_are_scanned_before_or_after_its_own_bytes_as_its_format_orders_them() {
    const REQUIREMENT: &str =
        "A Container's Parts Are Scanned Before Or After Its Own Bytes, As Its Format Orders Them";
    let _shared = alongside_others();
    let container = ContainerWriter::new()
        .inverted(&binary(ONE_BODY))
        .end()
        .raw(OWN_BODY)
        .finish();

    let every = scanned_with(&container, &every_match());
    let first = scanned_with(&container, &first_match());

    assert_eq!(every.names(), ["Test.One", "Test.Own"], "{REQUIREMENT}");
    assert_eq!(every.layer_of("Test.Own"), 0, "{REQUIREMENT}");
    assert_eq!(first.names(), ["Test.One"], "{REQUIREMENT}");

    let own_bytes_first: &[&dyn FormatModule] = &[&OWN_BYTES_FIRST_TEST_CONTAINER_MODULE];
    let every = scanned_by(own_bytes_first, &image(), &container, &every_match());
    let first = scanned_by(own_bytes_first, &image(), &container, &first_match());

    assert_eq!(every.names(), ["Test.Own", "Test.One"], "{REQUIREMENT}");
    assert_eq!(every.layer_of("Test.Own"), 0, "{REQUIREMENT}");
    assert_eq!(first.names(), ["Test.Own"], "{REQUIREMENT}");
    assert!(
        first.finished.iter().all(|object| object.depth == 0),
        "{REQUIREMENT}"
    );
}

#[test]
fn a_part_is_an_object_one_level_deeper_than_its_container_under_the_same_limits() {
    const REQUIREMENT: &str =
        "A Part Is An Object One Level Deeper Than Its Container, Under The Same Limits";
    let _shared = alongside_others();
    let inner = ContainerWriter::new()
        .inverted(&binary(TWO_BODY))
        .end()
        .finish();
    let nested = ContainerWriter::new()
        .inverted(&binary(ONE_BODY))
        .produced(&inner)
        .end()
        .finish();

    let scanned = scanned_with(&nested, &every_match());
    let one = scanned.finished(scanned.layer_of("Test.One"));
    let two = scanned.finished(scanned.layer_of("Test.Two"));
    assert_eq!(
        (one.depth, one.kind, two.depth),
        (1, Some(ObjectKind::BinaryData), 2),
        "{REQUIREMENT}"
    );

    let shallow = scanned_with(
        &nested,
        &with_limits(&Limits {
            deepest_level: DeepestLevel::new(1).unwrap(),
            ..Limits::default()
        }),
    );
    assert_eq!(shallow.names(), ["Test.One"], "{REQUIREMENT}");
    assert_eq!(shallow.limits(), [Limit::DeepestLevel], "{REQUIREMENT}");

    let container = two_parts_then_own_bytes();
    let two_files = scanned_with(
        &container,
        &with_limits(&Limits {
            most_files: Some(2),
            ..Limits::default()
        }),
    );
    assert_eq!(two_files.names(), ["Test.One", "Test.Own"], "{REQUIREMENT}");
    assert_eq!(two_files.limits(), [Limit::MostFiles], "{REQUIREMENT}");

    let large = vec![0u8; 4096];
    let large_then_small = ContainerWriter::new()
        .inverted(&large)
        .inverted(&binary(TWO_BODY))
        .end()
        .finish();
    let length = ObjectBytes::length(large_then_small.as_slice());
    let small = ObjectBytes::length(binary(TWO_BODY).as_slice());
    let skipped = scanned_with(
        &large_then_small,
        &with_limits(&Limits {
            largest_scan: Some(length.checked_add(small).unwrap()),
            ..Limits::default()
        }),
    );
    assert_eq!(skipped.names(), ["Test.Two"], "{REQUIREMENT}");
    assert_eq!(skipped.limits(), [Limit::LargestScan], "{REQUIREMENT}");
}

#[test]
fn a_damaged_container_keeps_what_its_earlier_parts_found_and_its_own_bytes_are_still_matched() {
    const REQUIREMENT: &str = "A Damaged Container Keeps What Its Earlier Parts Found, And Its Own Bytes Are Still Matched";
    let _shared = alongside_others();
    let damaged = ContainerWriter::new()
        .inverted(&binary(ONE_BODY))
        .raw(b"?")
        .inverted(&binary(TWO_BODY))
        .end()
        .raw(OWN_BODY)
        .finish();

    let scanned = scanned_with(&damaged, &every_match());

    assert_eq!(scanned.names(), ["Test.One", "Test.Own"], "{REQUIREMENT}");
}

#[test]
fn a_normalised_view_is_matched_as_its_kind_uses_a_level_and_is_never_counted() {
    const REQUIREMENT: &str =
        "A Normalised View Is Matched As Its Kind, Uses A Level, And Is Never Counted";
    let _shared = alongside_others();
    let container = ContainerWriter::new()
        .inverted_view(VIEW_BODY)
        .inverted(&binary(ONE_BODY))
        .end()
        .finish();

    let two_files = scanned_with(
        &container,
        &with_limits(&Limits {
            most_files: Some(2),
            ..Limits::default()
        }),
    );
    let no_level = scanned_with(
        &container,
        &with_limits(&Limits {
            deepest_level: DeepestLevel::new(0).unwrap(),
            ..Limits::default()
        }),
    );

    assert_eq!(
        two_files.names(),
        ["Test.View", "Test.One"],
        "{REQUIREMENT}"
    );
    assert_ne!(two_files.layer_of("Test.View"), 0, "{REQUIREMENT}");
    assert!(two_files.limits().is_empty(), "{REQUIREMENT}");
    assert!(no_level.names().is_empty(), "{REQUIREMENT}");
    assert_eq!(no_level.limits(), [Limit::DeepestLevel], "{REQUIREMENT}");
}

#[test]
fn a_container_entry_is_tested_against_container_signatures_before_its_part_is_scanned() {
    const REQUIREMENT: &str =
        "A Container Entry Is Tested Against Container Signatures Before Its Part Is Scanned";
    let _shared = alongside_others();
    let container = ContainerWriter::new()
        .entry(b"member", ENTRY_SIZE)
        .inverted(&binary(ONE_BODY))
        .end()
        .finish();

    let every = scanned_with(&container, &every_match());
    let first = scanned_with(&container, &first_match());

    assert_eq!(every.names(), ["Test.Entry", "Test.One"], "{REQUIREMENT}");
    assert_eq!(every.layer_of("Test.Entry"), 0, "{REQUIREMENT}");
    assert_eq!(first.names(), ["Test.Entry"], "{REQUIREMENT}");
    assert_eq!(
        first.finished.len(),
        1,
        "{REQUIREMENT}: the part is never read"
    );
}

#[test]
fn an_archive_found_inside_another_file_spans_only_the_length_its_header_gives() {
    const REQUIREMENT: &str =
        "An Archive Found Inside Another File Spans Only The Length Its Header Gives";
    let _shared = alongside_others();
    let first_archive = ContainerWriter::new()
        .end()
        .raw(b"padding TOYC\x40\x00\x00\x00 inside the first archive")
        .finish();
    let second_archive = ContainerWriter::new()
        .end()
        .raw(b"the second archive")
        .finish();
    let mut host = binary(b"host");
    host.resize(100, b' ');
    host.extend_from_slice(&first_archive);
    host.extend_from_slice(b" between the archives ");
    host.extend_from_slice(&second_archive);
    host.extend_from_slice(b" then TOYC\x02\x00\x00\x00 fails its header check");

    let scanned = scanned_with(&host, &every_match());

    let children: Vec<(u64, Option<ObjectKind>)> = scanned
        .finished
        .iter()
        .filter(|object| object.parent == Some(0))
        .map(|object| (object.length, object.kind))
        .collect();
    let first_length = ObjectBytes::length(first_archive.as_slice());
    let second_length = ObjectBytes::length(second_archive.as_slice());
    assert_eq!(
        children,
        [
            (first_length, Some(TEST_CONTAINER)),
            (second_length, Some(TEST_CONTAINER)),
        ],
        "{REQUIREMENT}"
    );
    assert!(first_length > HEADER_LENGTH, "{REQUIREMENT}");
}

fn nested_repeating(innermost_unit: &[u8], levels: u32) -> Vec<u8> {
    let mut unit = innermost_unit.to_vec();
    for _ in 0..levels {
        let times = u32::try_from(
            DECODED_PART_BYTES
                .checked_div(ObjectBytes::length(unit.as_slice()))
                .unwrap(),
        )
        .unwrap();
        unit = ContainerWriter::new().repeated(&unit, times).end().finish();
    }
    unit
}

#[test]
fn scanning_a_container_holds_at_most_32_mib_of_memory_however_large_its_parts_decode_to() {
    const REQUIREMENT: &str =
        "Scanning A Container Holds At Most 32 MiB Of Memory, However Large Its Parts Decode To";
    let _alone = alone();
    let image = image();
    let mut innermost = vec![b'.'; 4096];
    innermost.splice(100..100, INNERMOST_BODY.iter().copied());
    let container = nested_repeating(&innermost, 3);
    let settings = every_match();

    let held_before = u64::try_from(ALLOCATOR.allocated()).unwrap();
    let scanned = scanned_in(&image, &container, &settings);
    let peak = u64::try_from(ALLOCATOR.max_allocated()).unwrap();
    let held_for_the_scan = peak.saturating_sub(held_before);

    println!("{REQUIREMENT}: peak heap bytes held for the scan: {held_for_the_scan}");
    let decoded: Vec<u32> = scanned
        .finished
        .iter()
        .filter(|object| object.length >= DECODED_PART_BYTES.checked_sub(64 * 1024).unwrap())
        .map(|object| object.depth)
        .collect();
    assert_eq!(decoded.len(), 3, "{REQUIREMENT}: {:?}", scanned.finished);
    assert!(scanned.names().contains(&"Test.Innermost"), "{REQUIREMENT}");
    assert!(
        held_for_the_scan <= MEMORY_BOUND_BYTES,
        "{REQUIREMENT}: {held_for_the_scan} bytes"
    );
}

#[test]
fn a_containers_facts_are_reported_with_the_object_they_describe_only_when_asked_for() {
    const REQUIREMENT: &str =
        "A Container's Facts Are Reported With The Object They Describe, Only When Asked For";
    let _shared = alongside_others();
    let inner = ContainerWriter::new().fact(1).end().finish();
    let builder = ContainerWriter::new().fact(0).inverted(&inner);
    let damaged_at = builder.length();
    let container = builder.raw(b"?").finish();

    let gathered = scanned_with(
        &container,
        &ScanSettings {
            facts: Facts::Gathered,
            ..every_match()
        },
    );
    let not_gathered = scanned_with(&container, &every_match());

    let inner_layer = gathered
        .finished
        .iter()
        .find(|object| object.parent == Some(0))
        .unwrap()
        .id;
    let encrypted = Fact::Encrypted {
        content: EncryptedContent::Archive,
        decryptable: false,
    };
    let facts: Vec<(u64, Fact)> = gathered
        .report
        .facts
        .iter()
        .map(|ObjectFact { layer, fact }| (layer.0, *fact))
        .collect();
    assert_eq!(
        facts,
        [
            (0, Fact::Macros(MacroLanguage::VisualBasic)),
            (inner_layer, encrypted),
            (0, Fact::BrokenStructure { at: damaged_at }),
        ],
        "{REQUIREMENT}"
    );
    assert!(not_gathered.report.facts.is_empty(), "{REQUIREMENT}");
}

fn sha256(bytes: &[u8]) -> Option<[u8; 32]> {
    ObjectDigests::of(
        bytes,
        DigestNeed {
            sha256: true,
            ..DigestNeed::default()
        },
    )
    .sha256
}

fn image_trusting_lengths_of(objects: &[&[u8]]) -> Vec<u8> {
    let mut builder: ImageBuilder = test_container_image_builder().unwrap();
    add_body(&mut builder, "Test.One", ONE_BODY).unwrap();
    for object in objects {
        let unlike_it = vec![b'u'; object.len()];
        builder
            .add_hash_signature(&HashSignature {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                size: HashedSize::Exactly(u32::try_from(unlike_it.len()).unwrap()),
                digest: Digest::Sha256(sha256(&unlike_it).unwrap()),
                name: "Test.Trusted",
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

struct FailingFromTheStartAfter<'b> {
    bytes: &'b [u8],
    reads_from_the_start_allowed: Option<usize>,
    reads_from_the_start: std::cell::Cell<usize>,
}

impl ObjectBytes for FailingFromTheStartAfter<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.bytes)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if offset == 0 {
            let reads = self.reads_from_the_start.get().saturating_add(1);
            self.reads_from_the_start.set(reads);
            if self
                .reads_from_the_start_allowed
                .is_some_and(|allowed| reads > allowed)
            {
                return Err(InputError::BeyondTheEnd {
                    offset,
                    wanted: u64::try_from(into.len()).unwrap(),
                    length: 0,
                });
            }
        }
        self.bytes.read_at(offset, into)
    }
}

fn trust_tested(seen: &[debar_scan::Sighting]) -> Vec<(u64, Option<u64>, Option<[u8; 32]>)> {
    seen.iter()
        .filter_map(|sighting| match sighting.sight {
            Sight::TrustTested(digests) => Some((
                sighting.object.0,
                sighting.parent.map(|parent| parent.0),
                digests.sha256,
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn the_trust_digests_tested_for_an_object_are_recorded_with_that_object_even_when_the_scan_then_ends()
 {
    const REQUIREMENT: &str = "The Trust Digests Tested For An Object Are Recorded With That Object, Even When The Scan Then Ends";
    let _shared = alongside_others();
    let container = ContainerWriter::new().inverted(ONE_BODY).finish();
    let image = image_trusting_lengths_of(&[ONE_BODY, &container]);
    let image = Image::open(&image).unwrap();
    let scanned = |object: &dyn ObjectBytes| {
        matched_content(|observer| {
            scan_with_modules(
                &image,
                object,
                &first_match(),
                FormatModules::new(MODULES),
                observer,
            )
        })
    };

    let seen = scanned(&Held(&container));
    let unobserved = scan_with_modules(
        &image,
        &Held(&container),
        &first_match(),
        FormatModules::new(MODULES),
        &mut Objects::default(),
    );
    let part = seen
        .seen
        .iter()
        .find(|sighting| matches!(sighting.sight, Sight::Alert { .. }))
        .unwrap()
        .object
        .0;
    assert_eq!(
        trust_tested(&seen.seen),
        [
            (part, Some(0), sha256(ONE_BODY)),
            (0, None, sha256(&container)),
        ],
        "{REQUIREMENT}: the part's alert ended the scan, and both are recorded on their own objects"
    );
    assert_eq!(seen.verdict, Verdict::StrongIndicator, "{REQUIREMENT}");
    assert_eq!(seen.verdict, unobserved.verdict, "{REQUIREMENT}");
    assert_eq!(
        seen.reported,
        unobserved
            .reported
            .iter()
            .map(|found| found.name.clone())
            .collect::<Vec<_>>(),
        "{REQUIREMENT}"
    );

    let counting = FailingFromTheStartAfter {
        bytes: &container,
        reads_from_the_start_allowed: None,
        reads_from_the_start: std::cell::Cell::new(0),
    };
    let image_trusting_the_part_alone = image_trusting_lengths_of(&[ONE_BODY]);
    let image_trusting_the_part_alone = Image::open(&image_trusting_the_part_alone).unwrap();
    scan_with_modules(
        &image_trusting_the_part_alone,
        &counting,
        &first_match(),
        FormatModules::new(MODULES),
        &mut Objects::default(),
    );
    let failing = FailingFromTheStartAfter {
        bytes: &container,
        reads_from_the_start_allowed: Some(counting.reads_from_the_start.get()),
        reads_from_the_start: std::cell::Cell::new(0),
    };
    let seen = scanned(&failing);
    assert!(
        matches!(seen.ending, ScanEnding::Incomplete(_)),
        "{REQUIREMENT}: {:?}",
        seen.ending
    );
    assert_eq!(
        trust_tested(&seen.seen),
        [(part, Some(0), sha256(ONE_BODY))],
        "{REQUIREMENT}: the part's digest stays when reading its container for the trust check fails"
    );
}

#[test]
fn only_the_digests_the_trust_tables_look_up_are_recorded_as_tested_for_trust() {
    const REQUIREMENT: &str = "The Trust Digests Tested For An Object Are Recorded With That Object, Even When The Scan Then Ends";
    let _shared = alongside_others();
    let detected = b"DETECTEDBYITSMD5".as_slice();
    let unlike_it = vec![b'u'; detected.len()];
    let size = HashedSize::Exactly(u32::try_from(detected.len()).unwrap());
    let md5 = ObjectDigests::of(
        detected,
        DigestNeed {
            md5: true,
            ..DigestNeed::default()
        },
    )
    .md5
    .unwrap();
    let mut builder: ImageBuilder = test_container_image_builder().unwrap();
    for (purpose, digest, name) in [
        (
            HashPurpose::WholeObjectDetection,
            Digest::Md5(md5),
            "Test.DetectedByItsMd5",
        ),
        (
            HashPurpose::WholeObjectTrust,
            Digest::Sha256(sha256(&unlike_it).unwrap()),
            "Test.Trusted",
        ),
    ] {
        builder
            .add_hash_signature(&HashSignature {
                purpose,
                category: Category::Malware,
                size,
                digest,
                name,
                indicator: Indicator::Strong,
            })
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();

    let seen = matched_content(|observer| {
        scan_with_modules(
            &image,
            &Held(detected),
            &first_match(),
            FormatModules::new(MODULES),
            observer,
        )
    });

    assert_eq!(seen.verdict, Verdict::StrongIndicator, "{REQUIREMENT}");
    let tested: Vec<ObjectDigests> = seen
        .seen
        .iter()
        .filter_map(|sighting| match sighting.sight {
            Sight::TrustTested(digests) => Some(digests),
            _ => None,
        })
        .collect();
    assert_eq!(
        tested,
        [ObjectDigests {
            md5: None,
            sha1: None,
            sha256: sha256(detected),
        }],
        "{REQUIREMENT}: the MD5 was computed only for detection"
    );
}

const STRONG_ON_EVERY_ENTRY: &str = "Test.EveryEntry.Strong";
const UNWANTED_ON_EVERY_ENTRY: &str = "Test.EveryEntry.Unwanted";
const FEW_ENTRY_RUNS: u64 = 1;
const MANY_ENTRY_RUNS: u64 = 64;
const HEAP_ALLOWED_BEYOND_THE_FEW: usize = 256 * 1024;
const LARGER_BLOCK_FREED_FIRST: usize = 64 * 1024 * 1024;
const GROWTH_PAST_THE_ALLOWANCE: usize = 2 * HEAP_ALLOWED_BEYOND_THE_FEW;

fn image_matching_every_entry() -> Vec<u8> {
    let mut builder = test_container_image_builder().unwrap();
    for (name, indicator) in [
        (STRONG_ON_EVERY_ENTRY, Indicator::Strong),
        (UNWANTED_ON_EVERY_ENTRY, Indicator::PotentiallyUnwanted),
    ] {
        builder
            .add_container_signature(&ContainerSignature {
                name,
                indicator,
                container: KindCondition::Kind(TEST_CONTAINER),
                container_size: SizeCondition::Any,
                entry_name: None,
                compressed_size: SizeCondition::Exactly(0),
                real_size: SizeCondition::Any,
                encrypted: None,
                position: SizeCondition::Any,
                stated_check: None,
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

fn peak_heap_of<T>(work: impl FnOnce() -> T) -> (T, usize) {
    let up_to_the_peak_so_far = std::hint::black_box(Vec::<u8>::with_capacity(
        ALLOCATOR
            .max_allocated()
            .saturating_sub(ALLOCATOR.allocated()),
    ));
    let held_at_the_start = ALLOCATOR.allocated();
    let done = work();
    let peak = ALLOCATOR.max_allocated().saturating_sub(held_at_the_start);
    drop(up_to_the_peak_so_far);
    (done, peak)
}

fn container_of_entry_runs(runs: u64) -> Vec<u8> {
    (0..runs)
        .fold(ContainerWriter::new(), |writer, _| {
            writer.many_entries(MOST_ENTRIES_AT_ONCE)
        })
        .end()
        .finish()
}

#[test]
fn a_container_holds_each_detection_once_between_passes_over_its_bytes_however_many_of_its_entries_match()
 {
    const REQUIREMENT: &str = "A Container Holds Each Detection Once Between Passes Over Its Bytes, However Many Of Its Entries Match";
    let _alone = alone();
    let image = image_matching_every_entry();
    drop(std::hint::black_box(Vec::<u8>::with_capacity(
        LARGER_BLOCK_FREED_FIRST,
    )));
    let few = container_of_entry_runs(FEW_ENTRY_RUNS);
    let many = container_of_entry_runs(MANY_ENTRY_RUNS);
    let mut settings = every_match();
    settings.limits.most_uncounted_module_outputs = u64::MAX;

    let (growth, peak_for_growth) =
        peak_heap_of(|| std::hint::black_box(Vec::<u8>::with_capacity(GROWTH_PAST_THE_ALLOWANCE)));
    drop(growth);
    assert!(
        peak_for_growth >= GROWTH_PAST_THE_ALLOWANCE,
        "{REQUIREMENT}: {peak_for_growth} bytes measured for {GROWTH_PAST_THE_ALLOWANCE} allocated after a larger block was freed"
    );

    let (few_scanned, peak_for_few) = peak_heap_of(|| scanned_in(&image, &few, &settings));
    let (many_scanned, peak_for_many) = peak_heap_of(|| scanned_in(&image, &many, &settings));

    println!(
        "{REQUIREMENT}: peak heap bytes {peak_for_few} for few entries, {peak_for_many} for many"
    );
    for scanned in [&few_scanned, &many_scanned] {
        assert!(
            matches!(scanned.report.completion, Completion::Complete),
            "{REQUIREMENT}: {:?}",
            scanned.report.completion
        );
        assert_eq!(
            scanned.names().into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([STRONG_ON_EVERY_ENTRY, UNWANTED_ON_EVERY_ENTRY]),
            "{REQUIREMENT}"
        );
        assert_eq!(scanned.report.reported.len(), 2, "{REQUIREMENT}");
    }
    assert!(
        peak_for_many <= peak_for_few.saturating_add(HEAP_ALLOWED_BEYOND_THE_FEW),
        "{REQUIREMENT}: peak heap {peak_for_many} bytes for {} entries against {peak_for_few} for {}",
        MANY_ENTRY_RUNS.saturating_mul(MOST_ENTRIES_AT_ONCE),
        FEW_ENTRY_RUNS.saturating_mul(MOST_ENTRIES_AT_ONCE),
    );
}
