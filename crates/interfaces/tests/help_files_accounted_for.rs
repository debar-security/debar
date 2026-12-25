#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/help_file.rs"]
#[allow(dead_code)]
mod help_file;
#[path = "../../../acceptance/src/lzx_compression.rs"]
#[allow(dead_code)]
mod lzx_compression;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/src/repeated_strings.rs"]
#[allow(dead_code)]
mod repeated_strings;

use std::ops::Range;

use debar_formats::{
    AccountsForItself, FormatModule, HELP_FILES, ModuleContext, ModuleError, ModuleOutput, Object,
    PartSource, Stage,
};
use debar_image::{
    ByteSet, FoundBy, Image, ImageBuilder, KindDescription, MagicTable, ObjectKind, OwnBytes,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    FinishedObject, FormatModules, NotScannedCause, NotScannedRecords, ObjectObserver, ScanReport,
    ScanSettings, ScanTime, Verdict, scan_with_modules,
};
use help_file::{CONTENT, CONTROL_DATA, HelpFile, RESET_TABLE, SECTION_LENGTH, Written};
use lzx_compression::{FRAME_BYTES, LzxBlocks, LzxSettings};

const DIRECTORY_PLACE_AT: usize = 72;
const CHUNK_COUNT_AT: usize = 44;
const DIRECTORY_AT: usize = 120;
const DIRECTORY_HEADER_BYTES: usize = 84;
const CHUNK_BYTES_AT: usize = 16;
const LAST_LISTING_CHUNK_AT: usize = 36;
const INTERVAL_BYTES: usize = 2 * FRAME_BYTES;
const SECOND_IDENTIFIER_AT: usize = 40;
const LENGTH_OF_THE_FILE_AT: usize = 56;
const FIRST_LISTING_CHUNK_AT: usize = 32;
const ENOUGH_TO_KNOW_A_STRETCH_BY: usize = 32;
const ENOUGH_TO_DECODE_THE_SECTION_A_FEW_TIMES: ScanTime = ScanTime::from_milliseconds(500);
const LESS_THAN_THE_SMALLEST_WINDOW: u64 = 32 * 1024 - 1;

struct Forgetting {
    the_parts: Vec<usize>,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    left_out: Vec<usize>,
    part: usize,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        HELP_FILES.kinds()
    }

    fn stage(&self) -> Stage {
        HELP_FILES.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        HELP_FILES.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: HELP_FILES.open(object, context)?,
            left_out: self.the_parts.clone(),
            part: 0,
        }))
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            if !output.as_ref().is_some_and(ModuleOutput::hands_a_part_on) {
                return Ok(output);
            }
            let part = self.part;
            self.part += 1;
            if !self.left_out.contains(&part) {
                return Ok(output);
            }
        }
    }
}

#[derive(Default)]
struct PartsScanned(Vec<(FoundBy, Vec<u8>)>);

impl ObjectObserver for PartsScanned {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        if object.depth == 1 {
            let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
            object.bytes.read_again_at(0, &mut bytes).unwrap();
            self.0.push((object.found_by, bytes));
        }
    }
}

impl PartsScanned {
    fn found_by(&self, found_by: FoundBy) -> Vec<&[u8]> {
        self.0
            .iter()
            .filter(|(by, _)| *by == found_by)
            .map(|(_, bytes)| bytes.as_slice())
            .collect()
    }

    fn that_read_what_a_part_read(&self, part: usize) -> Vec<usize> {
        let (_, bytes) = &self.0[part];
        (0..self.0.len())
            .filter(|other| {
                let (_, others) = &self.0[*other];
                others.starts_with(bytes) || others.ends_with(bytes)
            })
            .collect()
    }

    fn reads_a_gap_again(&self, part: usize) -> bool {
        (0..self.0.len()).any(|gap| {
            gap != part
                && self.0[gap].0 == FoundBy::DebarAlone
                && (self.that_read_what_a_part_read(gap).contains(&part)
                    || self.holds_the_start_or_the_end_of(gap, part))
        })
    }

    fn holds_the_start_or_the_end_of(&self, gap: usize, part: usize) -> bool {
        let (gap, part) = (&self.0[gap].1, &self.0[part].1);
        let start = &gap[..gap.len().min(ENOUGH_TO_KNOW_A_STRETCH_BY)];
        gap.ends_with(part)
            || start.len() == ENOUGH_TO_KNOW_A_STRETCH_BY
                && part.windows(start.len()).any(|window| window == start)
    }

    fn hold(&self, content: &[u8]) -> bool {
        self.0
            .iter()
            .any(|(_, bytes)| bytes.windows(content.len()).any(|window| window == content))
    }
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"ITSF", ObjectKind::MicrosoftHelp);
    for kind in [
        ObjectKind::MicrosoftHelp,
        ObjectKind::Text,
        ObjectKind::Script,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: "kind".to_owned(),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    builder.finish().unwrap()
}

fn scanned_with(
    settings: &ScanSettings<'_>,
    the_parts: Vec<usize>,
    file: &[u8],
) -> (ScanReport, PartsScanned) {
    let image = image();
    let image = Image::open(&image).unwrap();
    let mut parts = PartsScanned::default();
    let report = scan_with_modules(
        &image,
        &file,
        settings,
        FormatModules::new(&[&Forgetting { the_parts }]),
        &mut parts,
    );
    (report, parts)
}

fn scanned(the_parts: Vec<usize>, file: &[u8]) -> (ScanReport, PartsScanned) {
    let settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    scanned_with(&settings, the_parts, file)
}

fn named(report: &ScanReport) -> Vec<String> {
    let mut named: Vec<String> = report
        .not_scanned
        .iter()
        .map(|left| format!("{:?}", left.what))
        .chain(
            report
                .limits
                .iter()
                .map(|event| format!("{:?}", event.limit)),
        )
        .collect();
    named.dedup();
    named
}

fn text(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(length)
        .collect()
}

fn settings_of_each_kind() -> [LzxSettings; 4] {
    [
        (15, LzxBlocks::Verbatim, None),
        (17, LzxBlocks::Aligned, None),
        (16, LzxBlocks::Uncompressed, None),
        (21, LzxBlocks::Verbatim, Some(12_000_000)),
    ]
    .map(|(window_bits, blocks, translation_size)| LzxSettings {
        window_bits,
        blocks,
        translation_size,
    })
}

fn an_ordinary_help_file() -> HelpFile {
    HelpFile::of(&[
        ("/first.htm", &text("the first page", 900)),
        ("/second.htm", &text("the second page", 150_000)),
        ("/third.htm", &text("the third page", 70)),
        ("/fourth.htm", &text("the fourth page", 40_000)),
    ])
    .with_stored("/#SYSTEM", &text("the system file", 300))
}

fn bytes_of(help: &HelpFile) -> Vec<u8> {
    help.written().unwrap().bytes
}

fn changed(written: &Written, file: &str, at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut changed = written.bytes.clone();
    let start = written.system_files[file].start + at;
    changed[start..start + bytes.len()].copy_from_slice(bytes);
    changed
}

#[test]
fn an_ordinary_help_file_names_nothing_however_its_section_is_compressed() {
    for settings in settings_of_each_kind() {
        let help = an_ordinary_help_file().compressed_by(settings);
        let (report, parts) = scanned(Vec::new(), &bytes_of(&help));
        assert_eq!(named(&report), Vec::<String>::new(), "{settings:?}");
        assert_eq!(report.verdict, Verdict::NothingFound);
        assert_eq!(
            parts.found_by(FoundBy::TheReference),
            [
                &text("the system file", 300)[..],
                &text("the first page", 900),
                &text("the fourth page", 40_000),
                &text("the second page", 150_000),
                &text("the third page", 70),
            ],
            "{settings:?}"
        );
    }
}

#[test]
fn a_page_of_an_interval_decoded_as_far_as_an_earlier_page_is_read_whole() {
    let section = text("a section of long intervals", 24 * FRAME_BYTES);
    let pages: Vec<Range<usize>> = (0..23)
        .map(|frame| (frame + 1) * FRAME_BYTES - 40 - frame)
        .map(|start| start..start + 40 + FRAME_BYTES / 2)
        .collect();
    for settings in settings_of_each_kind()
        .into_iter()
        .filter(|settings| settings.translation_size.is_none())
    {
        for largest_decoder_history in [
            ScanSettings::default().limits.largest_decoder_history,
            LESS_THAN_THE_SMALLEST_WINDOW,
        ] {
            let mut help = HelpFile {
                interval_frames: 8,
                ..HelpFile::default()
            }
            .with_unlisted_compressed(&section)
            .compressed_by(settings);
            for page in &pages {
                help = help.with_entry(&format!("/{:07}", page.start), 1, page.start, page.len());
            }
            let mut scan_settings = ScanSettings {
                not_scanned: NotScannedRecords::Kept,
                ..ScanSettings::default()
            };
            scan_settings.limits.largest_decoder_history = largest_decoder_history;
            let (report, parts) = scanned_with(&scan_settings, Vec::new(), &bytes_of(&help));
            let read = parts.found_by(FoundBy::TheReference);
            assert_eq!(named(&report), Vec::<String>::new(), "{settings:?}");
            assert_eq!(read.len(), pages.len());
            for (page, read) in pages.iter().zip(read) {
                assert!(
                    read == &section[page.clone()],
                    "{page:?} with {largest_decoder_history} bytes of history"
                );
            }
        }
    }
}

fn with_calls(length: usize) -> Vec<u8> {
    let mut contents = text("a program", length);
    for (call, at) in (100..length - 5).step_by(307).enumerate() {
        let target = match call % 3 {
            0 => i32::try_from(call).unwrap(),
            1 => -i32::try_from(at / 2).unwrap(),
            _ => i32::try_from(length).unwrap() * 100,
        };
        contents[at] = 0xe8;
        contents[at + 1..at + 5].copy_from_slice(&target.to_le_bytes());
    }
    contents
}

#[test]
fn pages_of_several_intervals_in_turn_are_read_as_in_the_order_they_lie_in() {
    let section = with_calls(24 * FRAME_BYTES);
    let places: Vec<usize> = (0..8)
        .flat_map(|frame| (0..3).map(move |interval| interval * 8 + frame))
        .map(|frame| frame * FRAME_BYTES + 700 + frame)
        .collect();
    let settings_that_move_calls = settings_of_each_kind().map(|settings| LzxSettings {
        translation_size: Some(12_000_000),
        ..settings
    });
    for settings in settings_of_each_kind()
        .into_iter()
        .chain(settings_that_move_calls)
    {
        let read = |places: &[usize], largest_decoder_history: Option<u64>| {
            let mut help = HelpFile {
                interval_frames: 8,
                ..HelpFile::default()
            }
            .with_unlisted_compressed(&section)
            .compressed_by(settings);
            for (page, place) in places.iter().enumerate() {
                help = help
                    .with_entry(&format!("/{page:03}"), 1, *place, 20_000)
                    .with_entry(
                        &format!("/{page:03}-drops-the-decoder"),
                        1,
                        section.len(),
                        5,
                    );
            }
            let mut scan_settings = ScanSettings::default();
            if let Some(largest) = largest_decoder_history {
                scan_settings.limits.largest_decoder_history = largest;
            }
            let (_, parts) = scanned_with(&scan_settings, Vec::new(), &bytes_of(&help));
            let mut read: Vec<(usize, Vec<u8>)> = places
                .iter()
                .copied()
                .zip(
                    parts
                        .found_by(FoundBy::TheReference)
                        .into_iter()
                        .map(<[u8]>::to_vec),
                )
                .collect();
            read.sort();
            read
        };
        let mut as_they_lie = places.clone();
        as_they_lie.sort_unstable();
        let expected = read(&as_they_lie, None);
        assert_eq!(expected.len(), places.len());
        for largest_decoder_history in [None, Some(LESS_THAN_THE_SMALLEST_WINDOW)] {
            assert!(
                read(&places, largest_decoder_history) == expected,
                "{settings:?} with {largest_decoder_history:?} bytes of history"
            );
        }
    }
}

#[test]
fn pages_in_turn_whose_decoders_have_no_place_kept_are_named_once_the_scan_time_is_spent() {
    let frames = 32;
    let section = with_calls(2 * frames * FRAME_BYTES);
    let report_of = |translation_size: i32| {
        let mut help = HelpFile {
            interval_frames: frames,
            ..HelpFile::default()
        }
        .with_unlisted_compressed(&section)
        .compressed_by(LzxSettings {
            window_bits: 16,
            blocks: LzxBlocks::Verbatim,
            translation_size: Some(u32::from_ne_bytes(translation_size.to_ne_bytes())),
        });
        for page in 0..2 * frames {
            let frame = page % 2 * frames + page / 2;
            help = help
                .with_entry(&format!("/{page:03}"), 1, frame * FRAME_BYTES, FRAME_BYTES)
                .with_entry(
                    &format!("/{page:03}-drops-the-decoder"),
                    1,
                    section.len(),
                    5,
                );
        }
        let mut settings = ScanSettings {
            not_scanned: NotScannedRecords::Kept,
            ..ScanSettings::default()
        };
        settings.limits.longest_scan = Some(ENOUGH_TO_DECODE_THE_SECTION_A_FEW_TIMES);
        scanned_with(&settings, Vec::new(), &bytes_of(&help)).0
    };
    let with_places = report_of(12_000_000);
    assert!(!named(&with_places).contains(&"ScanTime".to_owned()));
    let without = report_of(-65_536);
    assert_eq!(without.verdict, Verdict::NotWhollyScanned);
    assert!(named(&without).contains(&"ScanTime".to_owned()));
}

#[test]
fn content_that_waits_is_held_to_the_extra_size_with_the_places_it_is_joined_from() {
    let frames = 64;
    let mut help = HelpFile {
        interval_frames: frames,
        ..HelpFile::default()
    }
    .with_unlisted_compressed(&text("one long interval", frames * FRAME_BYTES));
    for frame in 0..frames {
        help = help.with_entry(&format!("/{frame:03}"), 1, frame * FRAME_BYTES + 9, 90);
    }
    for entry in 0..200 {
        help = help.with_entry(
            &format!("::{entry:03}"),
            1,
            entry,
            frames * FRAME_BYTES - entry,
        );
    }
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.extra_content.most_bytes_held = 100_000;
    let (report, parts) = scanned_with(&settings, Vec::new(), &bytes_of(&help));
    assert_eq!(parts.found_by(FoundBy::TheReference).len(), frames);
    assert!(named(&report).contains(&"ExtraSize".to_owned()));
    assert!((90_000..=100_000).contains(&report.most_extra_bytes_held));
}

#[test]
fn a_file_of_a_help_file_a_module_forgets_is_named_whichever_it_is() {
    for settings in settings_of_each_kind() {
        let help = an_ordinary_help_file()
            .with_unlisted_compressed(&text("a page no entry lists", 5_000))
            .with_unlisted_stored(&text("bytes no entry lists", 500))
            .compressed_by(settings);
        let file = bytes_of(&help);
        let (whole, parts) = scanned(Vec::new(), &file);
        assert_eq!(named(&whole), Vec::<String>::new());
        for the_part in 0..parts.0.len() {
            if parts.reads_a_gap_again(the_part) {
                continue;
            }
            let (report, _) = scanned(parts.that_read_what_a_part_read(the_part), &file);
            assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{the_part}");
            assert!(
                report
                    .not_scanned
                    .iter()
                    .all(|left| left.cause == NotScannedCause::NotAccountedFor)
                    && !report.not_scanned.is_empty(),
                "{the_part}: {:?}",
                report.not_scanned
            );
        }
    }
}

#[test]
fn content_no_entry_lists_is_scanned_wherever_it_lies() {
    let hidden = text("content the listing leaves out", 700);
    let mut after_the_data = an_ordinary_help_file();
    after_the_data.after_the_compressed_data = hidden.clone();
    let mut after_the_file = an_ordinary_help_file();
    after_the_file.after_the_file = hidden.clone();
    let mut after_half_an_interval = HelpFile::of(&[("/page.htm", &text("a page", 900))]);
    after_half_an_interval.after_the_compressed_data = hidden.clone();
    let mut in_the_directory = an_ordinary_help_file();
    in_the_directory.in_the_unused_space_of_each_chunk = hidden.clone();
    let ordinary = an_ordinary_help_file();
    let system_file_of_its_own = ordinary.clone().with_stored("::Another", &hidden);
    let one_byte_named = ordinary.clone().with_stored("x", &hidden);
    let a_name_of_a_zero = ordinary.clone().with_stored("/\0hidden", &hidden);
    let between_pages = HelpFile::of(&[("/before.htm", &text("before", 900))])
        .with_unlisted_compressed(&hidden)
        .with_compressed("/later.htm", &text("later", 100_000));
    for (place, help) in [
        ("after the last page", {
            ordinary.clone().with_unlisted_compressed(&hidden)
        }),
        ("an interval of its own", {
            ordinary
                .clone()
                .with_unlisted_compressed(&vec![0; INTERVAL_BYTES])
                .with_unlisted_compressed(&hidden)
        }),
        ("between two pages", between_pages),
        ("stored", ordinary.clone().with_unlisted_stored(&hidden)),
        ("after the compressed data", after_the_data),
        ("after half an interval", after_half_an_interval),
        ("after the file", after_the_file),
        ("the unused space of the directory", in_the_directory),
        ("a system file", system_file_of_its_own),
        ("a name of one byte", one_byte_named),
        ("a name holding a zero", a_name_of_a_zero),
    ] {
        let (report, parts) = scanned(Vec::new(), &bytes_of(&help));
        assert_eq!(named(&report), Vec::<String>::new(), "{place}");
        assert!(parts.hold(&hidden), "{place}");
    }
}

fn that_bears_the_first_identifier_twice(mut file: Vec<u8>) -> Vec<u8> {
    let first = SECOND_IDENTIFIER_AT - 16;
    file.copy_within(first..SECOND_IDENTIFIER_AT, SECOND_IDENTIFIER_AT);
    file
}

#[test]
fn a_help_file_of_free_pascal_is_scanned_though_the_reference_does_not_open_it() {
    for settings in settings_of_each_kind() {
        let hidden = text("a page no entry lists", 5_000);
        let mut help = an_ordinary_help_file()
            .with_unlisted_compressed(&hidden)
            .compressed_by(settings);
        help.chunk_bytes = 200;
        let file = that_bears_the_first_identifier_twice(bytes_of(&help));
        let mut its_listing_starts_after_its_first_chunk = file.clone();
        let first_listed = DIRECTORY_AT + FIRST_LISTING_CHUNK_AT;
        its_listing_starts_after_its_first_chunk[first_listed..first_listed + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        for file in [file, its_listing_starts_after_its_first_chunk] {
            let (whole, parts) = scanned(Vec::new(), &file);
            assert_eq!(named(&whole), Vec::<String>::new(), "{settings:?}");
            assert_eq!(parts.found_by(FoundBy::TheReference), Vec::<&[u8]>::new());
            assert!(parts.hold(&hidden));
            let by_debar_alone = parts.found_by(FoundBy::DebarAlone);
            for page in [
                &text("the system file", 300),
                &text("the first page", 900),
                &text("the fourth page", 40_000),
                &text("the second page", 150_000),
                &text("the third page", 70),
            ] {
                assert!(by_debar_alone.contains(&page.as_slice()), "{settings:?}");
            }
            for the_part in 0..parts.0.len() {
                if parts.reads_a_gap_again(the_part) {
                    continue;
                }
                let (report, _) = scanned(parts.that_read_what_a_part_read(the_part), &file);
                assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{the_part}");
            }
        }
    }
}

#[test]
fn damage_to_a_help_file_the_reference_does_not_open_is_named() {
    let written = an_ordinary_help_file().written().unwrap();
    let mut file = written.bytes.clone();
    file[written.frames_at[0] + 40..written.frames_at[2]].fill(0xff);
    let (report, parts) = scanned(Vec::new(), &that_bears_the_first_identifier_twice(file));
    assert_eq!(named(&report), ["DamagedStructure"]);
    assert!(parts.hold(&text("the third page", 70)));
}

#[test]
fn a_header_whose_length_of_the_file_lies_in_unlisted_content_leaves_none_of_it_out() {
    let hidden = text("content the listing leaves out", 3_000);
    let help = an_ordinary_help_file().with_unlisted_stored(&hidden);
    let mut file = bytes_of(&help);
    let hidden_at = file
        .windows(hidden.len())
        .position(|window| window == hidden)
        .unwrap();
    let length_at = hidden_at + 1_000;
    file[LENGTH_OF_THE_FILE_AT..LENGTH_OF_THE_FILE_AT + 8]
        .copy_from_slice(&u64::try_from(length_at).unwrap().to_le_bytes());
    file[length_at + 8..length_at + 16].copy_from_slice(&(1u64 << 40).to_le_bytes());
    let as_it_lies = file[hidden_at..hidden_at + hidden.len()].to_vec();
    let (report, parts) = scanned(Vec::new(), &file);
    assert_eq!(named(&report), Vec::<String>::new());
    assert!(parts.hold(&as_it_lies));
}

#[test]
fn a_section_longer_than_its_table_lists_is_named_whichever_length_says_so() {
    let help = an_ordinary_help_file();
    let mut lists_nothing = with_a_table_of(&help, 0, 0, 0);
    let mut at = lists_nothing
        .windows(CONTENT.len())
        .position(|window| window == CONTENT.as_bytes())
        .unwrap()
        + CONTENT.len();
    for _ in 0..2 {
        while lists_nothing[at] >= 0x80 {
            at += 1;
        }
        at += 1;
    }
    while lists_nothing[at] >= 0x80 {
        lists_nothing[at] = 0x80;
        at += 1;
    }
    lists_nothing[at] = 0;
    let (report, parts) = scanned(Vec::new(), &lists_nothing);
    assert!(named(&report).contains(&"DamagedStructure".to_owned()));
    assert!(parts.hold(&text("the second page", 150_000)));
    let ends_after_its_first_interval = with_a_table_of(&help, 2, INTERVAL_BYTES, 0);
    let (report, _) = scanned(Vec::new(), &ends_after_its_first_interval);
    assert!(named(&report).contains(&"DamagedStructure".to_owned()));
}

fn with_a_directory_after_the_file(help: &HelpFile, chunks_more: u32, after: &[u8]) -> Vec<u8> {
    let mut bytes = bytes_of(help);
    let directory_at = usize::try_from(u64_at(&bytes, DIRECTORY_PLACE_AT)).unwrap();
    let directory_bytes = usize::try_from(u64_at(&bytes, DIRECTORY_PLACE_AT + 8)).unwrap();
    let directory = bytes[directory_at..directory_at + directory_bytes].to_vec();
    let moved_to = bytes.len();
    bytes[directory_at..directory_at + directory_bytes].fill(0);
    bytes[DIRECTORY_PLACE_AT..DIRECTORY_PLACE_AT + 8]
        .copy_from_slice(&u64::try_from(moved_to).unwrap().to_le_bytes());
    bytes.extend_from_slice(&directory);
    let counted_at = moved_to + CHUNK_COUNT_AT;
    let mut count = [0; 4];
    count.copy_from_slice(&bytes[counted_at..counted_at + 4]);
    bytes[counted_at..counted_at + 4]
        .copy_from_slice(&(u32::from_le_bytes(count) + chunks_more).to_le_bytes());
    bytes.extend_from_slice(after);
    bytes
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let mut number = [0; 8];
    number.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(number)
}

#[test]
fn content_the_directory_only_claims_as_its_own_is_scanned() {
    let hidden = text("content behind the directory", 700);
    let mut an_index_nothing_leads_to = vec![0; 4096];
    an_index_nothing_leads_to[..4].copy_from_slice(b"PMGI");
    an_index_nothing_leads_to[4..8].copy_from_slice(&(4096u32 - 8).to_le_bytes());
    an_index_nothing_leads_to[8..708].copy_from_slice(&hidden);
    let mut an_index_that_miscounts = an_index_nothing_leads_to.clone();
    an_index_that_miscounts[4094] = 1;
    let mut of_no_kind = an_index_nothing_leads_to.clone();
    of_no_kind[..4].copy_from_slice(b"PMGX");
    let its_end = text("the end of a chunk of no kind", 60);
    of_no_kind[4096 - 60..].copy_from_slice(&its_end);
    let mut a_listing_that_does_not_read = vec![0; 4096];
    a_listing_that_does_not_read[..4].copy_from_slice(b"PMGL");
    a_listing_that_does_not_read[20..23].copy_from_slice(&[0xff, 0xff, 0x7f]);
    a_listing_that_does_not_read[23..723].copy_from_slice(&hidden);
    a_listing_that_does_not_read[4094] = 1;
    let help = an_ordinary_help_file();
    for (case, chunks_more, after, names) in [
        (
            "a listing that does not read",
            1,
            &a_listing_that_does_not_read,
            true,
        ),
        ("after it", 0, &hidden, false),
        ("a chunk cut short", 1, &hidden, true),
        ("an index of no entry", 1, &an_index_nothing_leads_to, false),
        ("an index that miscounts", 1, &an_index_that_miscounts, true),
        ("a chunk of no kind", 1, &of_no_kind, true),
    ] {
        let file = with_a_directory_after_the_file(&help, chunks_more, after);
        let (report, parts) = scanned(Vec::new(), &file);
        assert!(parts.hold(&hidden), "{case}");
        assert_eq!(parts.hold(&its_end), case == "a chunk of no kind", "{case}");
        let expected = if names {
            vec!["DamagedStructure".to_owned()]
        } else {
            Vec::new()
        };
        assert_eq!(named(&report), expected, "{case}");
        assert_eq!(parts.found_by(FoundBy::TheReference).len(), 5, "{case}");
        let the_part = parts
            .0
            .iter()
            .position(|(_, bytes)| bytes.windows(hidden.len()).any(|window| window == hidden))
            .unwrap();
        let (report, _) = scanned(parts.that_read_what_a_part_read(the_part), &file);
        assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{case}");
        let not_accounted_for = report
            .not_scanned
            .iter()
            .any(|left| left.cause == NotScannedCause::NotAccountedFor);
        assert_eq!(not_accounted_for, !names, "{case}");
    }
}

#[test]
fn content_after_the_length_the_section_declares_is_scanned() {
    let hidden = text("content past the declared end", 700);
    let mut help = an_ordinary_help_file().with_unlisted_compressed(&hidden);
    help.declared_length = Some(u64::try_from(help.compressed.len() - hidden.len()).unwrap());
    let (report, parts) = scanned(Vec::new(), &bytes_of(&help));
    assert_eq!(named(&report), Vec::<String>::new());
    assert!(parts.hold(&hidden));
}

#[test]
fn a_page_the_reference_reads_otherwise_is_scanned_both_ways() {
    let page = text("a page", 150_000);
    let help = HelpFile::of(&[("/page.htm", &page), ("/z.htm", &text("last", 90))]);
    let written = help.written().unwrap();
    let short_of_the_end = changed(&written, RESET_TABLE, 4, &1u32.to_le_bytes());
    let (report, parts) = scanned(Vec::new(), &short_of_the_end);
    assert_eq!(report.verdict, Verdict::NotWhollyScanned);
    assert_ne!(parts.found_by(FoundBy::TheReference), Vec::<&[u8]>::new());

    let unlisted_table = changed(&written, SECTION_LENGTH, 0, &0u64.to_le_bytes());
    let (report, parts) = scanned(Vec::new(), &unlisted_table);
    assert_eq!(named(&report), Vec::<String>::new());
    assert!(parts.hold(&page));
}

#[test]
fn calls_are_translated_only_in_the_intervals_whose_header_says_so() {
    let mut page = text("a page of an interval and a half", INTERVAL_BYTES);
    page.extend([0xe8, 0x00, 0x10, 0x00, 0x00].repeat(300));
    page.extend(text("the end of the page", 20_000));
    let mut help = HelpFile::of(&[("/page.htm", &page)]).compressed_by(LzxSettings {
        window_bits: 16,
        blocks: LzxBlocks::Verbatim,
        translation_size: Some(12_000_000),
    });
    help.intervals_that_translate_calls = Some(1);
    let (report, parts) = scanned(Vec::new(), &bytes_of(&help));
    assert_eq!(named(&report), Vec::<String>::new());
    assert_eq!(parts.found_by(FoundBy::TheReference), [&page[..]]);
}

#[test]
fn a_table_of_an_impossible_length_leaves_every_page_to_debar_alone_and_names_what_it_does_not_place()
 {
    let help = HelpFile::of(&[
        ("/a.htm", &text("two intervals", 2 * INTERVAL_BYTES)),
        ("/b.htm", &text("the third interval", INTERVAL_BYTES)),
        ("/c.htm", &text("the last page", 900)),
    ]);
    let written = help.written().unwrap();
    let frames_the_table_lists = 6u32;
    let mut file = changed(
        &written,
        RESET_TABLE,
        4,
        &frames_the_table_lists.to_le_bytes(),
    );
    let length_at = written.system_files[RESET_TABLE].start + 16;
    file[length_at..length_at + 8].copy_from_slice(&(i64::MIN + 1).to_le_bytes());
    let (report, parts) = scanned(Vec::new(), &file);
    assert_eq!(parts.found_by(FoundBy::TheReference), Vec::<&[u8]>::new());
    assert!(parts.hold(&text("two intervals", 2 * INTERVAL_BYTES)));
    assert!(parts.hold(&text("the third interval", INTERVAL_BYTES)));
    assert_eq!(report.verdict, Verdict::NotWhollyScanned);
}

fn with_a_table_of(help: &HelpFile, entries: u32, length: usize, first_at: u64) -> Vec<u8> {
    let written = help.written().unwrap();
    let mut file = changed(&written, RESET_TABLE, 4, &entries.to_le_bytes());
    let table = written.system_files[RESET_TABLE].start;
    file[table + 16..table + 24].copy_from_slice(&u64::try_from(length).unwrap().to_le_bytes());
    file[table + 40..table + 48].copy_from_slice(&first_at.to_le_bytes());
    file
}

#[test]
fn a_section_of_no_length_leaves_every_page_to_debar_alone() {
    let first = text("two intervals", 2 * INTERVAL_BYTES);
    let help = HelpFile::of(&[
        ("/a.htm", &first),
        ("/b.htm", &text("a page the table does not list", 900)),
    ]);
    let (report, parts) = scanned(Vec::new(), &with_a_table_of(&help, 4, 0, 0));
    assert_eq!(parts.found_by(FoundBy::TheReference), Vec::<&[u8]>::new());
    assert!(parts.hold(&first));
    assert_eq!(report.verdict, Verdict::NotWhollyScanned);
}

#[test]
fn a_page_at_the_end_of_a_section_no_byte_of_which_is_reached_frees_no_later_page() {
    let help = HelpFile::of(&[
        ("/a.htm", &text("the first interval", INTERVAL_BYTES)),
        ("/c.htm", &text("the second interval", 900)),
    ])
    .with_entry("/b.htm", 1, 2 * INTERVAL_BYTES, 900);
    let (_, parts) = scanned(
        Vec::new(),
        &with_a_table_of(&help, 4, 2 * INTERVAL_BYTES, 1 << 35),
    );
    assert_eq!(parts.found_by(FoundBy::TheReference), Vec::<&[u8]>::new());
    assert!(parts.hold(&text("the second interval", 900)));
}

#[test]
fn a_section_that_does_not_decode_is_named() {
    let written = an_ordinary_help_file().written().unwrap();
    let mut file = written.bytes.clone();
    file[written.frames_at[0] + 40..written.frames_at[2]].fill(0xff);
    let (report, parts) = scanned(Vec::new(), &file);
    assert_eq!(report.verdict, Verdict::NotWhollyScanned);
    assert!(named(&report).contains(&"DamagedStructure".to_owned()));
    assert!(parts.hold(&text("the third page", 70)));
    assert!(written.system_files.contains_key(CONTENT));
}

#[test]
fn a_help_file_whose_added_scan_time_is_spent_is_named_and_keeps_its_pages() {
    let help = an_ordinary_help_file().with_unlisted_compressed(&text("hidden", 90_000));
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.extra_content.longest_added_scan = ScanTime::from_milliseconds(0);
    let (report, parts) = scanned_with(&settings, Vec::new(), &bytes_of(&help));
    assert_eq!(report.verdict, Verdict::NotWhollyScanned);
    assert_eq!(parts.found_by(FoundBy::TheReference).len(), 5);
}

#[test]
fn damage_the_references_reading_passes_over_is_named_and_loses_no_page() {
    let ordinary = an_ordinary_help_file();
    let length = u64::try_from(ordinary.compressed.len())
        .unwrap()
        .to_le_bytes();
    let stored = ordinary
        .clone()
        .with_stored("/#STRINGS", &text("another stored file", 600));
    let unlisted = ordinary
        .clone()
        .with_unlisted_compressed(&vec![b' '; INTERVAL_BYTES])
        .with_unlisted_compressed(&text("an interval no entry lists", 900));
    let written = unlisted.written().unwrap();
    let intervals = written.frames_at.len() / 2;
    let mut an_unlisted_interval_does_not_decode = written.bytes.clone();
    an_unlisted_interval_does_not_decode
        [written.frames_at[2 * intervals - 2]..written.frames_at[2 * intervals - 1]]
        .fill(0xff);
    let listed_frames = u32::try_from(2 * (intervals - 1)).unwrap();
    let listed_bytes = (intervals - 1) * INTERVAL_BYTES;
    let the_table_ends_before_the_data = with_a_table_of(&unlisted, listed_frames, listed_bytes, 0);
    let nothing_of_the_section_is_listed =
        HelpFile::of(&[]).with_stored("/#SYSTEM", &text("the second page", 150_000));
    let its_section = nothing_of_the_section_is_listed
        .with_unlisted_compressed(&text("a page no entry lists", 900))
        .written()
        .unwrap();
    let mut its_content_renamed = its_section.bytes.clone();
    let name_at = its_content_renamed
        .windows(CONTENT.len())
        .position(|window| window == CONTENT.as_bytes())
        .unwrap();
    its_content_renamed[name_at + CONTENT.len() - 1] = b'x';
    for (case, file) in [
        ("a section no entry says the place of", its_content_renamed),
        (
            "a section nothing says how to read",
            changed(&its_section, CONTROL_DATA, 4, b"none"),
        ),
        (
            "one of the format's own files lies past the compressed data",
            bytes_of(&ordinary.clone().with_entry("::Another", 1, 1 << 30, 900)),
        ),
        (
            "one of the format's own files ends past the file",
            bytes_of(&ordinary.clone().with_entry("::Another", 0, 0, 1 << 30)),
        ),
        (
            "one of the format's own files listed at two places",
            bytes_of(&ordinary.clone().with_stored(SECTION_LENGTH, &length)),
        ),
        (
            "two pages overlap in the compressed section",
            bytes_of(&ordinary.clone().with_entry("/z.htm", 1, 10, 200)),
        ),
        (
            "two pages overlap in the stored section",
            bytes_of(&stored.clone().with_entry("/z.htm", 0, 10, 20)),
        ),
        (
            "a page of a section that is not there",
            bytes_of(&ordinary.clone().with_entry("/z.htm", 2, 0, 20)),
        ),
        (
            "an interval no entry lists does not decode",
            an_unlisted_interval_does_not_decode,
        ),
        (
            "the table ends before the compressed data",
            the_table_ends_before_the_data,
        ),
    ] {
        let (report, parts) = scanned(Vec::new(), &file);
        assert_eq!(named(&report), ["DamagedStructure"], "{case}");
        assert!(parts.hold(&text("the second page", 150_000)), "{case}");
    }
}

#[test]
fn a_stretch_no_entry_lists_is_scanned_joined_to_the_pages_beside_it() {
    let (before, hidden, after) = (
        text("before", 900),
        text("what no entry lists", 500),
        text("after", 900),
    );
    let compressed = HelpFile::of(&[("/a.htm", &before)])
        .with_unlisted_compressed(&hidden)
        .with_compressed("/b.htm", &after);
    let stored = HelpFile::of(&[("/page.htm", &text("a page", 90))])
        .with_stored("/a.htm", &before)
        .with_unlisted_stored(&hidden)
        .with_stored("/b.htm", &after);
    for (section, help) in [("compressed", compressed), ("stored", stored)] {
        let (report, parts) = scanned(Vec::new(), &bytes_of(&help));
        assert_eq!(named(&report), Vec::<String>::new(), "{section}");
        assert!(
            parts.hold(&[before.as_slice(), &hidden].concat()),
            "{section}"
        );
        assert!(
            parts.hold(&[hidden.as_slice(), &after].concat()),
            "{section}"
        );
    }
}

fn moved(help: &HelpFile, name: &str, by: isize) -> HelpFile {
    let mut help = help.clone();
    let entry = help
        .entries
        .iter_mut()
        .find(|entry| entry.name == name.as_bytes())
        .unwrap();
    entry.offset = entry.offset.checked_add_signed(by).unwrap();
    help
}

#[test]
fn a_page_listed_before_its_place_is_scanned_from_its_first_byte_too() {
    let page = text("the page listed before its place", 300);
    let hidden = text("what no entry lists", 900);
    let compressed = HelpFile::of(&[("/a.htm", &text("before", 900))])
        .with_unlisted_compressed(&hidden)
        .with_compressed("/b.htm", &page);
    let stored = HelpFile::of(&[("/page.htm", &text("a page", 90))])
        .with_stored("/a.htm", &text("before", 900))
        .with_unlisted_stored(&hidden)
        .with_stored("/b.htm", &page);
    let followed = compressed
        .clone()
        .with_compressed("/c.htm", &text("after", 900));
    for (case, help) in [
        ("the last of the compressed section", compressed),
        ("followed by another", followed),
        ("stored", stored),
    ] {
        for by in [-1, -60, -128, -299, -500] {
            let (_, parts) = scanned(Vec::new(), &bytes_of(&moved(&help, "/b.htm", by)));
            assert!(
                parts.0.iter().any(|(_, bytes)| bytes.starts_with(&page)),
                "{case}, moved by {by}"
            );
        }
    }
}

#[test]
fn a_page_listed_past_the_end_of_the_section_is_named() {
    let help = HelpFile::of(&[
        ("/a.htm", &text("before", 900)),
        ("/b.htm", &text("the last page", 300)),
    ]);
    for by in [1, 299, 300, 10_000] {
        for (reader, file) in [
            ("the reference", bytes_of(&moved(&help, "/b.htm", by))),
            (
                "Debar alone",
                that_bears_the_first_identifier_twice(bytes_of(&moved(&help, "/b.htm", by))),
            ),
        ] {
            let (report, _) = scanned(Vec::new(), &file);
            assert_eq!(named(&report), ["DamagedStructure"], "{reader}, by {by}");
        }
    }
}

#[test]
fn a_stretch_beside_the_compressed_data_is_not_joined_to_it() {
    let hidden = text("what follows the compressed data", 500);
    let mut help = an_ordinary_help_file();
    help.after_the_compressed_data = hidden.clone();
    let file = bytes_of(&help);
    let at = file
        .windows(hidden.len())
        .position(|window| window == hidden)
        .unwrap();
    let (report, parts) = scanned(Vec::new(), &file);
    assert_eq!(named(&report), Vec::<String>::new());
    assert!(parts.hold(&hidden));
    assert!(!parts.hold(&file[at - 16..at + 16]));
}

#[test]
fn a_page_whose_calls_the_reference_counts_from_an_earlier_interval_is_scanned_both_ways() {
    let mut page = [0xe8, 0x00, 0x10, 0x00, 0x00, b'a', b'b'].repeat(INTERVAL_BYTES / 5);
    page.extend(text("the end of the page", 100));
    let help = HelpFile::of(&[("/page.htm", &page)]).compressed_by(LzxSettings {
        window_bits: 16,
        blocks: LzxBlocks::Verbatim,
        translation_size: Some(12_000_000),
    });
    let (report, parts) = scanned(Vec::new(), &bytes_of(&help));
    assert_eq!(named(&report), Vec::<String>::new());
    let by_the_reference = parts.found_by(FoundBy::TheReference);
    assert_eq!(by_the_reference.len(), 1);
    assert_eq!(by_the_reference[0].len(), page.len());
    let from_where_each_interval_starts = parts
        .found_by(FoundBy::DebarAlone)
        .into_iter()
        .find(|part| part.len() == page.len())
        .unwrap();
    assert_eq!(
        by_the_reference[0][..INTERVAL_BYTES],
        from_where_each_interval_starts[..INTERVAL_BYTES]
    );
    assert_ne!(by_the_reference[0], from_where_each_interval_starts);
}

#[test]
fn the_formats_own_files_are_found_by_the_index_where_the_listing_ends_before_them() {
    let mut help = an_ordinary_help_file();
    help.chunk_bytes = 200;
    let mut file = bytes_of(&help);
    let last_listed = DIRECTORY_AT + LAST_LISTING_CHUNK_AT;
    let mut last = [0; 4];
    last.copy_from_slice(&file[last_listed..last_listed + 4]);
    assert!(u32::from_le_bytes(last) > 0);
    file[last_listed..last_listed + 4].fill(0);
    let (_, parts) = scanned(Vec::new(), &file);
    assert!(
        parts
            .found_by(FoundBy::TheReference)
            .contains(&&text("the second page", 150_000)[..])
    );
}

#[test]
fn a_listing_too_long_to_note_what_was_handed_on_is_named() {
    let pages = 4_000;
    let help = (0..pages).fold(HelpFile::default(), |help, page| {
        help.with_stored(
            &format!("/{page:05}.htm"),
            format!("page {page:05}").as_bytes(),
        )
    });
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.extra_content.most_bytes_held = 32 * 1024;
    let (report, parts) = scanned_with(&settings, Vec::new(), &bytes_of(&help));
    assert!(named(&report).contains(&"ExtraSize".to_owned()));
    assert_eq!(parts.found_by(FoundBy::TheReference).len(), pages);
}

#[test]
fn a_help_file_of_free_pascal_longer_than_the_extra_bytes_held_is_named() {
    let help = an_ordinary_help_file();
    let file = that_bears_the_first_identifier_twice(bytes_of(&help));
    let mut settings = ScanSettings {
        not_scanned: NotScannedRecords::Kept,
        ..ScanSettings::default()
    };
    settings.limits.extra_content.most_bytes_held = 100_000;
    let (report, _) = scanned_with(&settings, Vec::new(), &file);
    assert!(named(&report).contains(&"ExtraSize".to_owned()));
}

struct EveryKindOfPlace {
    file: Vec<u8>,
    compressed: Range<usize>,
    contents: [Vec<u8>; 5],
}

fn a_small_help_file_with_content_in_every_kind_of_place() -> EveryKindOfPlace {
    let contents = [
        "a stored page",
        "a compressed page",
        "a stored stretch no entry lists",
        "a compressed stretch no entry lists",
        "the end of the file",
    ]
    .map(|name| text(name, 200));
    let [stored, compressed, unlisted, unlisted_compressed, after] = &contents;
    let mut help = HelpFile::default()
        .with_stored("/stored.htm", stored)
        .with_unlisted_stored(unlisted)
        .with_compressed("/compressed.htm", compressed)
        .with_unlisted_compressed(unlisted_compressed);
    help.chunk_bytes = 256;
    help.interval_frames = 1;
    help.after_the_file.clone_from(after);
    help.in_the_unused_space_of_each_chunk = text("a chunk", 200);
    let written = help.written().unwrap();
    EveryKindOfPlace {
        compressed: written.system_files[CONTENT].clone(),
        file: written.bytes,
        contents,
    }
}

fn records_of_a_fixed_length(file: &[u8]) -> Vec<Range<usize>> {
    let chunks_at = DIRECTORY_AT + DIRECTORY_HEADER_BYTES;
    let field = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let chunk_bytes = usize::try_from(field(DIRECTORY_AT + CHUNK_BYTES_AT)).unwrap();
    let chunks = usize::try_from(field(DIRECTORY_AT + CHUNK_COUNT_AT)).unwrap();
    let mut records = vec![0..DIRECTORY_AT, DIRECTORY_AT..chunks_at];
    for chunk in 0..chunks {
        let at = chunks_at + chunk * chunk_bytes;
        let entries_at = if file[at..].starts_with(b"PMGL") {
            20
        } else {
            8
        };
        records.push(at..at + entries_at);
        records.push(at + chunk_bytes - 2..at + chunk_bytes);
    }
    records
}

fn names_in_the_directory(file: &[u8]) -> Vec<Range<usize>> {
    [
        "/stored.htm",
        "/compressed.htm",
        CONTENT,
        CONTROL_DATA,
        SECTION_LENGTH,
        RESET_TABLE,
        "::DataSpace/Storage/MSCompressed/Transform/List",
        "::DataSpace/NameList",
    ]
    .iter()
    .flat_map(|name| {
        let name = name.as_bytes();
        (0..file.len() - name.len())
            .filter(move |at| file[*at..].starts_with(name))
            .map(move |at| at..at + name.len())
    })
    .collect()
}

#[test]
fn changing_any_byte_that_is_not_scanned_changes_what_is_read_but_in_fixed_records_and_names() {
    let EveryKindOfPlace {
        file, compressed, ..
    } = a_small_help_file_with_content_in_every_kind_of_place();
    let length_of_the_block = compressed.start..compressed.start + 4;
    let padding_of_the_last_word = compressed.end - 2..compressed.end - 1;
    let not_asked: Vec<_> = [
        records_of_a_fixed_length(&file),
        names_in_the_directory(&file),
        vec![length_of_the_block, padding_of_the_last_word],
    ]
    .concat();
    for file in [file.clone(), that_bears_the_first_identifier_twice(file)] {
        let outcome_of = |file: &[u8]| {
            let (report, parts) = scanned(Vec::new(), file);
            (named(&report), parts.0)
        };
        let as_it_is = outcome_of(&file);
        assert_eq!(as_it_is.0, Vec::<String>::new());
        let mut changes_nothing = Vec::new();
        for at in (0..file.len()).filter(|at| !not_asked.iter().any(|range| range.contains(at))) {
            let matters = [0x01, 0x80, 0xff].into_iter().any(|change| {
                let mut changed = file.clone();
                changed[at] ^= change;
                outcome_of(&changed) != as_it_is
            });
            if !matters {
                changes_nothing.push(at);
            }
        }
        assert_eq!(changes_nothing, Vec::<usize>::new(), "of {}", file.len());
    }
}

#[test]
fn whatever_a_field_says_no_content_is_left_out_and_nothing_named() {
    let EveryKindOfPlace {
        file,
        compressed,
        contents,
    } = a_small_help_file_with_content_in_every_kind_of_place();
    let length = u32::try_from(file.len()).unwrap();
    let what_types_the_file = 0..4;
    let mut left_out = Vec::new();
    for file in [file.clone(), that_bears_the_first_identifier_twice(file)] {
        let mut leaves_nothing_out = |at: usize, bytes: &[u8]| {
            let mut changed = file.clone();
            changed[at..at + bytes.len()].copy_from_slice(bytes);
            let (report, parts) = scanned(Vec::new(), &changed);
            if named(&report).is_empty() {
                for content in &contents {
                    for line in content.split_inclusive(|byte| *byte == b'\n') {
                        if !parts.hold(line) {
                            let line = String::from_utf8_lossy(line).into_owned();
                            left_out.push((at, bytes.to_vec(), line));
                        }
                    }
                }
            }
        };
        for record in records_of_a_fixed_length(&file) {
            let record = record.start.max(what_types_the_file.end)..record.end;
            for at in record.step_by(2) {
                let width = if at.is_multiple_of(4) { 4 } else { 2 };
                let mut field = [0; 4];
                field[..width].copy_from_slice(&file[at..at + width]);
                let says = u32::from_le_bytes(field);
                for value in [
                    0,
                    1,
                    8,
                    says.wrapping_sub(1),
                    says.wrapping_add(1),
                    says.wrapping_mul(2),
                    says.wrapping_add(256),
                    120,
                    length / 2,
                    length - 300,
                    length,
                    0x7fff_ffff,
                    u32::MAX,
                ] {
                    leaves_nothing_out(at, &value.to_le_bytes()[..width]);
                }
            }
        }
        let content_at: Vec<Range<usize>> = contents
            .iter()
            .filter_map(|content| {
                let at = file
                    .windows(content.len())
                    .position(|window| window == content)?;
                Some(at..at + content.len())
            })
            .collect();
        let is_content = |at: &usize| content_at.iter().any(|content| content.contains(at));
        for at in (DIRECTORY_AT..compressed.start).filter(|at| !is_content(at)) {
            for value in [0, 0x7f, 0xff] {
                leaves_nothing_out(at, &[value]);
            }
        }
    }
    assert_eq!(left_out, Vec::new());
}
