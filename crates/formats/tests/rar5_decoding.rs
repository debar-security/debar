#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../fuzz/src/rar5_archive_from_fuzz_input.rs"]
mod rar5_archive_from_fuzz_input;
#[path = "../../../acceptance/tests/builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "work_budget/stopping.rs"]
mod stopping;

use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object, PartBytes,
    ProducedBytesHeld, Production, RAR_ARCHIVES, Reached, Room, ScannedFor, StoreError, StoreFault,
    UnprovedExtraContent,
};

const PENDING_FAULT: StoreFault = StoreFault::BoundExceeded { kept_bound: 0 };
use debar_image::ObjectKind;
use debar_matching::{Codec, Decoded, DecodingWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use rar_archive::{Archive, Entry, Format};
use rar5_archive_from_fuzz_input::{RAR5_SETTINGS_BYTES, rar5_archive_from};
use rar5_compression::{
    Block, FilterKind, LengthsWritten, Token, compressed, compressed_blocks, literals, tokens_for,
    with_one_valid_bit_fewer,
};
use stopping::{Walk, assert_the_work_budget_stops_inside_the_entry};

const DEFAULT_DECODER_HISTORY: u64 = 64 * 1024 * 1024;

const UNBOUNDED: Room = Room {
    scan_time_spent: false,
    largest_file: None,
    scan_bytes_left: None,
    files_left: None,
};

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn context<'h>(
    held: &'h ProducedBytesHeld,
    history: &'h DecoderHistoryHeld,
    largest_decoder_history: u64,
) -> ModuleContext<'h> {
    context_holding(
        held,
        history,
        largest_decoder_history,
        u64::MAX,
        WorkMeter::unlimited(),
    )
}

fn context_holding<'h>(
    held: &'h ProducedBytesHeld,
    history: &'h DecoderHistoryHeld,
    largest_decoder_history: u64,
    room_to_produce: u64,
    work: WorkMeter,
) -> ModuleContext<'h> {
    ModuleContext::new(
        ContextOfTheObject {
            room: UNBOUNDED,
            room_to_produce,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            largest_decoder_history,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Rar,
            text_normalised_in_pieces_of: None,
        },
        None,
        work,
        held,
        history,
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

struct Walked {
    parts: Vec<Vec<u8>>,
    reached: Vec<Limit>,
}

fn walked_within(archive: Vec<u8>, largest_decoder_history: u64) -> Walked {
    walked_keeping_in(archive, largest_decoder_history, &InMemory)
}

fn walked_keeping_in(
    archive: Vec<u8>,
    largest_decoder_history: u64,
    store: &dyn ByteStore,
) -> Walked {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening =
        context(&held, &history, largest_decoder_history).keeping_produced_bytes_in(store);
    let object = Object::held(archive, WorkMeter::unlimited());
    let mut entries = RAR_ARCHIVES.open(object.clone(), &mut opening).unwrap();
    let mut reached = refusals(opening);
    let mut parts = Vec::new();
    loop {
        let mut walking =
            context(&held, &history, largest_decoder_history).keeping_produced_bytes_in(store);
        let output = entries.next(&mut walking).unwrap();
        reached.extend(refusals(walking));
        match output {
            Some(ModuleOutput::Part(part)) => parts.push(bytes_of(&object, part.bytes)),
            Some(_) => {}
            None => return Walked { parts, reached },
        }
    }
}

fn walked(archive: Vec<u8>) -> Walked {
    walked_within(archive, DEFAULT_DECODER_HISTORY)
}

fn walked_scanning_unproved_extra_content(archive: Vec<u8>, extra_kept: bool) -> Walked {
    walked_scanning_unproved_extra_content_within(archive, extra_kept, DEFAULT_DECODER_HISTORY)
}

fn walked_scanning_unproved_extra_content_within(
    archive: Vec<u8>,
    extra_kept: bool,
    largest_decoder_history: u64,
) -> Walked {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let walking = || {
        let scanning = context(&held, &history, largest_decoder_history)
            .scanned_for(ScannedFor::AComparisonReport(UnprovedExtraContent::Scanned));
        if extra_kept {
            scanning.keeping_bytes_beyond_the_reference_in(&InMemory)
        } else {
            scanning
        }
    };
    let object = Object::held(archive, WorkMeter::unlimited());
    let mut opening = walking();
    let mut entries = RAR_ARCHIVES.open(object.clone(), &mut opening).unwrap();
    let mut reached = refusals(opening);
    let mut parts = Vec::new();
    loop {
        let mut next = walking();
        let output = entries.next(&mut next).unwrap();
        reached.extend(refusals(next));
        match output {
            Some(ModuleOutput::Part(part)) => parts.push(bytes_of(&object, part.bytes)),
            Some(_) => {}
            None => return Walked { parts, reached },
        }
    }
}

fn refusals(context: ModuleContext<'_>) -> Vec<Limit> {
    context
        .into_refusals()
        .into_iter()
        .map(|reached| match reached {
            Reached::Alerting(limit)
            | Reached::Silently(limit)
            | Reached::InTheLinesAt { limit, .. }
            | Reached::CuttingShort(limit)
            | Reached::BeyondTheReference(limit)
            | Reached::ByTheReferenceAlone(limit)
            | Reached::DecliningTrust(limit) => limit,
        })
        .collect()
}

fn bytes_of(archive: &Object<'_>, bytes: PartBytes<'_>) -> Vec<u8> {
    let read = |source: &dyn ObjectBytes| {
        let mut all = vec![0u8; usize::try_from(source.length()).unwrap()];
        source.read_at(0, &mut all).unwrap();
        all
    };
    match bytes {
        PartBytes::Decoded { kept, .. } => read(kept.as_ref()),
        PartBytes::Produced(produced) => produced,
        PartBytes::Window { offset, length } => read(&archive.window(offset, length).unwrap()),
        _ => panic!("a RAR part is kept, produced or a window"),
    }
}

fn one_file(entry: Entry) -> Vec<u8> {
    Archive::new(Format::Rar5, &[entry]).bytes()
}

fn text(lines: usize, tag: &str) -> Vec<u8> {
    let mut text = Vec::new();
    for line in 0..lines {
        text.extend_from_slice(format!("line {line} of {tag}, words and words\n").as_bytes());
    }
    text
}

fn noise(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from(state & 0xff).unwrap()
        })
        .collect()
}

#[test]
fn a_file_of_literals_is_decoded_to_its_bytes() {
    let contents = b"plain literal bytes, nothing repeated".to_vec();
    let walked = walked(one_file(
        Entry::file("a.txt", &contents)
            .packed_as(compressed_blocks(&[Block::of(literals(&contents))])),
    ));
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_file_of_matches_is_decoded_to_its_bytes() {
    let contents = text(400, "a file of matches");
    let walked = walked(one_file(
        Entry::file("a.txt", &contents).packed_as(compressed(&contents)),
    ));
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn repeated_lengths_and_distances_are_taken_from_the_ones_before() {
    let tokens = vec![
        Token::Literal(b'a'),
        Token::Literal(b'b'),
        Token::Literal(b'c'),
        Token::Literal(b'd'),
        Token::Match {
            length: 4,
            distance: 4,
        },
        Token::Literal(b'x'),
        Token::Match {
            length: 3,
            distance: 2,
        },
        Token::Literal(b'y'),
        Token::Literal(b'z'),
        Token::RepeatLast,
        Token::Literal(b'w'),
        Token::RepeatOld {
            index: 1,
            length: 5,
        },
    ];
    let contents = b"abcdabcdxdxdyzyzywyzywy".to_vec();
    let walked = walked(one_file(
        Entry::file("a.txt", &contents).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ));
    assert_eq!(walked.parts, [contents]);
}

#[test]
fn a_far_match_is_one_byte_longer_for_each_distance_threshold_it_passes() {
    let start = noise(64, 1);
    let mut contents = start.clone();
    contents.extend(noise(0x4_0010, 2));
    let mut tokens = literals(&contents);
    let distance = u64::try_from(contents.len()).unwrap();
    tokens.push(Token::Match {
        length: 8,
        distance,
    });
    contents.extend_from_slice(&start[..8]);
    let walked = walked(one_file(
        Entry::file("far.bin", &contents)
            .packed_as(compressed_blocks(&[Block::of(tokens)]))
            .with_a_dictionary_of(3),
    ));
    assert_eq!(walked.parts, [contents]);
}

#[test]
fn tables_written_with_runs_and_reused_across_blocks_decode_the_same() {
    let first = text(50, "the first block");
    let second = text(50, "the second block");
    let blocks = [
        Block::of(tokens_for(&first))
            .with_lengths_written(LengthsWritten::WithRuns)
            .not_last(),
        Block::of(literals(&second)).reusing_the_tables(),
    ];
    let contents = [first, second].concat();
    let walked = walked(one_file(
        Entry::file("blocks.txt", &contents).packed_as(compressed_blocks(&blocks)),
    ));
    assert_eq!(walked.parts, [contents]);
}

#[test]
fn filtered_blocks_are_turned_back_into_the_bytes_they_stood_for() {
    let mut stored = b"lead".to_vec();
    stored.extend([0xe8, 0x10, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90]);
    stored.extend([0xff, 0xff, 0xf6, 0xf6]);
    stored.extend([0x10, 0x00, 0x00, 0xeb]);
    let mut tokens = vec![
        Token::Filter {
            start: 4,
            length: 8,
            kind: FilterKind::E8,
        },
        Token::Filter {
            start: 12,
            length: 4,
            kind: FilterKind::Delta { channels: 2 },
        },
        Token::Filter {
            start: 16,
            length: 4,
            kind: FilterKind::Arm,
        },
    ];
    tokens.extend(literals(&stored));
    let mut expected = b"lead".to_vec();
    expected.extend([0xe8, 0x10 - 5, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90]);
    expected.extend([1, 10, 2, 20]);
    expected.extend([0x10 - 4, 0x00, 0x00, 0xeb]);
    let walked = walked(one_file(
        Entry::file("filtered.bin", &expected).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ));
    assert_eq!(walked.parts, [expected]);
}

#[test]
fn a_plain_run_that_begins_past_the_declared_size_is_not_counted_in_a_later_filters_file_offset() {
    let lead = b"lead".to_vec();
    let delta_block = noise(8, 61);
    let past_the_declared_size = b"not kept".to_vec();
    let e8_block = [0xe8, 0x40, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90];
    let mut tokens = vec![
        delta_filter(4, 8),
        Token::Filter {
            start: 20,
            length: 8,
            kind: FilterKind::E8,
        },
    ];
    let stored = [
        lead.as_slice(),
        &delta_block,
        &past_the_declared_size,
        &e8_block,
    ]
    .concat();
    tokens.extend(literals(&stored));
    let mut expected = lead.clone();
    expected.extend(&delta_one_channel(&stored, 4..12)[4..12]);
    let offset_counting_the_delta_block_only = 4 + 8;
    expected.extend([
        0xe8,
        0x40 - (1 + offset_counting_the_delta_block_only),
        0x00,
        0x00,
        0x00,
        0x90,
        0x90,
        0x90,
    ]);
    let walked = walked(one_file(
        Entry::file("filtered.bin", &stored)
            .packed_as(compressed_blocks(&[Block::of(tokens)]))
            .declaring(4),
    ));
    assert_eq!(walked.parts, [expected]);
}

fn filtered_file(stored: &[u8], filter: Token) -> Walked {
    let mut tokens = vec![filter];
    tokens.extend(literals(stored));
    walked(one_file(
        Entry::file("filtered.bin", stored).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ))
}

#[test]
fn the_block_of_an_unknown_filter_type_is_left_out_and_named_as_damage() {
    let stored = b"keepGONE!!kept..".to_vec();
    let walked = filtered_file(
        &stored,
        Token::Filter {
            start: 4,
            length: 6,
            kind: FilterKind::Unknown(5),
        },
    );
    assert_eq!(walked.parts, [b"keepkept..".to_vec()]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_filter_whose_block_the_file_never_completes_holds_its_bytes_back_and_is_named() {
    let stored = b"written.held....".to_vec();
    let walked = filtered_file(
        &stored,
        Token::Filter {
            start: 8,
            length: 32,
            kind: FilterKind::Delta { channels: 1 },
        },
    );
    assert_eq!(walked.parts, [b"written.".to_vec()]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_filter_whose_block_starts_at_or_past_the_files_end_leaves_it_whole_and_names_nothing() {
    let stored = b"written in full.".to_vec();
    for start in [16, 17] {
        let walked = filtered_file(&stored, delta_filter(start, 8));
        assert_eq!(walked.parts, std::slice::from_ref(&stored), "{start}");
        assert!(walked.reached.is_empty(), "{start} {:?}", walked.reached);
    }
    let held = filtered_file(&stored, delta_filter(15, 8));
    assert_eq!(held.parts, [stored[..15].to_vec()]);
    assert!(held.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_filter_longer_than_the_window_holds_back_everything_after_its_start_and_is_named() {
    let lead = b"sixteen leading.".to_vec();
    let mut tokens = vec![Token::Filter {
        start: 16,
        length: 0x5_0000,
        kind: FilterKind::Delta { channels: 1 },
    }];
    tokens.extend(literals(&lead));
    tokens.push(Token::Literal(b'x'));
    let repeats = 0x6_0000 / 0x100;
    tokens.extend((0..repeats).map(|_| Token::Match {
        length: 0x100,
        distance: 1,
    }));
    let mut declared = lead.clone();
    declared.resize(lead.len() + 1 + repeats * 0x100, b'x');
    let walked = walked(one_file(
        Entry::file("long.bin", &declared).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ));
    assert_eq!(walked.parts, [lead]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn decoding_exactly_one_window_past_a_held_block_writes_none_of_it_and_is_named() {
    let window = 0x4_0000;
    let mut tokens = vec![
        Token::Filter {
            start: 0,
            length: 0x5_0000,
            kind: FilterKind::Delta { channels: 1 },
        },
        Token::Literal(b'x'),
    ];
    let whole_matches = (window - 1) / 0x100;
    tokens.extend((0..whole_matches).map(|_| Token::Match {
        length: 0x100,
        distance: 1,
    }));
    tokens.push(Token::Match {
        length: (window - 1) % 0x100,
        distance: 1,
    });
    let declared = vec![b'x'; window];
    let walked = walked(one_file(
        Entry::file("lapped.bin", &declared).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ));
    assert!(
        walked.parts.iter().all(Vec::is_empty),
        "{:?}",
        walked.parts.len()
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_whole_filtered_file_names_no_damage() {
    let stored = b"plain...".to_vec();
    let walked = filtered_file(
        &stored,
        Token::Filter {
            start: 0,
            length: 8,
            kind: FilterKind::E8,
        },
    );
    assert_eq!(walked.parts, [stored]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn filters_dropped_when_too_many_wait_lose_no_bytes_and_name_nothing() {
    let stored = noise(200, 9);
    let mut tokens: Vec<Token> = (0..8192)
        .map(|_| Token::Filter {
            start: 100,
            length: 4,
            kind: FilterKind::Delta { channels: 1 },
        })
        .collect();
    tokens.push(Token::Filter {
        start: 50,
        length: 4,
        kind: FilterKind::Delta { channels: 1 },
    });
    tokens.extend(literals(&stored));
    let mut expected = stored.clone();
    let mut previous = 0u8;
    for at in 50..54 {
        previous = previous.wrapping_sub(stored[at]);
        expected[at] = previous;
    }
    let walked = walked(one_file(
        Entry::file("many.bin", &expected).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ));
    assert_eq!(walked.parts, [expected]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

fn windows_grown_again_and_again(cycles: usize) -> Vec<u8> {
    let mut entries = Vec::new();
    for _ in 0..cycles {
        entries.push(Entry::file("restart", b"x").packed_as(compressed(b"x")));
        for shift in 1..=9 {
            entries.push(
                Entry::file("grown", b"x")
                    .packed_as(compressed(b"x"))
                    .with_a_dictionary_of(shift)
                    .solid(),
            );
        }
    }
    Archive::new(Format::Rar5, &entries).bytes()
}

fn walked_with_work(archive: Vec<u8>, work: &WorkMeter) -> Result<(), ModuleError> {
    walked_counting_parts(archive, work, &mut 0)
}

fn walked_counting_parts(
    archive: Vec<u8>,
    work: &WorkMeter,
    parts: &mut usize,
) -> Result<(), ModuleError> {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY);
    let object = Object::held(archive, work.clone());
    let mut entries = RAR_ARCHIVES.open(object, &mut opening)?;
    loop {
        let mut walking = context(&held, &history, DEFAULT_DECODER_HISTORY);
        match entries.next(&mut walking)? {
            Some(ModuleOutput::Part(_)) => *parts += 1,
            Some(_) => {}
            None => return Ok(()),
        }
    }
}

fn walk_of(archive: &[u8]) -> impl Fn(&WorkMeter) -> Walk {
    move |work| {
        let mut parts = 0;
        let ended = walked_counting_parts(archive.to_vec(), work, &mut parts);
        Walk { parts, ended }
    }
}

struct ReadTwice {
    parts: Vec<Vec<u8>>,
    work_spent: u64,
}

fn walked_reading_each_part_twice_holding(archive: Vec<u8>, room_to_produce: u64) -> ReadTwice {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let work = WorkMeter::unlimited();
    let holding = || {
        context_holding(
            &held,
            &history,
            DEFAULT_DECODER_HISTORY,
            room_to_produce,
            work.clone(),
        )
    };
    let archive = Object::held(archive, work.clone());
    let mut entries = RAR_ARCHIVES.open(archive.clone(), &mut holding()).unwrap();
    let mut parts = Vec::new();
    while let Some(output) = entries.next(&mut holding()).unwrap() {
        let ModuleOutput::Part(part) = output else {
            continue;
        };
        let read_twice = |part: &dyn ObjectBytes| {
            let mut all = vec![0u8; usize::try_from(part.length()).unwrap()];
            part.read_at(0, &mut all).unwrap();
            part.read_at(0, &mut all).unwrap();
            all
        };
        let bytes = match part.bytes {
            PartBytes::Decoded { kept, .. } => read_twice(&Object::kept(kept, work.clone())),
            PartBytes::Window { offset, length } => {
                read_twice(&archive.window(offset, length).unwrap())
            }
            _ => panic!("a RAR part is kept or a window"),
        };
        parts.push(bytes);
    }
    ReadTwice {
        parts,
        work_spent: work.spent(),
    }
}

#[test]
fn a_stored_comment_costs_the_same_work_to_read_however_many_produced_bytes_are_held() {
    let mapped_characters = 10_000;
    let mut comment = "\u{e0e9}".repeat(mapped_characters);
    comment.push('\u{fffe}');
    let archive = Archive::new(
        Format::Rar5,
        &[Entry::file("f.txt", FILE_AFTER_THE_COMMENT)],
    )
    .with_comment(comment.as_bytes())
    .bytes();
    let mut comment_object = vec![0xe9; mapped_characters];
    comment_object.push(0);

    let unbounded = walked_reading_each_part_twice_holding(archive.clone(), u64::MAX);
    let none_held = walked_reading_each_part_twice_holding(archive, 0);

    assert_eq!(
        unbounded.parts,
        [comment_object, FILE_AFTER_THE_COMMENT.to_vec()]
    );
    assert_eq!(none_held.parts, unbounded.parts);
    assert_eq!(
        none_held.work_spent, unbounded.work_spent,
        "work spent holding no produced bytes and holding them without bound"
    );
}

#[test]
fn growing_a_window_again_and_again_is_charged_as_work_until_the_scan_runs_out() {
    let one_cycle = WorkMeter::unlimited();
    one_cycle.charge_bytes(debar_matching::ByteWork::Decoded, 32 * 1024 * 1024);
    let allowed = one_cycle.spent() * 4;
    assert!(
        walked_with_work(
            windows_grown_again_and_again(1),
            &WorkMeter::allowing(allowed)
        )
        .is_ok()
    );
    let long = walked_with_work(
        windows_grown_again_and_again(20),
        &WorkMeter::allowing(allowed),
    );
    assert!(
        matches!(long, Err(ModuleError::Input(InputError::WorkSpent))),
        "{long:?}"
    );
}

#[test]
fn a_solid_file_matches_bytes_of_the_file_before_it() {
    let first = text(40, "shared between files");
    let second = first.clone();
    let distance = u64::try_from(first.len()).unwrap();
    let second_packed = compressed_blocks(&[Block::of(vec![Token::Match {
        length: second.len(),
        distance,
    }])]);
    let walked = walked(
        Archive::new(
            Format::Rar5,
            &[
                Entry::file("first.txt", &first).packed_as(compressed(&first)),
                Entry::file("second.txt", &second)
                    .packed_as(second_packed)
                    .solid(),
            ],
        )
        .bytes(),
    );
    assert_eq!(walked.parts, [first, second]);
}

#[test]
fn a_file_is_decoded_to_no_more_than_its_declared_size() {
    let contents = text(30, "declared shorter");
    let walked = walked(one_file(
        Entry::file("short.txt", &contents)
            .packed_as(compressed(&contents))
            .declaring(100),
    ));
    assert_eq!(walked.parts, [contents[..100].to_vec()]);
}

#[test]
fn a_file_whose_packed_data_is_cut_short_is_scanned_as_far_as_it_decodes_and_named() {
    let contents = noise(4000, 3);
    let packed = compressed_blocks(&[Block::of(literals(&contents))]);
    let archive = one_file(Entry::file("cut.bin", &contents).packed_as(packed.clone()));
    let cut = archive.len() - packed.len() / 2;
    let walked = walked(archive[..cut].to_vec());
    let mut decoded_as_far_as_it_goes = contents[..1895].to_vec();
    decoded_as_far_as_it_goes.push(0);
    assert_eq!(walked.parts, [decoded_as_far_as_it_goes]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_compressed_comment_is_decoded_and_scanned_before_the_files() {
    let comment = b"a comment that was compressed".to_vec();
    let file = b"the file".to_vec();
    let walked = walked(
        Archive::new(Format::Rar5, &[Entry::file("f.txt", &file)])
            .with_packed_comment(&comment, compressed(&comment))
            .bytes(),
    );
    let mut comment_object = comment.clone();
    comment_object.push(0);
    assert_eq!(walked.parts, [comment_object, file]);
}

#[test]
fn a_window_larger_than_the_decoder_history_allows_is_not_decoded_and_names_the_limit() {
    let contents = text(20, "a large window");
    let archive = one_file(
        Entry::file("large.txt", &contents)
            .packed_as(compressed(&contents))
            .with_a_dictionary_of(3),
    );
    let refused = walked_within(archive.clone(), 0x8_0000);
    assert_eq!(refused.parts, Vec::<Vec<u8>>::new());
    assert!(refused.reached.contains(&Limit::LargestDecoderHistory));
    let decoded = walked_within(archive, 0x10_0000);
    assert_eq!(decoded.parts, [contents]);
}

#[test]
fn a_solid_file_after_one_whose_window_was_refused_is_left_out_under_the_same_limit() {
    let first = text(20, "the file the chain starts with");
    let second = text(20, "the file that goes on from it");
    let archive = Archive::new(
        Format::Rar5,
        &[
            Entry::file("first.txt", &first)
                .packed_as(compressed(&first))
                .with_a_dictionary_of(3),
            Entry::file("second.txt", &second)
                .packed_as(compressed(&second))
                .solid(),
        ],
    )
    .bytes();

    let refused = walked_within(archive, 0x8_0000);

    assert_eq!(refused.parts, Vec::<Vec<u8>>::new());
    assert_eq!(refused.reached, [Limit::LargestDecoderHistory; 2]);
}

const MAIN_CODE_LENGTHS: usize = 306;

fn work_spent_walking(archive: Vec<u8>) -> u64 {
    let work = WorkMeter::unlimited();
    walked_with_work(archive, &work).unwrap();
    work.spent()
}

fn work_of_the_main_code_table() -> u64 {
    let one_table = WorkMeter::unlimited();
    one_table.charge_setup(debar_matching::SetupWork::CanonicalCodeTable {
        lengths: MAIN_CODE_LENGTHS,
    });
    one_table.spent()
}

#[test]
fn a_fresh_file_pays_for_no_code_table_its_stream_does_not_read() {
    let contents = b"no tables of its own".to_vec();
    let without_tables = || {
        Entry::file("bare.bin", &contents)
            .packed_as(compressed_blocks(&[
                Block::of(literals(&contents)).reusing_the_tables()
            ]))
    };
    let alone = one_file(without_tables());
    let walked_alone = walked(alone.clone());
    assert!(walked_alone.reached.contains(&Limit::DamagedStructure));
    assert!(
        work_spent_walking(alone) < work_of_the_main_code_table(),
        "a file whose stream reads no tables builds none"
    );
    let first = Entry::file("first.txt", &contents).packed_as(compressed(&contents));
    let one = work_spent_walking(Archive::new(Format::Rar5, std::slice::from_ref(&first)).bytes());
    let two = work_spent_walking(Archive::new(Format::Rar5, &[first, without_tables()]).bytes());
    assert!(
        two - one < work_of_the_main_code_table(),
        "{one} then {two}: a fresh file after another builds no tables it does not read"
    );
}

#[test]
fn a_solid_file_without_tables_decodes_with_the_tables_before_it_and_pays_for_none() {
    let first = b"0123456789".to_vec();
    let entry = || Entry::file("first.bin", &first).packed_as(compressed(&first));
    let continued = Entry::file("after.bin", &first)
        .packed_as(compressed_blocks(&[Block::of(vec![Token::Match {
            length: 10,
            distance: 10,
        }])
        .reusing_the_tables()]))
        .solid();
    let archive = Archive::new(Format::Rar5, &[entry(), continued]).bytes();
    let walked = walked(archive.clone());
    assert_eq!(walked.parts, [first.clone(), first.clone()]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
    let one = work_spent_walking(Archive::new(Format::Rar5, &[entry()]).bytes());
    let two = work_spent_walking(archive);
    assert!(
        two - one < work_of_the_main_code_table(),
        "{one} then {two}"
    );
}

const TABLES_PRESENT_AND_LAST: u8 = 0xc0;
const TWO_SIZE_BYTES: u8 = 1 << 3;
const EIGHT_BITS_IN_THE_LAST_BYTE: u8 = 7;
const LAST_BLOCK_ONLY: u8 = 0x40;
const BITS_OF_THE_ZERO_LENGTH_CODE: usize = 20 * 4;
const MAIN_LENGTHS: usize = 430;
const BITS_OF_A_SYMBOL_OF_NO_CODE: usize = 15;

fn block_of_zeros(flags: u8, body: usize) -> Vec<u8> {
    let size = u16::try_from(body).unwrap().to_le_bytes();
    let (size_bytes, flags) = if body < 0x100 {
        (vec![size[0]], flags | EIGHT_BITS_IN_THE_LAST_BYTE)
    } else {
        (
            size.to_vec(),
            flags | TWO_SIZE_BYTES | EIGHT_BITS_IN_THE_LAST_BYTE,
        )
    };
    let check = size_bytes
        .iter()
        .fold(0x5a ^ flags, |check, byte| check ^ byte);
    let mut block = vec![flags, check];
    block.extend(size_bytes);
    block.resize(block.len() + body, 0);
    block
}

fn tables_of_zeros_then_solid_zeros(packed_bytes: usize) -> Walked {
    let tables_header = 4;
    let tables = block_of_zeros(TABLES_PRESENT_AND_LAST, packed_bytes - tables_header);
    let symbols = 16;
    let body = symbols * BITS_OF_A_SYMBOL_OF_NO_CODE / 8;
    walked(
        Archive::new(
            Format::Rar5,
            &[
                Entry::file("tables.bin", b"four").packed_as(tables),
                Entry::file("zeros.bin", &[0; 16])
                    .packed_as(block_of_zeros(LAST_BLOCK_ONLY, body))
                    .solid(),
            ],
        )
        .bytes(),
    )
}

#[test]
fn a_solid_file_without_tables_after_tables_read_past_the_data_decodes_every_symbol_as_zero() {
    let bits_of_the_tables =
        BITS_OF_THE_ZERO_LENGTH_CODE + MAIN_LENGTHS * BITS_OF_A_SYMBOL_OF_NO_CODE;
    let ending_inside_the_last_length = (32 + bits_of_the_tables) / 8 - 1;
    let read_past = tables_of_zeros_then_solid_zeros(ending_inside_the_last_length);
    assert_eq!(read_past.parts.last(), Some(&vec![0; 16]));
    assert!(read_past.reached.contains(&Limit::DamagedStructure));
    let refused = tables_of_zeros_then_solid_zeros(400);
    assert!(
        refused.parts.iter().all(Vec::is_empty),
        "{:?}",
        refused.parts
    );
}

fn held_across_the_margin(waiting_before_the_held_block: bool, waiting_behind: usize) -> Stream {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(n);
    if waiting_before_the_held_block {
        stream.filter(n - 1000, 4);
    }
    stream.filter(2000, u32::try_from(n - 100).unwrap());
    for _ in 0..waiting_behind {
        stream.filter(n + 1950, 4);
    }
    stream.filled_to(n - 2100);
    stream.literals_to(n + 3000);
    stream
}

fn held_across_the_margin_walked(
    waiting_before_the_held_block: bool,
    waiting_behind: usize,
) -> (Stream, Walked, u64) {
    let mut stream = held_across_the_margin(waiting_before_the_held_block, waiting_behind);
    let archive = one_file(Entry::file("held.bin", &stream.bytes).packed_as(stream.entry_packed()));
    let walked = walked(archive.clone());
    let spent = work_spent_walking(archive);
    (stream, walked, spent)
}

fn work_of_filters_each_visited(visits: u64, filters: u64) -> u64 {
    let work = WorkMeter::unlimited();
    for _ in 0..filters {
        work.charge_decoding(DecodingWork::RarFilterRead { bytes: 0 });
    }
    work.charge_decoding(DecodingWork::Decoded {
        by: Codec::Rar,
        decoded: Decoded {
            symbols: filters,
            bytes_taken: BYTES_A_WAITING_FILTER_IS_PACKED_IN.saturating_mul(filters),
            ..Decoded::default()
        },
    });
    work.charge_decoding(DecodingWork::RarFiltersWalked {
        filters: visits.saturating_mul(filters),
    });
    work.spent()
}

const FILTERS_WAITING_BEHIND: usize = 1000;
const VISITS_A_WAITING_FILTER_NEEDS: u64 = 8;
const BYTES_A_WAITING_FILTER_IS_PACKED_IN: u64 = 6;

#[test]
fn a_release_held_by_an_incomplete_block_walks_the_waiting_filters_again_only_once_it_can_move() {
    let n = SMALLEST_WINDOW;
    let (stream, fewer, fewer_spent) = held_across_the_margin_walked(false, FILTERS_WAITING_BEHIND);
    let (_, more, more_spent) = held_across_the_margin_walked(false, 2 * FILTERS_WAITING_BEHIND);
    let expected = applied(&stream, &[(2000, n + 1900), (n + 1950, n + 1954)]);
    for walked in [&fewer, &more] {
        assert_eq!(walked.parts, std::slice::from_ref(&expected));
        assert!(walked.reached.is_empty(), "{:?}", walked.reached);
    }
    let filters = u64::try_from(FILTERS_WAITING_BEHIND).unwrap();
    assert!(
        more_spent - fewer_spent
            < work_of_filters_each_visited(VISITS_A_WAITING_FILTER_NEEDS, filters),
        "{fewer_spent} then {more_spent}"
    );
}

#[test]
fn a_release_held_behind_a_waiting_filter_walks_again_only_once_that_filter_can_be_placed() {
    let n = SMALLEST_WINDOW;
    let (stream, fewer, fewer_spent) = held_across_the_margin_walked(true, FILTERS_WAITING_BEHIND);
    let (_, more, more_spent) = held_across_the_margin_walked(true, 2 * FILTERS_WAITING_BEHIND);
    let filtered = applied(&stream, &[(n - 1000, n - 996)]);
    let expected = filtered[..n + 2000].to_vec();
    for walked in [&fewer, &more] {
        assert_eq!(walked.parts, std::slice::from_ref(&expected));
        assert!(walked.reached.contains(&Limit::DamagedStructure));
    }
    let filters = u64::try_from(FILTERS_WAITING_BEHIND).unwrap();
    assert!(
        more_spent - fewer_spent
            < work_of_filters_each_visited(VISITS_A_WAITING_FILTER_NEEDS, filters),
        "{fewer_spent} then {more_spent}"
    );
}

const FIRST_SCHEDULED_RELEASE: usize = 0x4_0000 - 4100;

fn delta_one_channel(stored: &[u8], block: std::ops::Range<usize>) -> Vec<u8> {
    let mut filtered = stored.to_vec();
    let mut previous = 0u8;
    for at in block {
        previous = previous.wrapping_sub(stored[at]);
        filtered[at] = previous;
    }
    filtered
}

fn delta_filter(start: u32, length: u32) -> Token {
    Token::Filter {
        start,
        length,
        kind: FilterKind::Delta { channels: 1 },
    }
}

fn two_filters_out_of_order(stored: &[u8], later_start: u32) -> Walked {
    let mut tokens = vec![delta_filter(later_start, 16)];
    tokens.extend(literals(&stored[..10]));
    tokens.push(delta_filter(0, 16));
    tokens.extend(literals(&stored[10..]));
    walked(one_file(
        Entry::file("out-of-order.bin", stored).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ))
}

#[test]
fn a_filter_whose_start_the_release_already_passed_is_not_applied() {
    let stored = noise(300, 52);
    let walked = two_filters_out_of_order(&stored, 200);
    assert_eq!(walked.parts, [delta_one_channel(&stored, 200..216)]);
}

#[test]
fn a_release_between_two_filters_emitted_out_of_order_applies_both() {
    let later = FIRST_SCHEDULED_RELEASE + 100;
    let stored = noise(later + 200, 53);
    let walked = two_filters_out_of_order(&stored, u32::try_from(later).unwrap());
    let expected = delta_one_channel(&delta_one_channel(&stored, 10..26), later..later + 16);
    assert_eq!(walked.parts, [expected]);
}

#[test]
fn bytes_a_damaged_block_header_left_unreleased_open_the_next_solid_file() {
    let first = noise(20, 54);
    let first_packed = compressed_blocks(&[Block::of(literals(&first)).not_last()]);
    let mut second = first.clone();
    second.extend_from_slice(b"WXYZ");
    let walked = walked(
        Archive::new(
            Format::Rar5,
            &[
                Entry::file("first.bin", &first).packed_as(first_packed),
                Entry::file("second.bin", &second)
                    .packed_as(compressed_blocks(&[Block::of(literals(b"WXYZ"))]))
                    .solid(),
            ],
        )
        .bytes(),
    );
    let written: Vec<_> = walked
        .parts
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect();
    assert_eq!(written, [second]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn bytes_held_back_for_an_incomplete_filtered_block_open_the_next_solid_file() {
    let first = noise(16, 46);
    let mut first_tokens = vec![delta_filter(8, 32)];
    first_tokens.extend(literals(&first));
    let mut second = first[8..].to_vec();
    second.extend_from_slice(b"WXYZ");
    let walked = walked(
        Archive::new(
            Format::Rar5,
            &[
                Entry::file("first.bin", &first)
                    .packed_as(compressed_blocks(&[Block::of(first_tokens)])),
                Entry::file("second.bin", &second)
                    .packed_as(compressed_blocks(&[Block::of(literals(b"WXYZ"))]))
                    .solid(),
            ],
        )
        .bytes(),
    );
    assert_eq!(walked.parts, [first[..8].to_vec(), second]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

fn declared_shorter_then_continued(first: &[u8], declared: usize) -> Walked {
    let second_packed = compressed_blocks(&[Block::of(vec![Token::Match {
        length: 5,
        distance: 5,
    }])]);
    walked(
        Archive::new(
            Format::Rar5,
            &[
                Entry::file("first.bin", first)
                    .packed_as(compressed_blocks(&[Block::of(literals(first))]))
                    .declaring(u64::try_from(declared).unwrap()),
                Entry::file("second.bin", &[0; 5])
                    .packed_as(second_packed)
                    .solid(),
            ],
        )
        .bytes(),
    )
}

#[test]
fn a_short_file_declared_smaller_is_decoded_whole_and_the_next_solid_file_follows_it() {
    let first = noise(20, 47);
    let walked = declared_shorter_then_continued(&first, 10);
    assert_eq!(walked.parts, [first[..10].to_vec(), first[15..20].to_vec()]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn decoding_stops_at_the_first_scheduled_release_past_the_declared_size() {
    let first = noise(FIRST_SCHEDULED_RELEASE + 0x100, 147);
    let walked = declared_shorter_then_continued(&first, 10);
    assert_eq!(
        walked.parts,
        [
            first[..10].to_vec(),
            first[FIRST_SCHEDULED_RELEASE - 5..FIRST_SCHEDULED_RELEASE].to_vec()
        ]
    );
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

const SMALLEST_WINDOW: usize = 0x4_0000;
const FAR_BACK: u64 = 0x1_0001;
const DOUBLE_THE_SMALLEST_WINDOW: u64 = 2;
const FOUR_TIMES_THE_SMALLEST_WINDOW: u64 = 3;

struct Stream {
    window: usize,
    tokens: Vec<Token>,
    bytes: Vec<u8>,
}

impl Stream {
    const fn in_a_window_of(window: usize) -> Self {
        Self {
            window,
            tokens: Vec::new(),
            bytes: Vec::new(),
        }
    }

    fn literals_to(&mut self, end: usize) {
        let fresh = noise(
            end - self.bytes.len(),
            0x5eed ^ u64::try_from(self.bytes.len()).unwrap(),
        );
        self.tokens.extend(literals(&fresh));
        self.bytes.extend(fresh);
    }

    fn literal_text(&mut self, text: &[u8]) {
        self.tokens.extend(literals(text));
        self.bytes.extend_from_slice(text);
    }

    fn copy(&mut self, length: usize, distance: u64) {
        self.tokens.push(Token::Match { length, distance });
        let back = usize::try_from(distance).unwrap() % self.window;
        for _ in 0..length {
            self.bytes.push(self.bytes[self.bytes.len() - back]);
        }
    }

    fn filled_to(&mut self, end: usize) {
        let far = usize::try_from(FAR_BACK).unwrap();
        while self.bytes.len() < end {
            let left = end - self.bytes.len();
            if self.bytes.len() < far {
                self.literals_to(end.min(far));
            } else if left < 4 {
                self.literals_to(end);
            } else {
                self.copy(left.min(4000), FAR_BACK);
            }
        }
    }

    fn filter(&mut self, start: usize, length: u32) {
        self.tokens
            .push(delta_filter(u32::try_from(start).unwrap(), length));
    }

    fn entry_packed(&mut self) -> Vec<u8> {
        compressed_blocks(&[Block::of(std::mem::take(&mut self.tokens))])
    }
}

fn applied(stream: &Stream, blocks: &[(usize, usize)]) -> Vec<u8> {
    blocks
        .iter()
        .fold(stream.bytes.clone(), |bytes, &(start, end)| {
            delta_one_channel(&bytes, start..end)
        })
}

fn joined(bytes: &[u8], spans: &[std::ops::Range<usize>]) -> Vec<u8> {
    spans
        .iter()
        .flat_map(|span| bytes[span.clone()].to_vec())
        .collect()
}

fn held_block_lapped_by_a_window(second_filter: impl FnOnce(&mut Stream)) -> Stream {
    let window = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(window);
    stream.filter(2000, u32::try_from(window - 4000).unwrap());
    stream.filled_to(window - 4100);
    stream.copy(2000, FAR_BACK);
    stream.copy(4100, FAR_BACK + u64::try_from(window).unwrap());
    second_filter(&mut stream);
    stream
}

fn released_after_the_lap(mut stream: Stream) -> (Stream, Walked) {
    let window = stream.window;
    stream.filled_to(2 * window - 2101);
    stream.copy(3000, FAR_BACK);
    stream.literals_to(2 * window + 1000);
    let packed = stream.entry_packed();
    let walked = walked(one_file(
        Entry::file("lapped.bin", &stream.bytes).packed_as(packed),
    ));
    (stream, walked)
}

fn first_then_solid_wxyz(
    mut stream: Stream,
    first: Entry,
    (second_dictionary, second_declared): (u64, usize),
) -> Walked {
    stream.literal_text(b"WXYZ");
    let second_packed = stream.entry_packed();
    walked(
        Archive::new(
            Format::Rar5,
            &[
                first,
                Entry::file("second.bin", &vec![0; second_declared])
                    .packed_as(second_packed)
                    .with_a_dictionary_of(second_dictionary)
                    .solid(),
            ],
        )
        .bytes(),
    )
}

#[test]
fn a_held_block_lapped_by_decoding_is_applied_to_the_latest_bytes_at_its_positions() {
    let (stream, walked) = released_after_the_lap(held_block_lapped_by_a_window(|_| {}));
    let n = stream.window;
    let filtered = applied(&stream, &[(n + 2000, 2 * n - 2000)]);
    assert_eq!(
        walked.parts,
        [joined(&filtered, &[0..2000, n + 2000..2 * n + 1000])]
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

fn lapped_then_solid(end_past_the_lap: usize) -> (Stream, Walked) {
    let second_declared = end_past_the_lap + 4;
    let mut stream = held_block_lapped_by_a_window(|_| {});
    let n = stream.window;
    stream.literals_to(n + 2000 + end_past_the_lap);
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    let walked = first_then_solid_wxyz(
        Stream {
            window: n,
            tokens: Vec::new(),
            bytes: stream.bytes.clone(),
        },
        first,
        (0, second_declared),
    );
    (stream, walked)
}

#[test]
fn decoding_exactly_one_window_past_a_held_block_passes_over_every_byte_since_it() {
    let (stream, walked) = lapped_then_solid(0);
    assert_eq!(
        walked.parts,
        [stream.bytes[..2000].to_vec(), b"WXYZ".to_vec()]
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_block_held_after_a_lap_opens_the_next_solid_file_with_the_bytes_decoded_since() {
    let (stream, walked) = lapped_then_solid(50);
    let n = stream.window;
    let mut second = stream.bytes[n + 2000..n + 2050].to_vec();
    second.extend_from_slice(b"WXYZ");
    assert_eq!(walked.parts, [stream.bytes[..2000].to_vec(), second]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

fn lapped_with_a_second_filter(emitted_past_the_lap: usize, start: usize) -> (Stream, Walked) {
    released_after_the_lap(held_block_lapped_by_a_window(|stream| {
        let n = stream.window;
        stream.literals_to(n + 2000 + emitted_past_the_lap);
        stream.filter(start, 16);
    }))
}

#[test]
fn a_filter_emitted_exactly_one_window_past_the_released_offset_is_not_passed_over() {
    let n = SMALLEST_WINDOW;
    let (stream, walked) = lapped_with_a_second_filter(0, n - 3000);
    let filtered = applied(
        &stream,
        &[(n + 2000, 2 * n - 2000), (2 * n - 1000, 2 * n - 984)],
    );
    assert_eq!(
        walked.parts,
        [joined(&filtered, &[0..2000, n + 2000..2 * n + 1000])]
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn unreleased_bytes_are_counted_modulo_the_window_for_a_filter_aimed_a_window_ahead() {
    let n = SMALLEST_WINDOW;
    let (stream, walked) = lapped_with_a_second_filter(100, n - 3100);
    let filtered = applied(
        &stream,
        &[(n + 2000, 2 * n - 2000), (2 * n - 1000, 2 * n - 984)],
    );
    assert_eq!(
        walked.parts,
        [joined(&filtered, &[0..2000, n + 2000..2 * n + 1000])]
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_filter_aimed_a_window_past_the_unreleased_bytes_is_passed_over_at_its_first_release() {
    let n = SMALLEST_WINDOW;
    let (stream, walked) = lapped_with_a_second_filter(100, 2 * n - 3100);
    let filtered = applied(&stream, &[(n + 2000, 2 * n - 2000)]);
    assert_eq!(
        walked.parts,
        [joined(&filtered, &[0..2000, n + 2000..2 * n + 1000])]
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn an_exemption_ends_at_a_release_whose_span_from_its_first_released_offset_holds_the_position() {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(n);
    stream.literals_to(100);
    stream.filter(10, 16);
    stream.literals_to(200);
    stream.filter(n - 150, 16);
    stream.filled_to(n - 4100);
    stream.filled_to(n + 200);
    let packed = stream.entry_packed();
    let walked = walked(one_file(
        Entry::file("exempt.bin", &stream.bytes).packed_as(packed),
    ));
    assert_eq!(
        walked.parts,
        [applied(&stream, &[(110, 126), (n + 50, n + 66)])]
    );
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_filter_aimed_exactly_a_window_past_the_first_unreleased_byte_leaves_that_byte_plain() {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(n);
    stream.literals_to(200);
    stream.filter(n - 200, 16);
    stream.filled_to(n - 4100);
    stream.filled_to(n + 200);
    let packed = stream.entry_packed();
    let walked = walked(one_file(
        Entry::file("aimed.bin", &stream.bytes).packed_as(packed),
    ));
    assert_eq!(walked.parts, [applied(&stream, &[(n, n + 16)])]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_filter_passed_over_is_considered_again_after_a_release_an_earlier_filter_held() {
    let n = SMALLEST_WINDOW;
    let held = 100..n - 1900;
    let mut stream = Stream::in_a_window_of(n);
    stream.literals_to(held.start);
    stream.filter(0, u32::try_from(held.len()).unwrap());
    stream.filter(n - 50, 16);
    stream.filled_to(n - 4100);
    stream.filled_to(n + 200);
    let packed = stream.entry_packed();
    let walked = walked(one_file(
        Entry::file("held.bin", &stream.bytes).packed_as(packed),
    ));
    assert_eq!(
        walked.parts,
        [applied(
            &stream,
            &[(held.start, held.end), (n + 50, n + 66)]
        )]
    );
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_grown_solid_window_schedules_its_next_release_a_whole_larger_window_on() {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(2 * n);
    stream.literals_to(100);
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    stream.filter(n + 0x100, 16);
    stream.filter(5, 16);
    stream.filled_to(100 + n - 4100);
    stream.filled_to(100 + n + 0x200);
    let second_packed = stream.entry_packed();
    let walked = walked(
        Archive::new(
            Format::Rar5,
            &[
                first,
                Entry::file("second.bin", &stream.bytes[100..])
                    .packed_as(second_packed)
                    .with_a_dictionary_of(DOUBLE_THE_SMALLEST_WINDOW)
                    .solid(),
            ],
        )
        .bytes(),
    );
    let filtered = applied(&stream, &[(100 + n + 0x100, 100 + n + 0x110)]);
    assert_eq!(
        walked.parts,
        [stream.bytes[..100].to_vec(), filtered[100..].to_vec()]
    );
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

fn held_then_grown(
    first_length: usize,
    held_from: usize,
    second_declared: usize,
) -> (Stream, Walked) {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(n);
    stream.filter(held_from, 1000);
    stream.filled_to(first_length);
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    let walked = first_then_solid_wxyz(
        Stream {
            window: n,
            tokens: Vec::new(),
            bytes: stream.bytes.clone(),
        },
        first,
        (DOUBLE_THE_SMALLEST_WINDOW, second_declared),
    );
    (stream, walked)
}

fn held_across_the_smaller_window_then_grown(damaged_between: bool) -> (Vec<u8>, PartsWithLimits) {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(n);
    stream.filter(n - 100, 1000);
    stream.filled_to(n + 50);
    let mut entries =
        vec![Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed())];
    if damaged_between {
        entries.push(
            Entry::file("damaged.bin", b"")
                .packed_as(Vec::new())
                .with_a_dictionary_of(DOUBLE_THE_SMALLEST_WINDOW)
                .solid(),
        );
    }
    let decoded_before = stream.bytes.clone();
    stream.literal_text(b"WXYZ");
    entries.push(
        Entry::file("grown.bin", &vec![0; n + 154])
            .packed_as(stream.entry_packed())
            .with_a_dictionary_of(DOUBLE_THE_SMALLEST_WINDOW)
            .solid(),
    );
    let parts = parts_with_their_limits(Archive::new(Format::Rar5, &entries).bytes());
    (decoded_before, parts)
}

fn zeros_then_the_smaller_window_then_wxyz(decoded_before: &[u8]) -> Vec<u8> {
    let n = SMALLEST_WINDOW;
    let mut grown = vec![0; 150];
    grown.extend_from_slice(&decoded_before[50..n + 50]);
    grown.extend_from_slice(b"WXYZ");
    grown
}

#[test]
fn bytes_held_across_a_multiple_of_the_smaller_window_open_a_grown_window_with_zeros_and_are_named()
{
    let n = SMALLEST_WINDOW;
    let (decoded_before, parts) = held_across_the_smaller_window_then_grown(false);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0, decoded_before[..n - 100]);
    assert!(
        parts[0].1.contains(&Limit::DamagedStructure),
        "{:?}",
        parts[0].1
    );
    assert!(
        parts[1].0 == zeros_then_the_smaller_window_then_wxyz(&decoded_before),
        "the grown window's first release differs"
    );
    assert!(
        parts[1].1.contains(&Limit::DamagedStructure),
        "{:?}",
        parts[1].1
    );
}

#[test]
fn a_window_grown_twice_places_its_held_bytes_by_all_the_stream_has_decoded() {
    let n = SMALLEST_WINDOW;
    let twice = 2 * n;
    let mut stream = Stream::in_a_window_of(n);
    stream.filled_to(n);
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    stream.window = twice;
    stream.filter(twice - 100 - stream.bytes.len(), 1000);
    stream.filled_to(twice + 50);
    let grown = Entry::file("grown.bin", &stream.bytes[n..])
        .packed_as(stream.entry_packed())
        .with_a_dictionary_of(DOUBLE_THE_SMALLEST_WINDOW)
        .solid();
    let mut grown_again = vec![0; 150];
    grown_again.extend_from_slice(&stream.bytes[50..]);
    stream.literal_text(b"WXYZ");
    grown_again.extend_from_slice(b"WXYZ");
    let last = Entry::file("grown-again.bin", &grown_again)
        .packed_as(stream.entry_packed())
        .with_a_dictionary_of(FOUR_TIMES_THE_SMALLEST_WINDOW)
        .solid();
    let walked = walked(Archive::new(Format::Rar5, &[first, grown, last]).bytes());
    assert_eq!(walked.parts.len(), 3);
    assert!(
        walked.parts[1] == stream.bytes[n..twice - 100],
        "the bytes before the held block differ"
    );
    assert!(
        walked.parts[2] == grown_again,
        "the first release of the window grown again differs"
    );
}

#[test]
fn a_solid_file_after_a_grown_window_opened_with_zeros_names_nothing_it_did_not_lose() {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(n);
    stream.filter(n - 100, 1000);
    stream.filled_to(n + 50);
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    stream.literal_text(b"WXYZ");
    let grown = Entry::file("grown.bin", &vec![0; n + 154])
        .packed_as(stream.entry_packed())
        .with_a_dictionary_of(DOUBLE_THE_SMALLEST_WINDOW)
        .solid();
    stream.literal_text(b"later solid bytes");
    let later = Entry::file("later.bin", b"later solid bytes")
        .packed_as(stream.entry_packed())
        .with_a_dictionary_of(DOUBLE_THE_SMALLEST_WINDOW)
        .solid();
    let parts = parts_with_their_limits(Archive::new(Format::Rar5, &[first, grown, later]).bytes());
    assert_eq!(parts.len(), 3);
    assert!(
        parts[1].1.contains(&Limit::DamagedStructure),
        "{:?}",
        parts[1].1
    );
    assert_eq!(parts[2].0, b"later solid bytes");
    assert!(parts[2].1.is_empty(), "{:?}", parts[2].1);
}

#[test]
fn zeros_from_a_grown_window_are_named_in_the_file_that_writes_them_after_a_file_that_wrote_nothing()
 {
    let (decoded_before, parts) = held_across_the_smaller_window_then_grown(true);
    let (grown, limits) = parts.last().unwrap();
    assert!(
        *grown == zeros_then_the_smaller_window_then_wxyz(&decoded_before),
        "the grown window's first release differs"
    );
    assert!(limits.contains(&Limit::DamagedStructure), "{limits:?}");
}

fn a_waiting_filter_dropped_at_the_next_solid_file(kind: FilterKind) -> PartsWithLimits {
    let mut stream = Stream::in_a_window_of(SMALLEST_WINDOW);
    stream.tokens.push(Token::Filter {
        start: 100,
        length: 6,
        kind,
    });
    stream.literals_to(16);
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    stream.literals_to(200);
    let second = Entry::file("second.bin", &stream.bytes[16..])
        .packed_as(stream.entry_packed())
        .solid();
    let parts = parts_with_their_limits(Archive::new(Format::Rar5, &[first, second]).bytes());
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0, stream.bytes[..16]);
    assert!(parts[0].1.is_empty(), "{:?}", parts[0].1);
    assert_eq!(parts[1].0, stream.bytes[16..]);
    parts
}

#[test]
fn a_left_out_block_dropped_at_the_next_solid_file_is_written_plain_and_named() {
    let parts = a_waiting_filter_dropped_at_the_next_solid_file(FilterKind::Unknown(5));
    assert!(
        parts[1].1.contains(&Limit::DamagedStructure),
        "{:?}",
        parts[1].1
    );
}

#[test]
fn a_transformed_block_dropped_at_the_next_solid_file_is_written_plain_as_the_reference_does() {
    let parts = a_waiting_filter_dropped_at_the_next_solid_file(FilterKind::Delta { channels: 1 });
    assert!(parts[1].1.is_empty(), "{:?}", parts[1].1);
}

#[test]
fn bytes_held_within_the_smaller_window_open_a_grown_window_as_they_were() {
    let (stream, walked) = held_then_grown(16, 8, 12);
    let mut second = stream.bytes[8..16].to_vec();
    second.extend_from_slice(b"WXYZ");
    assert_eq!(walked.parts, [stream.bytes[..8].to_vec(), second]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

type PartsWithLimits = Vec<(Vec<u8>, Vec<Limit>)>;

fn parts_with_their_limits(archive: Vec<u8>) -> PartsWithLimits {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY);
    let object = Object::held(archive, WorkMeter::unlimited());
    let mut entries = RAR_ARCHIVES.open(object.clone(), &mut opening).unwrap();
    let mut parts = Vec::new();
    loop {
        let mut walking = context(&held, &history, DEFAULT_DECODER_HISTORY);
        let output = entries.next(&mut walking).unwrap();
        let limits = refusals(walking);
        match output {
            Some(ModuleOutput::Part(part)) => parts.push((bytes_of(&object, part.bytes), limits)),
            Some(_) => {}
            None => return parts,
        }
    }
}

#[test]
fn bytes_lost_to_a_lap_and_zeros_from_a_grown_window_are_each_named_though_their_counts_cancel() {
    let n = SMALLEST_WINDOW;
    let mut stream = Stream::in_a_window_of(n);
    stream.filter(2000, 0x40_0000);
    stream.filled_to(2 * n + 500);
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    let decoded_before = stream.bytes.clone();
    stream.literal_text(b"WXYZ");
    let second_packed = stream.entry_packed();
    let second_length = 2 * n - 1500 + 4;
    let parts = parts_with_their_limits(
        Archive::new(
            Format::Rar5,
            &[
                first,
                Entry::file("second.bin", &vec![0; second_length])
                    .packed_as(second_packed)
                    .with_a_dictionary_of(DOUBLE_THE_SMALLEST_WINDOW)
                    .solid(),
            ],
        )
        .bytes(),
    );
    let mut second = vec![0; n - 1500];
    second.extend_from_slice(&decoded_before[n + 500..2 * n + 500]);
    second.extend_from_slice(b"WXYZ");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0, decoded_before[..2000]);
    assert!(
        parts[0].1.contains(&Limit::DamagedStructure),
        "{:?}",
        parts[0].1
    );
    assert_eq!(parts[1].0.len(), second_length);
    assert!(parts[1].0 == second, "the grown window's release differs");
    assert!(
        parts[1].1.contains(&Limit::DamagedStructure),
        "{:?}",
        parts[1].1
    );
}

#[test]
fn a_solid_file_after_a_lapped_one_names_nothing_it_did_not_lose() {
    let mut stream = held_block_lapped_by_a_window(|_| {});
    let first = Entry::file("first.bin", &stream.bytes).packed_as(stream.entry_packed());
    stream.literal_text(b"WXYZ");
    let second_packed = stream.entry_packed();
    let parts = parts_with_their_limits(
        Archive::new(
            Format::Rar5,
            &[
                first,
                Entry::file("second.bin", b"WXYZ")
                    .packed_as(second_packed)
                    .solid(),
            ],
        )
        .bytes(),
    );
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0, stream.bytes[..2000]);
    assert!(
        parts[0].1.contains(&Limit::DamagedStructure),
        "{:?}",
        parts[0].1
    );
    assert_eq!(parts[1].0, b"WXYZ");
    assert!(parts[1].1.is_empty(), "{:?}", parts[1].1);
}

#[test]
fn packed_data_left_after_the_last_block_is_named() {
    let contents = text(4, "a last block before the end of its data");
    let mut packed = compressed(&contents);
    packed.extend_from_slice(b"more packed data the stream never reads");
    let walked = walked(one_file(
        Entry::file("trailing.txt", &contents).packed_as(packed),
    ));
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_symbol_running_past_its_blocks_declared_end_is_decoded_and_named() {
    let contents = text(4, "a block declared one bit short");
    let walked = walked(one_file(
        Entry::file("short-block.txt", &contents)
            .packed_as(with_one_valid_bit_fewer(compressed(&contents))),
    ));
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn tables_running_past_their_blocks_declared_end_are_used_and_named() {
    let contents = b"decoded by the tables of the block before".to_vec();
    let mut packed =
        with_one_valid_bit_fewer(compressed_blocks(&[Block::of(Vec::new()).not_last()]));
    packed.extend(compressed_blocks(&[
        Block::of(literals(&contents)).reusing_the_tables()
    ]));
    let walked = walked(one_file(
        Entry::file("short-tables.txt", &contents).packed_as(packed),
    ));
    assert_eq!(walked.parts, [contents]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_filter_declared_longer_than_4_mib_leaves_its_bytes_plain_and_is_named() {
    let stored = b"keep every one of these bytes".to_vec();
    for kind in [FilterKind::Delta { channels: 1 }, FilterKind::Unknown(5)] {
        let walked = filtered_file(
            &stored,
            Token::Filter {
                start: 4,
                length: 0x40_0001,
                kind,
            },
        );
        assert_eq!(walked.parts, std::slice::from_ref(&stored), "{kind:?}");
        assert!(
            walked.reached.contains(&Limit::DamagedStructure),
            "{kind:?}"
        );
    }
}

#[test]
fn an_x86_call_and_jump_filter_converts_jumps_where_a_call_filter_leaves_them() {
    let mut stored = b"lead".to_vec();
    stored.extend([0xe9, 0x10, 0x00, 0x00, 0x00]);
    stored.extend([0xe8, 0x20, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90]);
    let converted = |kind: FilterKind| {
        filtered_file(
            &stored,
            Token::Filter {
                start: 4,
                length: 14,
                kind,
            },
        )
    };
    let mut calls_only = b"lead".to_vec();
    calls_only.extend([0xe9, 0x10, 0x00, 0x00, 0x00]);
    calls_only.extend([0xe8, 0x20 - 10, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90]);
    let mut calls_and_jumps = b"lead".to_vec();
    calls_and_jumps.extend([0xe9, 0x10 - 5, 0x00, 0x00, 0x00]);
    calls_and_jumps.extend([0xe8, 0x20 - 10, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90]);
    assert_eq!(converted(FilterKind::E8).parts, [calls_only]);
    assert_eq!(converted(FilterKind::E8E9).parts, [calls_and_jumps]);
}

fn archive_the_fuzz_target_builds_from(input: &[u8]) -> Vec<u8> {
    let (settings, packed) = input.split_at(RAR5_SETTINGS_BYTES);
    rar5_archive_from(settings.try_into().unwrap(), packed)
}

#[test]
fn the_fuzz_seeds_reach_decoding_filters_a_solid_continuation_a_comment_and_a_chain_of_growing_dictionaries()
 {
    let filters = walked(archive_the_fuzz_target_builds_from(include_bytes!(
        "../../../fuzz/seeds/rar5_compressed_files/decoded_filters"
    )));
    let mut filtered = b"lead".to_vec();
    filtered.extend([0xe8, 0x10 - 5, 0, 0, 0, 0x90, 0x90, 0x90]);
    filtered.extend([0xff, 0xfb, 0xfd, 0xf5, 0xfa, 0xee, 0xf6, 0xe6]);
    assert_eq!(filters.parts, [filtered]);
    assert!(filters.reached.is_empty(), "{:?}", filters.reached);

    let solid = walked(archive_the_fuzz_target_builds_from(include_bytes!(
        "../../../fuzz/seeds/rar5_compressed_files/solid_continuation"
    )));
    let first = b"seed: the first entry decodes to these bytes.".to_vec();
    let mut second = first[..20].to_vec();
    second.extend((0..42).map(|at| b"then the solid entry adds its own"[at % 33]));
    assert_eq!(solid.parts, [first, second]);
    assert!(solid.reached.is_empty(), "{:?}", solid.reached);

    let commented = walked(archive_the_fuzz_target_builds_from(include_bytes!(
        "../../../fuzz/seeds/rar5_compressed_files/compressed_comment"
    )));
    let mut comment = b"a compressed comment before the file".to_vec();
    comment.push(0);
    let file = b"the file after its comment, text...".to_vec();
    assert_eq!(commented.parts, [comment, file]);
    assert!(commented.reached.is_empty(), "{:?}", commented.reached);

    let chain = walked(archive_the_fuzz_target_builds_from(include_bytes!(
        "../../../fuzz/seeds/rar5_compressed_files/solid_chain_of_growing_dictionaries"
    )));
    let first = b"window one: the first entry's bytes, kept in the window.".to_vec();
    let mut second = first[..20].to_vec();
    second.extend_from_slice(b"-second-entry-adds-xxxxxxxxxxxxxxxxxxxxxxxxxxxx");
    let mut third = second[37..49].to_vec();
    third.extend_from_slice(b"-third-entry-adds-yyyyyyyyyyyyyyyyyyyyyyyyyyyyy");
    assert_eq!(chain.parts, [first, second, third]);
    assert!(chain.reached.is_empty(), "{:?}", chain.reached);
}

struct FaultDeferredToTheFinish {
    faults_recorded: Rc<std::cell::Cell<usize>>,
}

struct FaultedProduction {
    faults_recorded: Rc<std::cell::Cell<usize>>,
    fault_pending: bool,
}

impl ByteStore for FaultDeferredToTheFinish {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(FaultedProduction {
            faults_recorded: Rc::clone(&self.faults_recorded),
            fault_pending: false,
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for FaultedProduction {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        if !bytes.is_empty() {
            self.fault_pending = true;
        }
        Ok(())
    }

    fn length(&self) -> u64 {
        0
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        [0u8; 0].as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        if self.fault_pending {
            Err(&PENDING_FAULT)
        } else {
            Ok(())
        }
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        if self.fault_pending {
            self.faults_recorded.set(self.faults_recorded.get() + 1);
        }
        Rc::new(Kept(Vec::new()))
    }
}

#[test]
fn a_store_fault_on_a_files_first_write_reaches_the_store_when_the_file_is_finished() {
    let contents = text(4, "a file whose store faults");
    let store = FaultDeferredToTheFinish {
        faults_recorded: Rc::new(std::cell::Cell::new(0)),
    };
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let in_the_store = |held, history| {
        context(held, history, DEFAULT_DECODER_HISTORY).keeping_produced_bytes_in(&store)
    };
    let archive = one_file(Entry::file("faulted.txt", &contents).packed_as(compressed(&contents)));
    let object = Object::held(archive, WorkMeter::unlimited());
    let mut entries = RAR_ARCHIVES
        .open(object, &mut in_the_store(&held, &history))
        .unwrap();
    while entries
        .next(&mut in_the_store(&held, &history))
        .unwrap()
        .is_some()
    {}
    assert_eq!(store.faults_recorded.get(), 1);
}

fn faults_recorded_walking_within(
    archive: &[u8],
    work: &WorkMeter,
) -> (usize, Result<(), ModuleError>) {
    let store = FaultDeferredToTheFinish {
        faults_recorded: Rc::new(std::cell::Cell::new(0)),
    };
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let in_the_store = |held, history| {
        context(held, history, DEFAULT_DECODER_HISTORY).keeping_produced_bytes_in(&store)
    };
    let object = Object::held(archive.to_vec(), work.clone());
    let walk = (|| {
        let mut entries = RAR_ARCHIVES.open(object, &mut in_the_store(&held, &history))?;
        while entries.next(&mut in_the_store(&held, &history))?.is_some() {}
        Ok(())
    })();
    (store.faults_recorded.get(), walk)
}

#[test]
fn a_store_fault_reaches_the_store_when_decoding_then_runs_out_of_work() {
    let contents = noise(1024 * 1024, 836);
    let archive = one_file(
        Entry::file("faulted.bin", &contents)
            .packed_as(compressed_blocks(&[Block::of(literals(&contents))])),
    );
    let whole = WorkMeter::unlimited();
    let (faults, walk) = faults_recorded_walking_within(&archive, &whole);
    assert!(walk.is_ok(), "{walk:?}");
    assert_eq!(faults, 1);
    let (faults, walk) =
        faults_recorded_walking_within(&archive, &WorkMeter::allowing(whole.spent() * 9 / 10));
    assert!(
        matches!(walk, Err(ModuleError::Input(InputError::WorkSpent))),
        "{walk:?}"
    );
    assert_eq!(faults, 1);
}

#[test]
fn a_left_out_block_passed_over_in_an_archives_last_file_is_written_plain_and_named() {
    let stored = noise(300, 352);
    let mut tokens = vec![delta_filter(200, 16)];
    tokens.extend(literals(&stored[..10]));
    tokens.push(Token::Filter {
        start: 0,
        length: 16,
        kind: FilterKind::Unknown(4),
    });
    tokens.extend(literals(&stored[10..]));
    let walked = walked(one_file(
        Entry::file("passed-over.bin", &stored).packed_as(compressed_blocks(&[Block::of(tokens)])),
    ));
    assert_eq!(walked.parts, [delta_one_channel(&stored, 200..216)]);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_declared_size_read_as_negative_writes_no_filtered_block() {
    let stored = b"lead and a filtered block".to_vec();
    let mut tokens = vec![delta_filter(4, 8)];
    tokens.extend(literals(&stored));
    let walked = walked(one_file(
        Entry::file("negative.bin", &stored)
            .packed_as(compressed_blocks(&[Block::of(tokens)]))
            .declaring(1 << 63),
    ));
    assert!(walked.parts.iter().all(Vec::is_empty), "{:?}", walked.parts);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

fn a_block_from_the_start(block_length: usize, decoded: usize) -> (Stream, Vec<u8>) {
    let mut stream = Stream::in_a_window_of(SMALLEST_WINDOW);
    if block_length > 0 {
        stream.filter(0, u32::try_from(block_length).unwrap());
    }
    stream.filled_to(decoded);
    let packed = stream.entry_packed();
    (stream, packed)
}

fn one_window_file(block_length: usize, decoded: usize) -> (Stream, PartsWithLimits) {
    let (stream, packed) = a_block_from_the_start(block_length, decoded);
    let parts = parts_with_their_limits(one_file(
        Entry::file("window.bin", &stream.bytes).packed_as(packed),
    ));
    (stream, parts)
}

#[test]
fn a_block_of_a_whole_window_complete_at_the_end_is_passed_over_and_named() {
    let (stream, packed) = a_block_from_the_start(SMALLEST_WINDOW, SMALLEST_WINDOW);
    let walked = walked(one_file(
        Entry::file("window.bin", &stream.bytes).packed_as(packed),
    ));
    assert!(
        walked.parts.iter().all(Vec::is_empty),
        "{}",
        walked.parts.len()
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_block_one_short_of_a_window_with_a_whole_window_decoded_is_passed_over_and_named() {
    let (stream, packed) = a_block_from_the_start(SMALLEST_WINDOW - 1, SMALLEST_WINDOW);
    let walked = walked(one_file(
        Entry::file("window.bin", &stream.bytes).packed_as(packed),
    ));
    assert!(
        walked.parts.iter().all(Vec::is_empty),
        "{}",
        walked.parts.len()
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn a_block_one_short_of_a_window_complete_at_the_end_is_written_filtered() {
    let (stream, parts) = one_window_file(SMALLEST_WINDOW - 1, SMALLEST_WINDOW - 1);
    assert_eq!(parts.len(), 1);
    assert!(
        parts[0].0 == applied(&stream, &[(0, SMALLEST_WINDOW - 1)]),
        "the filtered block differs"
    );
    assert!(parts[0].1.is_empty(), "{:?}", parts[0].1);
}

#[test]
fn a_whole_window_of_plain_bytes_is_written_whole() {
    let (stream, parts) = one_window_file(0, SMALLEST_WINDOW);
    assert_eq!(parts.len(), 1);
    assert!(parts[0].0 == stream.bytes, "the plain bytes differ");
    assert!(parts[0].1.is_empty(), "{:?}", parts[0].1);
}

#[test]
fn a_whole_window_passed_over_carries_nothing_into_the_next_solid_file() {
    let (mut stream, packed) = a_block_from_the_start(SMALLEST_WINDOW, SMALLEST_WINDOW);
    let first = Entry::file("window.bin", &stream.bytes).packed_as(packed);
    stream.literal_text(b"WXYZ");
    let parts = parts_with_their_limits(
        Archive::new(
            Format::Rar5,
            &[
                first,
                Entry::file("second.bin", b"WXYZ")
                    .packed_as(stream.entry_packed())
                    .solid(),
            ],
        )
        .bytes(),
    );
    let (last, limits) = parts.last().unwrap();
    assert_eq!(last, b"WXYZ");
    assert!(limits.is_empty(), "{limits:?}");
}

#[test]
fn a_last_block_ending_in_the_byte_past_its_packed_data_is_named() {
    let (contents, packed) = (1..40)
        .map(|lines| {
            let contents = text(lines, "a block ending past its data");
            let packed = compressed(&contents);
            (contents, packed)
        })
        .find(|(_, packed)| packed[0] & 7 != 7)
        .unwrap();
    let short = packed[..packed.len() - 1].to_vec();
    let walked = walked(one_file(
        Entry::file("past-the-data.txt", &contents).packed_as(short),
    ));
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

fn work_spent_growing_from_the_smallest_window(dictionary_shift: u64) -> u64 {
    let archive = Archive::new(
        Format::Rar5,
        &[
            Entry::file("first", b"x").packed_as(compressed(b"x")),
            Entry::file("grown", b"y")
                .packed_as(compressed(b"y"))
                .with_a_dictionary_of(dictionary_shift)
                .solid(),
        ],
    )
    .bytes();
    let work = WorkMeter::unlimited();
    walked_with_work(archive, &work).unwrap();
    work.spent()
}

#[test]
fn growing_into_a_larger_window_is_charged_for_the_whole_larger_window() {
    let without_growth = work_spent_growing_from_the_smallest_window(0);
    let to_512_kib = work_spent_growing_from_the_smallest_window(2);
    let whole_larger_window = WorkMeter::unlimited();
    whole_larger_window.charge_bytes(debar_matching::ByteWork::Decoded, 512 * 1024);
    assert!(
        to_512_kib - without_growth >= whole_larger_window.spent(),
        "{without_growth} then {to_512_kib}"
    );
}

fn with_an_encryption_record(entry: Entry, version: u64) -> Walked {
    let entry = if version == 0 {
        entry.encrypted()
    } else {
        entry.encrypted_by_an_unknown_version()
    };
    walked(one_file(entry))
}

#[test]
fn a_compressed_file_with_an_encryption_record_of_an_unknown_version_is_decoded_naming_nothing() {
    let contents = text(6, "a compressed file with an unknown encryption version");
    let walked = with_an_encryption_record(
        Entry::file("unknown.txt", &contents).packed_as(compressed(&contents)),
        1,
    );
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_stored_file_with_an_encryption_record_of_an_unknown_version_is_scanned_raw_naming_nothing() {
    let contents = text(6, "a stored file with an unknown encryption version");
    let walked = with_an_encryption_record(Entry::file("unknown.txt", &contents), 1);
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_file_with_an_encryption_record_of_version_0_is_encrypted_and_not_scanned() {
    let contents = text(6, "an encrypted file");
    let walked = with_an_encryption_record(
        Entry::file("encrypted.txt", &contents).packed_as(compressed(&contents)),
        0,
    );
    assert!(walked.parts.is_empty(), "{:?}", walked.parts.len());
    assert!(
        walked.reached.contains(&Limit::Encrypted),
        "{:?}",
        walked.reached
    );
}

fn work_spent_on(stored: &[u8], filter: Option<Token>) -> u64 {
    let mut tokens: Vec<Token> = filter.into_iter().collect();
    tokens.extend(literals(stored));
    let work = WorkMeter::unlimited();
    walked_with_work(
        one_file(
            Entry::file("block.bin", stored).packed_as(compressed_blocks(&[Block::of(tokens)])),
        ),
        &work,
    )
    .unwrap();
    work.spent()
}

#[test]
fn a_filtered_block_is_charged_for_its_transform_as_well_as_its_decoding() {
    let stored = noise(4096, 4096);
    let plain = work_spent_on(&stored, None);
    let filtered = work_spent_on(&stored, Some(delta_filter(0, 4096)));
    let the_transform = WorkMeter::unlimited();
    the_transform.charge_bytes(debar_matching::ByteWork::Decoded, 4096);
    assert!(
        filtered - plain >= the_transform.spent(),
        "{plain} then {filtered}"
    );
}

#[test]
fn the_last_dictionary_and_version_set_on_an_entry_win() {
    let entry = Entry::file("x", b"x")
        .solid()
        .with_a_dictionary_of(1)
        .with_a_dictionary_of(2)
        .of_algorithm_version(1)
        .of_algorithm_version(0);
    assert_eq!(entry.compression_information, (2 << 10) | 0x40);
}

#[test]
fn the_rar_4_writer_keeps_a_compressed_placeholder() {
    let archive = Archive::new(
        Format::Rar4,
        &[Entry::file("x", b"stored as is").compressed()],
    )
    .bytes();
    assert!(archive.windows(12).any(|window| window == b"stored as is"));
}

#[test]
#[should_panic(expected = "a method fits three bits")]
fn a_comment_method_that_does_not_fit_three_bits_is_refused_by_the_builder() {
    let _ = Archive::new(Format::Rar5, &[]).with_comment_flagged_as_a_directory_by_method(b"x", 8);
}

fn work_spent_on_empty_blocks_reusing_the_tables(empty_blocks: usize) -> u64 {
    let contents = b"the one literal block".to_vec();
    let mut blocks = vec![Block::of(literals(&contents)).not_last()];
    blocks.extend(
        std::iter::repeat_with(|| Block::of(Vec::new()).reusing_the_tables().not_last())
            .take(empty_blocks),
    );
    blocks.push(Block::of(Vec::new()).reusing_the_tables());
    let work = WorkMeter::unlimited();
    walked_with_work(
        one_file(Entry::file("blocks.bin", &contents).packed_as(compressed_blocks(&blocks))),
        &work,
    )
    .unwrap();
    work.spent()
}

#[test]
fn every_block_is_charged_a_fixed_share_of_work_though_it_reuses_the_tables_and_writes_nothing() {
    let one_block = WorkMeter::unlimited();
    one_block.charge_setup(debar_matching::SetupWork::RarBlock);
    let few = work_spent_on_empty_blocks_reusing_the_tables(0);
    let many = work_spent_on_empty_blocks_reusing_the_tables(100);
    assert!(
        many - few >= 100 * one_block.spent(),
        "{few} then {many}, a block {}",
        one_block.spent()
    );
}

#[test]
fn a_smaller_window_declared_between_solid_files_does_not_shrink_the_window_held_while_the_next_grows()
 {
    let archive = Archive::new(
        Format::Rar5,
        &[
            Entry::file("eight", b"8 MiB window")
                .packed_as(compressed(b"8 MiB window"))
                .with_a_dictionary_of(6),
            Entry::file("four", b"4 MiB window")
                .packed_as(compressed(b"4 MiB window"))
                .with_a_dictionary_of(5)
                .solid(),
            Entry::file("sixteen", b"16 MiB window")
                .packed_as(compressed(b"16 MiB window"))
                .with_a_dictionary_of(7)
                .solid(),
        ],
    )
    .bytes();
    let refused = walked_within(archive.clone(), 20 * 1024 * 1024);
    assert_eq!(
        refused.parts,
        [b"8 MiB window".to_vec(), b"4 MiB window".to_vec()]
    );
    assert!(
        refused.reached.contains(&Limit::LargestDecoderHistory),
        "{:?}",
        refused.reached
    );
    let held = walked_within(archive, 24 * 1024 * 1024);
    assert_eq!(held.parts.len(), 3);
    assert!(held.reached.is_empty(), "{:?}", held.reached);
}

#[test]
fn no_decoder_memory_admits_a_solid_window_growing_from_512_mib_to_1_gib() {
    let archive = Archive::new(
        Format::Rar5,
        &[
            Entry::file("half", b"512 MiB window")
                .packed_as(compressed(b"512 MiB window"))
                .with_a_dictionary_of(12),
            Entry::file("whole", b"1 GiB window")
                .packed_as(compressed(b"1 GiB window"))
                .with_a_dictionary_of(13)
                .solid(),
        ],
    )
    .bytes();
    let walked = walked_within(archive, 1024 * 1024 * 1024);
    assert_eq!(walked.parts, [b"512 MiB window".to_vec()]);
    assert_eq!(walked.reached, [Limit::LargestDecoderHistory]);
}

#[test]
fn a_file_after_one_whose_larger_window_is_refused_reads_zeros_where_the_earlier_window_was() {
    let earlier = noise(100, 557);
    let mut tokens = literals(b"0123456789");
    tokens.push(Token::Match {
        length: 10,
        distance: 0x4_0000 - 80,
    });
    let mut after = b"0123456789".to_vec();
    after.extend([0; 10]);
    let archive = Archive::new(
        Format::Rar5,
        &[
            Entry::file("earlier.bin", &earlier).packed_as(compressed(&earlier)),
            Entry::file("refused.bin", b"needs a larger window")
                .packed_as(compressed(b"needs a larger window"))
                .with_a_dictionary_of(2),
            Entry::file("after.bin", &after).packed_as(compressed_blocks(&[Block::of(tokens)])),
        ],
    )
    .bytes();
    let walked = walked_within(archive, 0x4_0000 + 0x1000);
    assert_eq!(walked.parts, [earlier, after]);
    assert_eq!(walked.reached, [Limit::LargestDecoderHistory]);
}

struct RefusingPast(u64);

struct RefusedPast {
    kept: Vec<u8>,
    most: u64,
}

impl ByteStore for RefusingPast {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(RefusedPast {
            kept: Vec::new(),
            most: self.0,
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for RefusedPast {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        if u64::try_from(self.kept.len() + bytes.len()).unwrap() > self.most {
            return Err(StoreError::Refused(Limit::SpillSpace));
        }
        self.kept.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.kept.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.kept.as_slice().read_at(offset, into)
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(Kept(self.kept))
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }
}

#[test]
fn a_file_the_store_refuses_is_not_an_object_and_the_files_after_it_are_walked() {
    let refused = noise(600 * 1024, 397);
    let solid_copy = refused[..1000].to_vec();
    let after = text(4, "a stored file after the refused one");
    let archive = Archive::new(
        Format::Rar5,
        &[
            Entry::file("refused.bin", &refused)
                .packed_as(compressed_blocks(&[Block::of(literals(&refused))]))
                .with_a_dictionary_of(3),
            Entry::file("solid.bin", &solid_copy)
                .packed_as(compressed_blocks(&[Block::of(vec![Token::Match {
                    length: 1000,
                    distance: 600 * 1024,
                }])]))
                .with_a_dictionary_of(3)
                .solid(),
            Entry::file("after.txt", &after),
        ],
    )
    .bytes();
    let walked = walked_keeping_in(archive, DEFAULT_DECODER_HISTORY, &RefusingPast(512 * 1024));
    assert_eq!(walked.parts, [solid_copy, after]);
    assert!(
        walked.reached.contains(&Limit::SpillSpace),
        "{:?}",
        walked.reached
    );
}

fn refusals_walking_with_work_and_a_store(
    archive: Vec<u8>,
    work: &WorkMeter,
    store: &dyn ByteStore,
) -> (Vec<Limit>, Result<(), ModuleError>) {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let in_the_store =
        || context(&held, &history, DEFAULT_DECODER_HISTORY).keeping_produced_bytes_in(store);
    let mut reached = Vec::new();
    let mut opening = in_the_store();
    let opened = RAR_ARCHIVES.open(Object::held(archive, work.clone()), &mut opening);
    reached.extend(refusals(opening));
    let mut entries = match opened {
        Ok(entries) => entries,
        Err(error) => return (reached, Err(error)),
    };
    loop {
        let mut walking = in_the_store();
        let output = entries.next(&mut walking);
        reached.extend(refusals(walking));
        match output {
            Ok(Some(_)) => {}
            Ok(None) => return (reached, Ok(())),
            Err(error) => return (reached, Err(error)),
        }
    }
}

#[test]
fn a_store_refusal_is_named_though_the_work_then_runs_out_within_the_same_file() {
    let contents = noise(1024 * 1024, 411);
    let archive = one_file(
        Entry::file("refused.bin", &contents)
            .packed_as(compressed_blocks(&[Block::of(literals(&contents))])),
    );
    let whole = WorkMeter::unlimited();
    let (reached, walk) =
        refusals_walking_with_work_and_a_store(archive.clone(), &whole, &RefusingPast(0));
    assert!(walk.is_ok(), "{walk:?}");
    assert!(reached.contains(&Limit::SpillSpace), "{reached:?}");
    let (reached, walk) = refusals_walking_with_work_and_a_store(
        archive,
        &WorkMeter::allowing(whole.spent() * 9 / 10),
        &RefusingPast(0),
    );
    assert!(
        matches!(walk, Err(ModuleError::Input(InputError::WorkSpent))),
        "{walk:?}"
    );
    assert!(reached.contains(&Limit::SpillSpace), "{reached:?}");
}

#[test]
fn a_rar_7_distance_past_slot_63_reads_its_extra_bits_and_wraps_within_the_window() {
    let tokens = vec![
        Token::Literal(b'a'),
        Token::Literal(b'b'),
        Token::Literal(b'c'),
        Token::Match {
            length: 6,
            distance: (1 << 33) + 1,
        },
        Token::Literal(b'x'),
        Token::Literal(b'y'),
    ];
    let contents = b"abcccccccxy".to_vec();
    let archive = one_file(
        Entry::file("a.txt", &contents)
            .packed_as(compressed_blocks(&[
                Block::of(tokens).with_extended_distances()
            ]))
            .of_algorithm_version(1),
    );
    let walked = walked_scanning_unproved_extra_content(archive.clone(), true);
    assert_eq!(walked.parts, [contents]);
    assert_eq!(walked.reached, [Limit::NotBuilt]);
    let without_room = walked_scanning_unproved_extra_content(archive, false);
    assert!(without_room.parts.is_empty(), "{:?}", without_room.parts);
    assert_eq!(without_room.reached, [Limit::ExtraSize, Limit::NotBuilt]);
}

#[test]
fn a_rar_7_dictionary_above_a_gibibyte_is_held_whole_or_names_the_limit() {
    let contents = text(20, "a RAR 7 file with a two gibibyte dictionary");
    let archive = one_file(
        Entry::file("a.txt", &contents)
            .packed_as(compressed_blocks(&[
                Block::of(literals(&contents)).with_extended_distances()
            ]))
            .with_a_dictionary_of(14)
            .of_algorithm_version(1),
    );
    let one_gibibyte = 0x4000_0000;
    let refused = walked_scanning_unproved_extra_content_within(archive, true, one_gibibyte);
    assert!(refused.parts.is_empty(), "{:?}", refused.parts);
    assert!(
        refused.reached.contains(&Limit::LargestDecoderHistory),
        "{:?}",
        refused.reached
    );
}

const CUT_COMMENT: &[u8] = b"MARK-START comment text that runs on to MARK-END";
const LITERALS_BEFORE_THE_CUT: usize = 18;
const FILE_AFTER_THE_COMMENT: &[u8] = b"the file after the comment";

fn comment_packed_to_its_eighteenth_literal() -> Vec<u8> {
    let packed = compressed_blocks(&[Block::of(literals(CUT_COMMENT))]);
    assert!(
        packed.ends_with(CUT_COMMENT),
        "each literal's code is the byte it stands for"
    );
    packed[..packed.len() - (CUT_COMMENT.len() - LITERALS_BEFORE_THE_CUT)].to_vec()
}

fn with_a_comment_header(header: Entry) -> Vec<u8> {
    Archive::new(
        Format::Rar5,
        &[Entry::file("f.txt", FILE_AFTER_THE_COMMENT)],
    )
    .with_comment_header(header)
    .bytes()
}

fn cut_comment_checked_over(checked: &[u8], declared: usize) -> Vec<u8> {
    with_a_comment_header(
        Entry::named(b"CMT", checked)
            .declaring(u64::try_from(declared).unwrap())
            .packed_as(comment_packed_to_its_eighteenth_literal()),
    )
}

#[test]
fn a_cut_comment_is_checked_over_the_bytes_its_decoder_writes_up_to_the_declared_size() {
    let spelled = &CUT_COMMENT[..LITERALS_BEFORE_THE_CUT];
    let mut written = spelled.to_vec();
    written.push(0);
    for (checked, declared, scanned) in [
        (written.as_slice(), CUT_COMMENT.len(), true),
        (spelled, CUT_COMMENT.len(), false),
        (spelled, LITERALS_BEFORE_THE_CUT, true),
        (written.as_slice(), LITERALS_BEFORE_THE_CUT + 1, true),
    ] {
        let walked = walked(cut_comment_checked_over(checked, declared));
        let expected = if scanned {
            vec![written.clone(), FILE_AFTER_THE_COMMENT.to_vec()]
        } else {
            vec![FILE_AFTER_THE_COMMENT.to_vec()]
        };
        assert_eq!(
            walked.parts,
            expected,
            "checked over {} bytes, declaring {declared}",
            checked.len()
        );
        assert!(
            walked.reached.contains(&Limit::DamagedStructure),
            "{:?}",
            walked.reached
        );
    }
}

#[test]
fn a_compressed_comment_whose_window_does_not_fit_the_decoder_history_names_the_limit() {
    let comment = text(3, "a compressed comment");
    let archive =
        with_a_comment_header(Entry::named(b"CMT", &comment).packed_as(compressed(&comment)));
    let refused = walked_within(archive.clone(), 0x2_0000);
    assert_eq!(refused.parts, [FILE_AFTER_THE_COMMENT.to_vec()]);
    assert_eq!(refused.reached, [Limit::LargestDecoderHistory]);
    let mut comment_object = comment;
    comment_object.push(0);
    let decoded = walked_within(archive, 0x4_0000);
    assert_eq!(
        decoded.parts,
        [comment_object, FILE_AFTER_THE_COMMENT.to_vec()]
    );
}

#[test]
fn a_compressed_comment_of_method_six_or_seven_is_refused_as_damage_though_a_file_of_it_is_decoded()
{
    let comment = text(3, "a compressed comment");
    let mut comment_object = comment.clone();
    comment_object.push(0);
    for method in [6, 7] {
        let archive = with_a_comment_header(
            Entry::named(b"CMT", &comment)
                .packed_as(compressed(&comment))
                .by_method(method),
        );
        let walked = walked(archive.clone());
        assert_eq!(
            walked.parts,
            [FILE_AFTER_THE_COMMENT.to_vec()],
            "method {method}"
        );
        assert_eq!(walked.reached, [Limit::DamagedStructure], "method {method}");
        let unproved = walked_scanning_unproved_extra_content(archive, true);
        assert_eq!(
            unproved.parts,
            [comment_object.clone(), FILE_AFTER_THE_COMMENT.to_vec()],
            "method {method}"
        );
    }
}

#[test]
fn a_compressed_comments_checksum_is_charged_as_digest_work_over_its_decoded_body() {
    let body = noise(256 * 1024, 7);
    let packed = compressed_blocks(&[Block::of(literals(&body))]);
    let checked = work_spent_walking(with_a_comment_header(
        Entry::named(b"CMT", &body).packed_as(packed.clone()),
    ));
    let unchecked = work_spent_walking(with_a_comment_header(Entry {
        checksum: rar_archive::Checksum::Absent,
        ..Entry::named(b"CMT", &body).packed_as(packed)
    }));
    let digesting_the_body = WorkMeter::unlimited();
    digesting_the_body.charge_bytes(
        debar_matching::ByteWork::Digested,
        u64::try_from(body.len()).unwrap(),
    );
    let difference = checked.checked_sub(unchecked).unwrap();
    assert!(
        difference >= digesting_the_body.spent(),
        "{difference} < {}",
        digesting_the_body.spent()
    );
}

#[test]
fn a_block_with_no_symbols_that_reuses_the_tables_decodes_nothing() {
    let contents = noise(40, 61);
    let packed = compressed_blocks(&[
        Block::of(literals(&contents)).not_last(),
        Block::of(Vec::new()).reusing_the_tables(),
    ]);
    let walked = walked(one_file(
        Entry::file("empty-block.bin", &contents).packed_as(packed),
    ));
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

fn limits_reached_with_work_allowed(archive: &[u8], allowed: u64) -> (bool, Vec<Limit>) {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let object = Object::held(archive.to_vec(), WorkMeter::allowing(allowed));
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY);
    let Ok(mut entries) = RAR_ARCHIVES.open(object, &mut opening) else {
        return (true, refusals(opening));
    };
    let mut reached = refusals(opening);
    loop {
        let mut walking = context(&held, &history, DEFAULT_DECODER_HISTORY);
        let output = entries.next(&mut walking);
        reached.extend(refusals(walking));
        match output {
            Ok(Some(_)) => {}
            Ok(None) => return (false, reached),
            Err(_) => return (true, reached),
        }
    }
}

#[test]
fn a_header_the_end_of_the_file_cuts_short_is_named_when_the_work_runs_out_reading_the_comment_before_it()
 {
    let mut archive = Archive::new(Format::Rar5, &[])
        .with_comment(&vec![b'a'; 100_000])
        .without_an_end()
        .bytes();
    archive.extend([0; 3]);
    let whole = WorkMeter::unlimited();
    let object = Object::held(archive.clone(), whole.clone());
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY);
    let mut entries = RAR_ARCHIVES.open(object, &mut opening).unwrap();
    while entries
        .next(&mut context(&held, &history, DEFAULT_DECODER_HISTORY))
        .unwrap()
        .is_some()
    {}

    let ran_out_naming_the_damage = (0..=whole.spent()).any(|allowed| {
        let (ran_out, reached) = limits_reached_with_work_allowed(&archive, allowed);
        ran_out && reached.contains(&Limit::DamagedStructure)
    });

    assert!(ran_out_naming_the_damage);
}

#[test]
fn one_long_rar5_entry_stops_inside_the_entry_when_the_work_budget_runs_out() {
    let noise = noise(200_000, 9);
    let mut matching = literals(b"x");
    matching.extend((0..8_000).map(|_| Token::Match {
        length: 200,
        distance: 1,
    }));
    for (name, contents, tokens) in [
        ("RAR5 literals", noise.clone(), literals(&noise)),
        ("RAR5 long matches", vec![b'x'; 1 + 200 * 8_000], matching),
    ] {
        let entry =
            Entry::file("a.bin", &contents).packed_as(compressed_blocks(&[Block::of(tokens)]));
        assert_the_work_budget_stops_inside_the_entry(name, walk_of(&one_file(entry)));
    }
}

#[test]
fn each_rar5_filter_record_read_is_charged() {
    const FILTERS: u32 = 2_000;
    let work_of_an_entry_with = |filters: u32| {
        let past_the_file = Token::Filter {
            start: 1_000_000,
            length: 4,
            kind: FilterKind::E8,
        };
        let mut tokens = vec![past_the_file; usize::try_from(filters).unwrap()];
        tokens.extend(literals(b"the file"));
        work_spent_walking(one_file(
            Entry::file("a.bin", b"the file").packed_as(compressed_blocks(&[Block::of(tokens)])),
        ))
    };
    let price = WorkMeter::unlimited();
    for _ in 0..FILTERS {
        price.charge_decoding(DecodingWork::RarFilterRead { bytes: 0 });
    }
    assert!(work_of_an_entry_with(FILTERS) - work_of_an_entry_with(0) >= price.spent());
}
