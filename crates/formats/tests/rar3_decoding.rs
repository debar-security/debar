#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "../../../acceptance/tests/builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "work_budget/stopping.rs"]
mod stopping;

use std::io::Write;
use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object, PartBytes,
    ProducedBytesHeld, Production, RAR_ARCHIVES, Reached, Room, StoreError, StoreFault,
};

use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use sha2::{Digest, Sha256};

use rar_archive::{Archive, Entry, Format};
use rar3_compression::{
    Block, FilterRecord, Lengths, StandardFilter, Stream, Token, compressed, literals, program_of,
};
use rar3_ppmd_encoding::{PpmdEncoder, PpmdHeader, PpmdSymbol};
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
    ModuleContext::new(
        ContextOfTheObject {
            room: UNBOUNDED,
            room_to_produce: u64::MAX,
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
        WorkMeter::unlimited(),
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

fn refusals(context: ModuleContext<'_>) -> Vec<Limit> {
    context
        .into_refusals()
        .into_iter()
        .map(|reached| match reached {
            Reached::Alerting(limit)
            | Reached::InTheLinesAt { limit, .. }
            | Reached::Silently(limit)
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

fn archive(entries: &[Entry]) -> Vec<u8> {
    Archive::new(Format::Rar4, entries).bytes()
}

fn packed(name: &str, contents: &[u8], stream: Vec<u8>) -> Entry {
    Entry::file(name, contents).packed_as(stream)
}

fn one_block(tokens: Vec<Token>) -> Vec<u8> {
    let mut stream = Stream::new();
    stream.block(&Block::of(tokens));
    stream.take_bytes()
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

fn filtered_by(filter: StandardFilter, registers: &[(usize, u32)], stored: &[u8]) -> Walked {
    let mut tokens = vec![Token::Filter(
        FilterRecord::new_program(filter.program(), 0, u32::try_from(stored.len()).unwrap())
            .with_registers(registers),
    )];
    tokens.extend(literals(stored));
    walked(archive(&[
        packed("f.bin", stored, one_block(tokens)).declaring(u64::try_from(stored.len()).unwrap())
    ]))
}

#[test]
fn a_file_of_literals_is_decoded_to_its_bytes() {
    let contents = b"plain literal bytes, nothing repeated".to_vec();
    let walked = walked(archive(&[packed(
        "a.txt",
        &contents,
        one_block(literals(&contents)),
    )]));
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_file_of_matches_is_decoded_to_its_bytes() {
    let contents = text(400, "a file of matches");
    let walked = walked(archive(&[packed(
        "a.txt",
        &contents,
        compressed(&contents),
    )]));
    assert_eq!(walked.parts, [contents]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn short_matches_repeats_and_low_distance_repeats_take_the_distances_before() {
    let mut contents: Vec<u8> = (0..=255u8).cycle().take(1200).collect();
    let tokens = {
        let mut tokens = literals(&contents);
        tokens.extend([
            Token::ShortMatch { distance: 4 },
            Token::RepeatLast,
            Token::Match {
                length: 5,
                distance: 1029,
            },
            Token::Match {
                length: 3,
                distance: 260,
            },
            Token::RepeatOld {
                index: 1,
                length: 4,
            },
            Token::RepeatOld {
                index: 0,
                length: 2,
            },
            Token::Match {
                length: 6,
                distance: 517,
            },
        ]);
        tokens
    };
    let expected = {
        let mut copy = |length: usize, distance: usize| {
            for _ in 0..length {
                contents.push(contents[contents.len() - distance]);
            }
        };
        copy(2, 4);
        copy(2, 4);
        copy(5, 1029);
        copy(3, 260);
        copy(4, 1029);
        copy(2, 1029);
        copy(6, 517);
        contents.clone()
    };
    let walked = walked(archive(&[packed("a.bin", &expected, one_block(tokens))]));
    assert_eq!(walked.parts, [expected]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_far_match_is_one_byte_longer_from_distance_0x2000_and_again_from_0x40000() {
    let start = noise(0x2000, 3);
    let mut tokens = literals(&start);
    tokens.push(Token::Match {
        length: 4,
        distance: 0x2000,
    });
    let mut expected = start.clone();
    expected.extend_from_slice(&start[..4]);
    let walked = walked(archive(&[packed("a.bin", &expected, one_block(tokens))]));
    assert_eq!(walked.parts, [expected]);
}

#[test]
fn new_tables_within_a_file_and_lengths_added_to_the_tables_before_decode_the_same() {
    let first = b"before the new tables ".to_vec();
    let second = b"after them, with lengths kept".to_vec();
    let mut stream = Stream::new();
    stream.block(&Block::of(literals(&first)).followed_by_new_tables());
    stream.block(&Block::of(literals(&second)).keeping_the_old_lengths());
    let expected = [first, second].concat();
    let walked = walked(archive(&[packed("a.txt", &expected, stream.take_bytes())]));
    assert_eq!(walked.parts, [expected]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

fn tables_repeating_before_the_first_length() -> Vec<u8> {
    vec![0x07, 0xf4, 0x7c, 0x60]
}

#[test]
fn tables_that_fail_end_the_file_keeping_what_was_decoded_before_them_and_name_damage() {
    let failing_at_the_start = walked(archive(&[packed(
        "a.txt",
        b"never decoded",
        vec![
            0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
    )]));
    assert_eq!(failing_at_the_start.parts, Vec::<Vec<u8>>::new());
    assert_eq!(failing_at_the_start.reached, [Limit::DamagedStructure]);

    let before = b"decoded before the tables fail".to_vec();
    let mut stream = Stream::new();
    stream.block(&Block::of(literals(&before)).followed_by_new_tables());
    let mut bytes = stream.take_bytes();
    bytes.extend(tables_repeating_before_the_first_length());
    let failing_within = walked(archive(&[
        packed("a.txt", &before, bytes).declaring(u64::try_from(before.len()).unwrap() + 10)
    ]));
    assert_eq!(failing_within.parts, [before]);
    assert_eq!(failing_within.reached, [Limit::DamagedStructure]);
}

#[test]
fn tables_that_fail_after_clearing_the_old_lengths_leave_them_cleared_for_the_next_solid_file() {
    let first = b"decoded before the tables fail".to_vec();
    let mut stream = Stream::new();
    stream.block(&Block::of(literals(&first)).followed_by_new_tables());
    stream.table_header_bytes(&tables_repeating_before_the_first_length());
    let second = b"lengths added to the cleared ones".to_vec();
    let mut tokens = literals(&second);
    tokens.push(Token::EndOfFile { new_tables: false });
    let mut added_to_cleared = Stream::new();
    added_to_cleared.block(&Block::of(tokens).keeping_the_old_lengths());
    let walked = walked(archive(&[
        packed("a.txt", &first, stream.take_bytes()),
        packed("b.txt", &second, added_to_cleared.take_bytes()).solid(),
    ]));
    assert_eq!(walked.parts, [first, second]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn tables_that_fail_past_the_data_reset_the_low_distance_repeats_for_the_next_solid_file() {
    let mut first: Vec<u8> = (0..=255u8).cycle().take(1200).collect();
    let mut tokens = literals(&first);
    tokens.extend([
        Token::Match {
            length: 4,
            distance: 300,
        },
        Token::LowDistanceRepeatedNext,
        Token::Match {
            length: 4,
            distance: 316,
        },
    ]);
    let copy = |contents: &mut Vec<u8>, length: usize, distance: usize| {
        for _ in 0..length {
            contents.push(contents[contents.len() - distance]);
        }
    };
    copy(&mut first, 4, 300);
    copy(&mut first, 4, 316);
    let mut stream = Stream::new();
    stream.block(&Block::of(tokens).followed_by_new_tables());
    let mut cut_short = Stream::new();
    cut_short.block(&Block::of(literals(b"tables cut short")));
    stream.failed_lz_table_header_bytes(&cut_short.take_bytes()[..6]);
    let first_packed = stream.take_bytes();
    stream.tokens(&[
        Token::Match {
            length: 5,
            distance: 333,
        },
        Token::EndOfFile { new_tables: false },
    ]);
    let mut both = first.clone();
    copy(&mut both, 5, 333);
    let second = both[first.len()..].to_vec();
    let walked = walked(archive(&[
        packed("a.bin", &first, first_packed),
        packed("b.bin", &second, stream.take_bytes()).solid(),
    ]));
    assert_eq!(walked.parts, [first, second]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_solid_file_continues_with_the_tables_and_window_the_file_before_left() {
    let first = b"0123456789 the first file".to_vec();
    let mut stream = Stream::new();
    stream.block(&Block::of(literals(&first)));
    stream.tokens(&[Token::EndOfFile { new_tables: false }]);
    let first_packed = stream.take_bytes();
    stream.tokens(&[Token::Match {
        length: 10,
        distance: 25,
    }]);
    stream.tokens(&literals(b" again"));
    let second = b"0123456789 again".to_vec();
    let walked = walked(archive(&[
        packed("a.txt", &first, first_packed),
        packed("b.txt", &second, stream.take_bytes()).solid(),
    ]));
    assert_eq!(walked.parts, [first, second]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_short_file_is_decoded_past_its_declared_size_and_the_next_solid_file_reads_those_bytes() {
    let decoded = b"declared part, then more".to_vec();
    let mut stream = Stream::new();
    stream.block(&Block::of(literals(&decoded)));
    stream.tokens(&[Token::EndOfFile { new_tables: false }]);
    let first_packed = stream.take_bytes();
    stream.tokens(&[Token::Match {
        length: 9,
        distance: 9,
    }]);
    let walked = walked(archive(&[
        packed("a.txt", b"declared part", first_packed).declaring(13),
        packed("b.txt", b"then more", stream.take_bytes()).solid(),
    ]));
    assert_eq!(
        walked.parts,
        [b"declared part".to_vec(), b"then more".to_vec()]
    );
}

#[test]
fn standard_filters_turn_their_blocks_back_into_the_bytes_they_stood_for() {
    let stored = [1u8, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233];
    let delta = filtered_by(StandardFilter::Delta, &[(0, 1)], &stored);
    let mut previous = 0u8;
    let expected: Vec<u8> = stored
        .iter()
        .map(|byte| {
            previous = previous.wrapping_sub(*byte);
            previous
        })
        .collect();
    assert_eq!(delta.parts, [expected]);
    assert!(delta.reached.is_empty(), "{:?}", delta.reached);

    let mut call = vec![0x90u8; 32];
    call[4] = 0xe8;
    call[5..9].copy_from_slice(&105u32.to_le_bytes());
    let calls = filtered_by(StandardFilter::X86Calls, &[], &call);
    let mut expected = call.clone();
    expected[5..9].copy_from_slice(&100u32.to_le_bytes());
    assert_eq!(calls.parts, [expected]);
}

#[test]
fn a_delta_block_is_decoded_in_up_to_1024_channels_and_stays_as_it_was_in_more() {
    let stored = noise(2 * 1024, 71);
    let (differences_in_each_channel, _) = stored.as_chunks::<2>();
    let first_row = differences_in_each_channel
        .iter()
        .map(|[first, _]| 0u8.wrapping_sub(*first));
    let second_row = differences_in_each_channel
        .iter()
        .map(|[first, second]| 0u8.wrapping_sub(*first).wrapping_sub(*second));
    let decoded: Vec<u8> = first_row.chain(second_row).collect();
    let in_channels =
        |channels| filtered_by(StandardFilter::Delta, &[(0, channels)], &stored).parts;
    assert_eq!(in_channels(1024), [decoded]);
    assert_eq!(in_channels(1025), std::slice::from_ref(&stored));
}

#[test]
fn a_block_of_half_the_filter_memory_is_decoded_behind_its_input() {
    let stored = noise(128 * 1024, 73);
    let walked = filtered_by(StandardFilter::Delta, &[(0, 1)], &stored);
    assert!(
        walked.parts == [delta_of_one_channel(&stored)],
        "the content differs"
    );
}

#[test]
fn a_picture_whose_first_pixel_begins_past_the_third_colour_stays_as_it_was() {
    let stored = noise(90, 79);
    let walked = filtered_by(StandardFilter::Picture, &[(0, 33), (1, 3)], &stored);
    assert_eq!(walked.parts, [stored]);
}

fn delta_block_over(stored: &[u8]) -> Vec<Token> {
    let length = u32::try_from(stored.len()).unwrap();
    let mut tokens = vec![Token::Filter(
        FilterRecord::new_program(StandardFilter::Delta.program(), 0, length)
            .with_registers(&[(0, 1)])
            .numbered(0),
    )];
    tokens.extend(literals(stored));
    tokens
}

fn delta_of_one_channel(stored: &[u8]) -> Vec<u8> {
    stored
        .iter()
        .scan(0u8, |before, byte| {
            *before = before.wrapping_sub(*byte);
            Some(*before)
        })
        .collect()
}

fn picture_predicted_over(left_in_the_output: &[u8], stored: &[u8], row: usize) -> Vec<u8> {
    let mut picture = left_in_the_output.to_vec();
    let mut stored = stored.iter();
    for colour in 0..3 {
        let mut left = 0u8;
        for at in (colour..picture.len()).step_by(3) {
            let predicted = if at < row + 3 {
                left
            } else {
                let (up, up_left) = (picture[at - row], picture[at - row - 3]);
                let estimate = i32::from(left) + i32::from(up) - i32::from(up_left);
                let far = |byte: u8| (estimate - i32::from(byte)).abs();
                if far(left) <= far(up) && far(left) <= far(up_left) {
                    left
                } else if far(up) <= far(up_left) {
                    up
                } else {
                    up_left
                }
            };
            left = predicted.wrapping_sub(*stored.next().unwrap());
            picture[at] = left;
        }
    }
    for [first, middle, last] in picture.as_chunks_mut::<3>().0 {
        *first = first.wrapping_add(*middle);
        *last = last.wrapping_add(*middle);
    }
    picture
}

#[test]
fn a_picture_row_that_is_no_whole_number_of_pixels_is_predicted_from_what_the_filter_before_left() {
    const PICTURE: usize = 90;
    let before = noise(2 * PICTURE, 3);
    let stored = noise(PICTURE, 23);
    let delta = delta_of_one_channel(&before);
    for row in [0usize, 1, 5, 9, 16, 90] {
        let mut tokens = delta_block_over(&before);
        tokens.push(Token::Filter(
            FilterRecord::new_program(
                StandardFilter::Picture.program(),
                0,
                u32::try_from(PICTURE).unwrap(),
            )
            .with_registers(&[(0, u32::try_from(row + 3).unwrap())])
            .numbered(2),
        ));
        tokens.extend(literals(&stored));
        let expected = [
            delta.clone(),
            picture_predicted_over(&before[PICTURE..], &stored, row),
        ]
        .concat();
        let walked = walked(archive(&[packed("p.bmp", &expected, one_block(tokens))]));
        assert_eq!(walked.parts, [expected], "a row of {row} bytes");
        assert!(walked.reached.is_empty(), "{:?}", walked.reached);
    }
}

#[test]
fn a_filter_run_over_more_than_its_block_writes_what_the_filter_before_left_after_it() {
    let before = noise(40, 3);
    let delta = delta_of_one_channel(&before);
    let block = [0x90u8; 8];
    let mut tokens = delta_block_over(&before);
    tokens.push(Token::Filter(
        FilterRecord::new_program(StandardFilter::X86Calls.program(), 0, 8)
            .with_registers(&[(4, 60)])
            .numbered(2),
    ));
    tokens.extend(literals(&block));
    let expected = [&delta[..], &block, &before[8..], &delta[..20]].concat();
    let walked = walked(archive(&[packed("f.bin", &expected, one_block(tokens))]));
    assert_eq!(walked.parts, [expected]);
}

#[test]
fn a_filter_over_the_block_the_filter_before_wrote_runs_over_its_bytes() {
    let stored = noise(200, 9);
    let mut tokens = delta_block_over(&stored);
    tokens.insert(
        1,
        Token::Filter(FilterRecord {
            length: Some(200),
            registers: vec![(0, 1)],
            ..FilterRecord::default()
        }),
    );
    let expected = delta_of_one_channel(&delta_of_one_channel(&stored));
    let walked = walked(archive(&[packed("f.bin", &expected, one_block(tokens))]));
    assert_eq!(walked.parts, [expected]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

const SMALLEST_WINDOW: usize = 256 * 1024;
const DECODED_BEFORE_THE_FILTERS: usize = 100;

fn assert_a_file_longer_than_its_window_decodes_with_delta_blocks_at(
    blocks: &[std::ops::Range<usize>],
) {
    let mut contents = noise(DECODED_BEFORE_THE_FILTERS, 31);
    let mut tokens = literals(&contents);
    let mut program = Some(StandardFilter::Delta.program());
    for block in blocks {
        tokens.push(Token::Filter(FilterRecord {
            number: None,
            start: u32::try_from(block.start - DECODED_BEFORE_THE_FILTERS).unwrap(),
            length: Some(u32::try_from(block.len()).unwrap()),
            registers: vec![(0, 1)],
            program: program.take(),
        }));
    }
    while contents.len() < SMALLEST_WINDOW + 500 {
        tokens.push(Token::Match {
            length: 100,
            distance: 100,
        });
        contents.extend_from_within(contents.len() - 100..);
    }
    for block in blocks {
        let decoded = delta_of_one_channel(&contents[block.clone()]);
        contents[block.clone()].copy_from_slice(&decoded);
    }
    let walked = walked(archive(&[packed("w.bin", &contents, one_block(tokens))]));
    assert!(
        walked.parts == [contents],
        "{blocks:?}: the content differs"
    );
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_filter_whose_block_begins_a_window_later_leaves_the_unreleased_bytes_at_its_place_plain() {
    for a_window_after in [0, 50] {
        let start = SMALLEST_WINDOW + a_window_after;
        let block = start..start + 20;
        assert_a_file_longer_than_its_window_decodes_with_delta_blocks_at(std::slice::from_ref(
            &block,
        ));
    }
}

#[test]
fn two_filters_aimed_at_one_place_a_window_apart_each_run_over_their_own_block() {
    let first = DECODED_BEFORE_THE_FILTERS..DECODED_BEFORE_THE_FILTERS + 20;
    let a_window_later = SMALLEST_WINDOW + first.start..SMALLEST_WINDOW + first.end;
    assert_a_file_longer_than_its_window_decodes_with_delta_blocks_at(&[first, a_window_later]);
}

struct AudioChannelModel {
    samples: Vec<u8>,
    weights: [i32; 3],
    costs: [i32; 7],
}

impl AudioChannelModel {
    fn sample_before(&self, back: usize) -> u8 {
        let at = self.samples.len().checked_sub(back);
        at.map_or(0, |at| self.samples[at])
    }

    fn change_before(&self, back: usize) -> i32 {
        let change = self
            .sample_before(back)
            .wrapping_sub(self.sample_before(back + 1));
        i32::from(change.cast_signed())
    }

    fn sample_of(&mut self, error: i8) {
        let trends = [
            self.change_before(1),
            self.change_before(1) - self.change_before(2),
            self.change_before(2) - self.change_before(3),
        ];
        let weighed: i32 = self
            .weights
            .iter()
            .zip(trends)
            .map(|(weight, trend)| weight * trend)
            .sum();
        let predicted = (8 * i32::from(self.sample_before(1)) + weighed).div_euclid(8);
        let error = i32::from(error);
        let sample = u8::try_from((predicted - error).rem_euclid(256)).unwrap();
        self.costs[0] += (8 * error).abs();
        for (index, trend) in trends.into_iter().enumerate() {
            self.costs[1 + 2 * index] += (8 * error - trend).abs();
            self.costs[2 + 2 * index] += (8 * error + trend).abs();
        }
        if self.samples.len().is_multiple_of(32) {
            let costs = std::mem::take(&mut self.costs);
            let least = costs.iter().min().unwrap();
            let best = costs.iter().position(|cost| cost == least).unwrap();
            if let Some(step) = best.checked_sub(1) {
                let weight = &mut self.weights[step / 2];
                *weight = (*weight + if step % 2 == 0 { -1 } else { 1 }).clamp(-17, 16);
            }
        }
        self.samples.push(sample);
    }
}

#[test]
fn an_audio_block_moves_its_weights_between_minus_17_and_16_one_step_for_32_bytes() {
    let mut stored = Vec::new();
    let mut channels = Vec::new();
    for (towards, bound) in [(1, -17), (-1, 16)] {
        let mut model = AudioChannelModel {
            samples: Vec::new(),
            weights: [0; 3],
            costs: [0; 7],
        };
        for _ in 0..32 * 40 {
            let change = model.change_before(1);
            let error = if change.abs() < 8 {
                100
            } else {
                i8::try_from(towards * change / 8).unwrap()
            };
            stored.push(error.cast_unsigned());
            model.sample_of(error);
        }
        assert_eq!(model.weights[0], bound);
        channels.push(model.samples);
    }
    let expected: Vec<u8> = channels[0]
        .iter()
        .zip(&channels[1])
        .flat_map(|(first, second)| [*first, *second])
        .collect();
    let audio = filtered_by(StandardFilter::Audio, &[(0, 2)], &stored);
    assert!(audio.parts == [expected], "the samples differ");
    assert!(audio.reached.is_empty(), "{:?}", audio.reached);
}

#[test]
fn an_unknown_filter_program_s_block_is_left_out_and_named_as_damage() {
    let stored = b"left out block, then the rest".to_vec();
    let mut tokens = vec![Token::Filter(FilterRecord::new_program(
        program_of(8, 0x1234_5678),
        0,
        16,
    ))];
    tokens.extend(literals(&stored));
    let walked = walked(archive(&[
        packed("f.bin", &stored, one_block(tokens)).declaring(13)
    ]));
    assert_eq!(walked.parts, [b"then the rest".to_vec()]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_filter_block_the_file_never_completes_opens_the_next_solid_file() {
    let held = b"held behind the block".to_vec();
    let mut tokens = literals(b"written ");
    tokens.push(Token::Filter(
        FilterRecord::new_program(StandardFilter::Delta.program(), 0, 100)
            .with_registers(&[(0, 1)]),
    ));
    tokens.extend(literals(&held));
    tokens.push(Token::EndOfFile { new_tables: false });
    let mut stream = Stream::new();
    stream.block(&Block::of(tokens));
    let first = stream.take_bytes();
    stream.tokens(&literals(b" and its own"));
    let walked = walked(archive(&[
        packed("a.txt", b"written held behind the block", first),
        packed(
            "b.txt",
            b"held behind the block and its own",
            stream.take_bytes(),
        )
        .solid(),
    ]));
    assert_eq!(
        walked.parts,
        [
            b"written ".to_vec(),
            [held, b" and its own".to_vec()].concat()
        ]
    );
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn the_test_encoder_writes_what_the_rar_coder_of_ppmd_rust_writes() {
    let data = text(300, "both encoders");
    let mut encoder = PpmdEncoder::new();
    encoder.model_restarted(6, 0);
    let ours = encoder.coded(
        &data
            .iter()
            .map(|byte| PpmdSymbol::Byte(*byte))
            .collect::<Vec<_>>(),
    );
    let mut theirs = Vec::new();
    let mut reference = ppmd_rust::Ppmd7aEncoder::new(&mut theirs, 6, 1 << 20).unwrap();
    reference.write_all(&data).unwrap();
    reference.finish(false).unwrap();
    assert_eq!(ours, theirs);
}

#[test]
fn a_ppmd_block_is_decoded_with_its_escapes_for_runs_matches_and_the_escape_byte_itself() {
    let mut encoder = PpmdEncoder::new();
    encoder.model_restarted(8, 0);
    let mut expected = b"the escape \x02 sits inside the text ".to_vec();
    let mut symbols = encoder.text(&expected);
    symbols.extend(encoder.run(10));
    expected.extend([b' '; 10]);
    symbols.extend(encoder.matched(40, 20));
    for _ in 0..40 {
        expected.push(expected[expected.len() - 20]);
    }
    symbols.extend(encoder.escaped(&[9]));
    expected.push(2);
    symbols.extend(encoder.end_of_file());
    let mut encoder = PpmdEncoder::new();
    let stream = encoder.block(PpmdHeader::reset(8, 0), &symbols);
    let walked = walked(archive(&[packed("a.txt", &expected, stream)]));
    assert_eq!(walked.parts, [expected]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_file_moves_from_lz_to_ppmd_and_back_to_lz_and_ppmd_sets_its_own_escape_byte() {
    let mut encoder = PpmdEncoder::new();
    let header = PpmdHeader::reset(5, 0).with_escape(0x7e);
    encoder.escape = 0x7e;
    let mut symbols = encoder.text(b"the middle, in PPMd ~ with its tilde escaped");
    symbols.extend(encoder.back_to_lz());
    let ppmd = encoder.block(header, &symbols);
    let mut first = literals(b"first in LZ, ");
    first.push(Token::NewTablesNext);
    let mut last = literals(b", and last in LZ");
    last.push(Token::EndOfFile { new_tables: false });
    let mut stream = Stream::new();
    stream.block(&Block::of(first));
    stream.table_header_bytes(&ppmd);
    stream.block(&Block::of(last));
    let expected =
        b"first in LZ, the middle, in PPMd ~ with its tilde escaped, and last in LZ".to_vec();
    let walked = walked(archive(&[packed("a.txt", &expected, stream.take_bytes())]));
    assert_eq!(walked.parts, [expected]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn lz_tables_that_run_past_the_data_after_ppmd_end_the_file_and_the_next_solid_file_continues_in_lz()
 {
    let mut encoder = PpmdEncoder::new();
    let mut symbols = encoder.text(b"in PPMd");
    symbols.extend(encoder.back_to_lz());
    let ppmd = encoder.block(PpmdHeader::reset(5, 0), &symbols);
    let mut lz = literals(b"first in LZ, ");
    lz.push(Token::NewTablesNext);
    let mut stream = Stream::new();
    stream.block(&Block::of(lz));
    stream.table_header_bytes(&ppmd);
    let mut other_tables = Stream::new();
    other_tables.block(&Block::of(literals(b"tables cut short")));
    stream.table_header_bytes(&other_tables.take_bytes()[..6]);
    let first_packed = stream.take_bytes();
    let mut second_tokens = literals(b"the solid file after it");
    second_tokens.push(Token::EndOfFile { new_tables: false });
    stream.tokens(&second_tokens);
    let first = b"first in LZ, in PPMd".to_vec();
    let second = b"the solid file after it".to_vec();
    let walked = walked(archive(&[
        packed("a.txt", &first, first_packed).declaring(100),
        packed("b.txt", &second, stream.take_bytes()).solid(),
    ]));
    assert_eq!(walked.parts, [first, second]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn the_ppmd_model_carries_to_the_next_file_whether_it_is_solid_or_not() {
    let mut encoder = PpmdEncoder::new();
    let first = text(20, "the first file");
    let second = text(20, "the second file, not solid");
    let third = text(20, "the third file, solid");
    let mut blocks = Vec::new();
    for (contents, header) in [
        (&first, PpmdHeader::reset(6, 1)),
        (&second, PpmdHeader::continuing()),
        (&third, PpmdHeader::continuing()),
    ] {
        let mut symbols = encoder.text(contents);
        symbols.extend(encoder.end_of_file());
        blocks.push(encoder.block(header, &symbols));
    }
    let walked = walked(archive(&[
        packed("a.txt", &first, blocks[0].clone()),
        packed("b.txt", &second, blocks[1].clone()),
        packed("c.txt", &third, blocks[2].clone()).solid(),
    ]));
    assert_eq!(walked.parts, [first, second, third]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_ppmd_block_with_no_model_to_continue_or_of_order_one_writes_nothing_and_names_damage() {
    let mut encoder = PpmdEncoder::new();
    let restart = text(10, "a model of order one is refused");
    let mut order_one = PpmdHeader::reset(1, 0).bytes();
    order_one.extend([0, 0, 0, 0]);
    encoder.model_restarted(4, 0);
    let mut symbols = encoder.text(&restart);
    symbols.extend(encoder.end_of_file());
    let continuing = encoder.block(PpmdHeader::continuing(), &symbols);
    let walked = walked(archive(&[
        packed("a.txt", b"never written", continuing.clone()),
        packed("b.txt", b"never written", order_one),
        packed("c.txt", b"never written", continuing),
    ]));
    assert!(walked.parts.is_empty(), "{:?}", walked.parts);
    assert_eq!(walked.reached, [Limit::DamagedStructure; 3]);
}

#[test]
fn a_ppmd_model_that_does_not_fit_the_decoder_memory_names_it_for_each_file_that_continues_it() {
    let mut encoder = PpmdEncoder::new();
    let large = text(10, "a model of four megabytes");
    let continued = text(10, "continuing the model that was not held");
    let restarted = text(10, "a model of one megabyte, held");
    let mut blocks = Vec::new();
    for (contents, header) in [
        (&large, PpmdHeader::reset(6, 3)),
        (&continued, PpmdHeader::continuing()),
        (&restarted, PpmdHeader::reset(6, 0)),
    ] {
        let mut symbols = encoder.text(contents);
        symbols.extend(encoder.end_of_file());
        blocks.push(encoder.block(header, &symbols));
    }
    let walked = walked_within(
        archive(&[
            packed("a.txt", &large, blocks[0].clone()),
            packed("b.txt", &continued, blocks[1].clone()),
            packed("c.txt", &restarted, blocks[2].clone()),
        ]),
        2 * 1024 * 1024,
    );
    assert_eq!(walked.parts, [restarted]);
    assert_eq!(walked.reached, [Limit::LargestDecoderHistory; 2]);
}

#[test]
fn a_solid_window_that_grows_beside_a_ppmd_model_needs_the_model_and_both_windows_within_the_decoder_memory()
 {
    let mut encoder = PpmdEncoder::new();
    let first = text(10, "a model of 64 megabytes in a window of two");
    let second = text(10, "a solid file whose window grows to four");
    let mut symbols = encoder.text(&first);
    symbols.extend(encoder.end_of_file());
    let first_packed = encoder.block(PpmdHeader::reset(6, 63), &symbols);
    let mut symbols = encoder.text(&second);
    symbols.extend(encoder.end_of_file());
    let second_packed = encoder.block(PpmdHeader::continuing(), &symbols);
    let growing = archive(&[
        packed("a.txt", &first, first_packed).with_a_rar4_window_of(5),
        packed("b.txt", &second, second_packed)
            .with_a_rar4_window_of(6)
            .solid(),
    ]);
    let mebibytes = 1024 * 1024;
    let short = walked_within(growing.clone(), 69 * mebibytes);
    assert_eq!(short.parts, std::slice::from_ref(&first));
    assert_eq!(short.reached, [Limit::LargestDecoderHistory]);
    let enough = walked_within(growing, 71 * mebibytes);
    assert_eq!(enough.parts, [first, second]);
    assert!(enough.reached.is_empty(), "{:?}", enough.reached);
}

#[test]
fn a_ppmd_error_ends_the_file_and_the_next_file_continues_a_fresh_model_of_order_two() {
    let mut encoder = PpmdEncoder::new();
    let before = text(10, "decoded before the fault");
    let after = text(10, "continuing the model the fault left");
    let mut symbols = encoder.text(&before);
    symbols.push(PpmdSymbol::EscapePastTheRoot);
    let faulty = encoder.block(PpmdHeader::reset(8, 2), &symbols);
    encoder.model_restarted(2, 0);
    let mut symbols = encoder.text(&after);
    symbols.extend(encoder.end_of_file());
    let continuing = encoder.block(PpmdHeader::continuing(), &symbols);
    let walked = walked(archive(&[
        packed("a.txt", &before, faulty).declaring(10_000),
        packed("b.txt", &after, continuing),
    ]));
    assert_eq!(walked.parts, [before, after]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_filter_record_read_from_ppmd_filters_its_block() {
    let mut encoder = PpmdEncoder::new();
    let stored = [3u8, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8];
    let record =
        FilterRecord::new_program(StandardFilter::Delta.program(), 0, 12).with_registers(&[(0, 1)]);
    let mut symbols = encoder.filter(&record.bytes());
    symbols.extend(encoder.text(&stored));
    symbols.extend(encoder.end_of_file());
    let stream = encoder.block(PpmdHeader::reset(6, 0), &symbols);
    let mut previous = 0u8;
    let expected: Vec<u8> = stored
        .iter()
        .map(|difference| {
            previous = previous.wrapping_sub(*difference);
            previous
        })
        .collect();
    let walked = walked(archive(&[packed("f.bin", &expected, stream)]));
    assert_eq!(walked.parts, [expected]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn ppmd_content_longer_than_its_window_is_decoded_with_filters_waiting_across_the_windows_end() {
    const WINDOW: usize = 256 * 1024;
    const FILTERED: usize = 40_000;
    let mut encoder = PpmdEncoder::new();
    let record = FilterRecord::new_program(
        StandardFilter::Delta.program(),
        0,
        u32::try_from(FILTERED).unwrap(),
    )
    .with_registers(&[(0, 1)]);
    let mut symbols = Vec::new();
    let mut expected = Vec::new();
    for (seed, plain) in (1u64..).zip([300, WINDOW - FILTERED - 257, 255, 40_003, 261]) {
        let before = [text(4, "a plain run"), noise(plain, seed)].concat();
        symbols.extend(encoder.text(&before));
        expected.extend_from_slice(&before);
        symbols.extend(encoder.filter(&record.bytes()));
        let stored = vec![255u8; FILTERED];
        symbols.extend(encoder.text(&stored));
        expected.extend((1..=FILTERED).map(|count| u8::try_from(count % 256).unwrap()));
    }
    symbols.extend(encoder.end_of_file());
    let stream = encoder.block(PpmdHeader::reset(6, 1), &symbols);
    let walked = walked(archive(&[packed("w.bin", &expected, stream)]));
    assert!(walked.parts == [expected], "the content differs");
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn a_ppmd_file_past_its_declared_size_stops_where_its_window_is_due_and_the_next_file_continues_the_model_from_there()
 {
    const DECODED_BEFORE_THE_WINDOW_IS_DUE: usize = 256 * 1024 - 260;
    let mut encoder = PpmdEncoder::new();
    let mut longer = text(8_000, "a file longer than it declares");
    longer.truncate(DECODED_BEFORE_THE_WINDOW_IS_DUE);
    let symbols = encoder.text(&longer);
    let mut first = encoder.block(PpmdHeader::reset(6, 0), &symbols);
    first.extend(noise(200, 5));
    let next = text(40, "the file after it");
    let mut symbols = encoder.text(&next);
    symbols.extend(encoder.end_of_file());
    let second = encoder.block(PpmdHeader::continuing(), &symbols);
    let walked = walked(archive(&[
        packed("a.txt", &longer[..10], first),
        packed("b.txt", &next, second),
    ]));
    assert_eq!(walked.parts.len(), 2);
    assert!(
        walked.parts[1] == next,
        "the file after it is not what was packed"
    );
}

fn mixed_ppmd_content() -> Vec<u8> {
    let mut contents = Vec::new();
    for part in 0..24u8 {
        let seed = u64::from(part) + 1;
        contents.extend(noise(12_000, seed));
        contents.extend(text(400, &format!("part {part}")));
        contents.extend(
            noise(30_000, seed + 100)
                .iter()
                .map(|byte| byte.leading_zeros().to_le_bytes()[0] * (part + 1)),
        );
        contents.extend(vec![part; 700]);
        contents.extend((b'!'..b'z').flat_map(|rare| [part, rare]));
        contents.extend([part, b'~'].repeat(300));
    }
    contents
}

fn ppmd_stream_digest(order: u32, megabytes_less_one: u8) -> u64 {
    let mut encoder = PpmdEncoder::new();
    let mut symbols = encoder.text(&mixed_ppmd_content());
    symbols.extend(encoder.end_of_file());
    let stream = encoder.block(PpmdHeader::reset(order, megabytes_less_one), &symbols);
    let digest = Sha256::digest(&stream);
    u64::from_be_bytes(*digest.first_chunk().unwrap())
}

#[test]
fn the_ppmd_model_codes_mixed_content_to_the_same_bytes_at_low_and_high_orders() {
    let digests = [(2, 0), (6, 0), (16, 0), (64, 0), (64, 7)]
        .map(|(order, memory)| ppmd_stream_digest(order, memory));
    assert_eq!(
        digests,
        [
            0xd99d_450f_b775_e100,
            0x6d49_8496_c5e6_6d8d,
            0x4936_b822_446c_9fdd,
            0x8fb0_1acb_ad08_58f1,
            0x17ea_6b24_75c2_7b3f
        ]
    );
}

#[test]
fn a_smaller_model_after_a_larger_one_runs_out_of_its_own_memory() {
    const EIGHT_MEGABYTES: u8 = 7;
    const ONE_MEGABYTE: u8 = 0;
    let mut encoder = PpmdEncoder::new();
    let first = text(10, "a model of eight megabytes");
    let second = mixed_ppmd_content();
    let blocks = [(&first, EIGHT_MEGABYTES), (&second, ONE_MEGABYTE)].map(|(contents, memory)| {
        let mut symbols = encoder.text(contents);
        symbols.extend(encoder.end_of_file());
        encoder.block(PpmdHeader::reset(64, memory), &symbols)
    });
    let walked = walked_within(
        archive(&[
            packed("a.txt", &first, blocks[0].clone()),
            packed("b.txt", &second, blocks[1].clone()),
        ]),
        12 * 1024 * 1024,
    );
    assert!(walked.parts == [first, second], "the content differs");
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn ppmd_data_that_ends_early_ends_its_file_there() {
    let contents = noise(20_000, 9);
    let mut encoder = PpmdEncoder::new();
    let symbols = encoder.text(&contents);
    let stream = encoder.block(PpmdHeader::reset(6, 0), &symbols);
    let bytes_past_the_data = 8;
    let walked = walked(archive(&[
        packed("a.bin", &contents, stream).declaring(1 << 30)
    ]));
    let [decoded] = walked.parts.as_slice() else {
        panic!("one file is decoded");
    };
    assert!(decoded.starts_with(&contents));
    assert!(decoded.len() <= contents.len() + bytes_past_the_data);
    assert!(walked.reached.contains(&Limit::DamagedStructure));
}

#[test]
fn ppmd_content_behind_a_filter_block_nearly_as_long_as_its_window_is_decoded_to_its_end() {
    const WINDOW: u32 = 256 * 1024;
    let mut encoder = PpmdEncoder::new();
    let record = FilterRecord::new_program(StandardFilter::Delta.program(), 0, WINDOW - 100)
        .with_registers(&[(0, 1)]);
    let contents = text(8_000, "content behind a filter that waits");
    let mut symbols = encoder.filter(&record.bytes());
    symbols.extend(encoder.text(&contents));
    symbols.extend(encoder.end_of_file());
    let stream = encoder.block(PpmdHeader::reset(6, 0), &symbols);
    let walked = walked(archive(&[packed("a.txt", &contents, stream)]));
    assert!(walked.parts == [contents], "the content differs");
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

struct UnreadableFrom {
    bytes: Vec<u8>,
    from: u64,
}

impl ObjectBytes for UnreadableFrom {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let end = offset + u64::try_from(into.len()).unwrap();
        if offset < self.from || end == self.length() && into.len() < 64 {
            return self.bytes.as_slice().read_at(offset, into);
        }
        Err(InputError::Unreadable {
            offset,
            reason: std::io::Error::other("the test makes these bytes unreadable"),
        })
    }
}

#[test]
fn an_input_error_inside_ppmd_data_is_handed_on_and_not_taken_for_damage() {
    let contents = noise(600_000, 21);
    let mut encoder = PpmdEncoder::new();
    let symbols = encoder.text(&contents);
    let stream = encoder.block(PpmdHeader::reset(4, 0), &symbols);
    let bytes = UnreadableFrom {
        bytes: archive(&[packed("a.bin", &contents, stream)]),
        from: 100_000,
    };
    let walked = walked_over(Object::borrowed(&bytes, WorkMeter::unlimited()), &mut 0);
    assert!(
        matches!(
            walked,
            Err(ModuleError::Input(InputError::Unreadable { .. }))
        ),
        "{walked:?}"
    );
}

#[test]
fn each_escape_byte_of_a_ppmd_stream_is_charged_for_the_run_of_symbols_it_starts() {
    const BYTES: u64 = 20_000;
    let units_of = |byte: u8| {
        let contents = vec![byte; usize::try_from(BYTES).unwrap()];
        let mut encoder = PpmdEncoder::new();
        let mut symbols = encoder.text(&contents);
        symbols.extend(encoder.end_of_file());
        let stream = encoder.block(PpmdHeader::reset(4, 0), &symbols);
        let work = WorkMeter::unlimited();
        walked_with_work(archive(&[packed("p.bin", &contents, stream)]), &work).unwrap();
        work.spent()
    };
    let beyond_letters = units_of(PpmdEncoder::new().escape) - units_of(b'a');
    assert!(
        (12 * BYTES..15 * BYTES).contains(&beyond_letters),
        "{beyond_letters}"
    );
}

#[test]
fn ppmd_decoding_is_charged_until_the_scan_runs_out() {
    let mut encoder = PpmdEncoder::new();
    let contents = noise(200_000, 3);
    let mut symbols = encoder.text(&contents);
    symbols.extend(encoder.end_of_file());
    let stream = encoder.block(PpmdHeader::reset(16, 0), &symbols);
    let heavy = archive(&[packed("p.bin", &contents, stream)]);
    let budget = WorkMeter::unlimited();
    budget.charge_bytes(debar_matching::ByteWork::Decoded, 2 * 1024 * 1024);
    let walked = walked_with_work(heavy, &WorkMeter::allowing(budget.spent()));
    assert!(
        matches!(walked, Err(ModuleError::Input(InputError::WorkSpent))),
        "{walked:?}"
    );
}

#[test]
fn a_file_whose_window_does_not_fit_the_decoder_memory_ends_the_solid_run_until_the_next_compressed_file_that_is_not_solid()
 {
    let large = b"a file with a four megabyte window".to_vec();
    let stored = b"a stored file between them".to_vec();
    let solid = b"a solid file after them".to_vec();
    let restart = b"the next file that is not solid".to_vec();
    let walked = walked_within(
        archive(&[
            packed("a.txt", &large, one_block(literals(&large))).with_a_rar4_window_of(6),
            Entry::file("b.txt", &stored),
            packed("c.txt", &solid, one_block(literals(&solid))).solid(),
            packed("d.txt", &restart, one_block(literals(&restart))),
        ]),
        1024 * 1024,
    );
    assert_eq!(walked.parts, [stored, restart]);
    assert_eq!(
        walked.reached,
        [Limit::LargestDecoderHistory, Limit::LargestDecoderHistory]
    );
}

#[test]
fn filters_run_over_their_whole_register_size_are_charged_until_the_scan_runs_out() {
    let mut tokens = vec![Token::Filter(
        FilterRecord::new_program(StandardFilter::X86Calls.program(), 0, 0)
            .with_registers(&[(4, 0x4_0000)]),
    )];
    for _ in 0..200 {
        tokens.push(Token::Filter(FilterRecord {
            start: 0,
            length: Some(0),
            registers: vec![(4, 0x4_0000)],
            ..FilterRecord::default()
        }));
    }
    tokens.extend(literals(b"after the filters"));
    let heavy = archive(&[packed("f.bin", b"after the filters", one_block(tokens))]);
    let budget = WorkMeter::unlimited();
    budget.charge_bytes(debar_matching::ByteWork::Decoded, 16 * 1024 * 1024);
    let walked = walked_with_work(heavy, &WorkMeter::allowing(budget.spent()));
    assert!(
        matches!(walked, Err(ModuleError::Input(InputError::WorkSpent))),
        "{walked:?}"
    );
}

fn walked_with_work(archive: Vec<u8>, work: &WorkMeter) -> Result<(), ModuleError> {
    walked_counting_parts(archive, work, &mut 0)
}

fn walked_counting_parts(
    archive: Vec<u8>,
    work: &WorkMeter,
    parts: &mut usize,
) -> Result<(), ModuleError> {
    walked_over(Object::held(archive, work.clone()), parts)
}

fn walked_over(object: Object<'_>, parts: &mut usize) -> Result<(), ModuleError> {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY);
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

#[test]
fn an_old_style_comment_whose_last_write_is_empty_names_damage_and_is_not_scanned() {
    let head = b"MARK-START head ".to_vec();
    let differences = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let mut tokens = literals(&head);
    tokens.push(Token::Filter(
        FilterRecord::new_program(StandardFilter::Delta.program(), 0, 8).with_registers(&[(0, 1)]),
    ));
    tokens.extend(literals(&differences));
    tokens.push(Token::EndOfFile { new_tables: false });
    let mut decoded = head.clone();
    let mut previous = 0u8;
    decoded.extend(differences.iter().map(|byte| {
        previous = previous.wrapping_sub(*byte);
        previous
    }));
    let declared = u16::try_from(decoded.len() + 1).unwrap();
    let after = b"the file after the comment".to_vec();
    let walked = walked(
        Archive::new(Format::Rar4, &[Entry::file("after.txt", &after)])
            .with_packed_old_style_comment(&decoded, one_block(tokens), declared)
            .bytes(),
    );
    assert_eq!(walked.parts, [after]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn every_table_length_written_as_a_change_from_zero_gives_a_complete_code() {
    assert_eq!(Lengths::complete().all.len(), 404);
}

#[test]
fn one_long_rar_3_entry_stops_inside_the_entry_when_the_work_budget_runs_out() {
    let noise = noise(200_000, 9);
    let mut matching = literals(b"x");
    matching.extend((0..8_000).map(|_| Token::Match {
        length: 200,
        distance: 1,
    }));
    for (name, contents, tokens) in [
        ("3.x literals", noise.clone(), literals(&noise)),
        ("3.x long matches", vec![b'x'; 1 + 200 * 8_000], matching),
    ] {
        let entry = packed("a.bin", &contents, one_block(tokens));
        assert_the_work_budget_stops_inside_the_entry(name, walk_of(&archive(&[entry])));
    }
}
