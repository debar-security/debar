#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;

use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, Limit, ModuleContext, ModuleOutput, Object, PartBytes, ProducedBytesHeld,
    Production, RAR_ARCHIVES, Reached, Room, StoreError,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use rar_archive::{Archive, Entry, Format};
use rar5_compression::{
    Block, FilterKind, LengthsWritten, Token, compressed, compressed_blocks, literals, tokens_for,
};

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
    )
    .keeping_produced_bytes_in(&InMemory)
}

struct Walked {
    parts: Vec<Vec<u8>>,
    reached: Vec<Limit>,
}

fn walked_within(archive: Vec<u8>, largest_decoder_history: u64) -> Walked {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening = context(&held, &history, largest_decoder_history);
    let object = Object::held(archive, WorkMeter::unlimited());
    let mut entries = RAR_ARCHIVES.open(object.clone(), &mut opening).unwrap();
    let mut reached = refusals(opening);
    let mut parts = Vec::new();
    loop {
        let mut walking = context(&held, &history, largest_decoder_history);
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
            Reached::Alerting(limit) | Reached::Silently(limit) => limit,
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
        PartBytes::Kept(kept) => read(kept.as_ref()),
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
        Token::RepeatLast,
        Token::RepeatOld {
            index: 1,
            length: 5,
        },
    ];
    let contents = b"abcdabcdxdxdxdxdxdxd".to_vec();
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

fn walk_ran_out_of_work(archive: Vec<u8>, work: &WorkMeter) -> bool {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY);
    let object = Object::held(archive, work.clone());
    let Ok(mut entries) = RAR_ARCHIVES.open(object, &mut opening) else {
        return true;
    };
    loop {
        let mut walking = context(&held, &history, DEFAULT_DECODER_HISTORY);
        match entries.next(&mut walking) {
            Ok(Some(_)) => {}
            Ok(None) => return false,
            Err(_) => return true,
        }
    }
}

#[test]
fn growing_a_window_again_and_again_is_charged_as_work_until_the_scan_runs_out() {
    let one_cycle = WorkMeter::unlimited();
    one_cycle.charge_bytes(debar_matching::ByteWork::Decoded, 32 * 1024 * 1024);
    let allowed = one_cycle.spent() * 4;
    assert!(!walk_ran_out_of_work(
        windows_grown_again_and_again(1),
        &WorkMeter::allowing(allowed)
    ));
    assert!(walk_ran_out_of_work(
        windows_grown_again_and_again(20),
        &WorkMeter::allowing(allowed)
    ));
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
    assert_eq!(walked.parts.len(), 1);
    assert!(walked.parts[0].len() > 1000);
    assert_eq!(walked.parts[0][..1000], contents[..1000]);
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
}
