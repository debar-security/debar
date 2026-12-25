#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/rar15_compression.rs"]
mod rar15_compression;
#[allow(dead_code)]
#[path = "../../../acceptance/tests/builders/rar20_compression.rs"]
mod rar20_compression;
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

use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use rar_archive::{Archive, Entry, Format};
use rar15_compression::{Op, Writer, literals};
use rar20_compression::{Block, Stream, Token};
use stopping::{Walk, assert_the_work_budget_stops_inside_the_entry};
const DEFAULT_DECODER_HISTORY: u64 = 64 * 1024 * 1024;
const RAR4_FIRST_FILE_HEADER_AT: usize = 7 + 13;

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
    room: Room,
) -> ModuleContext<'h> {
    ModuleContext::new(
        ContextOfTheObject {
            room,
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
    walked_in_room(
        archive,
        largest_decoder_history,
        UNBOUNDED,
        UnprovedExtraContent::LeftOut,
    )
}

fn walked_in_room(
    archive: Vec<u8>,
    largest_decoder_history: u64,
    room: Room,
    unproved: UnprovedExtraContent,
) -> Walked {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let walking_context = || {
        context(&held, &history, largest_decoder_history, room)
            .keeping_produced_bytes_in(&InMemory)
            .keeping_bytes_beyond_the_reference_in(&InMemory)
            .scanned_for(ScannedFor::AComparisonReport(unproved))
    };
    let mut opening = walking_context();
    let object = Object::held(archive, WorkMeter::unlimited());
    let mut entries = RAR_ARCHIVES.open(object.clone(), &mut opening).unwrap();
    let mut reached = refusals(opening);
    let mut parts = Vec::new();
    loop {
        let mut walking = walking_context();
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
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY, UNBOUNDED);
    let object = Object::held(archive, work.clone());
    let mut entries = RAR_ARCHIVES.open(object, &mut opening)?;
    loop {
        let mut walking = context(&held, &history, DEFAULT_DECODER_HISTORY, UNBOUNDED);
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

fn least_allowance_completing(archive: &[u8]) -> u64 {
    let completes =
        |allowance| walked_with_work(archive.to_vec(), &WorkMeter::allowing(allowance)).is_ok();
    let mut enough = 1024;
    while !completes(enough) {
        enough *= 2;
    }
    let mut too_little = 0;
    while enough - too_little > 1 {
        let between = too_little + (enough - too_little) / 2;
        if completes(between) {
            enough = between;
        } else {
            too_little = between;
        }
    }
    enough
}

fn archive(entries: &[Entry]) -> Vec<u8> {
    Archive::new(Format::Rar4, entries).bytes()
}

fn of_version(version: u8, name: &str, contents: &[u8], packed: Vec<u8>) -> Entry {
    Entry::file(name, contents)
        .packed_as(packed)
        .of_rar4_version(version)
}

fn text(lines: usize, tag: &str) -> Vec<u8> {
    let mut text = Vec::new();
    for line in 0..lines {
        text.extend_from_slice(format!("line {line} of {tag}, words and words\n").as_bytes());
    }
    text
}

fn lz20_output(tokens: &[Token], before: &[u8]) -> Vec<u8> {
    let mut out = before.to_vec();
    let (mut ring, mut newest, mut last_length, mut last_distance) = ([0u64; 4], 0usize, 0, 0);
    for token in tokens {
        let (length, distance) = match token {
            Token::Literal(byte) => {
                out.push(*byte);
                continue;
            }
            Token::RepeatLast => (last_length, last_distance),
            Token::RepeatOld { back, length } => (*length, ring[(newest + 4 - back) & 3]),
            Token::ShortMatch { distance } => (2, *distance),
            Token::Match { length, distance } => (*length, *distance),
        };
        for _ in 0..length {
            out.push(out[out.len() - usize::try_from(distance).unwrap()]);
        }
        ring[newest & 3] = distance;
        newest += 1;
        (last_length, last_distance) = (length, distance);
    }
    out[before.len()..].to_vec()
}

fn rar15_ops() -> Vec<Op> {
    let mut ops = literals(&noise(9000, 5));
    ops.extend(literals(b"the quick brown fox jumps over the lazy dog"));
    ops.extend([
        Op::ShortMatch {
            length: 4,
            distance: 4,
        },
        Op::ShortMatch {
            length: 10,
            distance: 256,
        },
        Op::Repeat,
        Op::Repeat,
        Op::Repeat,
        Op::Repeat,
        Op::LongMatch {
            length: 11,
            distance: 7,
        },
        Op::LongMatch {
            length: 40,
            distance: 300,
        },
        Op::LongMatch {
            length: 4,
            distance: 0x2001,
        },
        Op::LongMatch {
            length: 200,
            distance: 3000,
        },
        Op::Literal(b'!'),
        Op::ShortMatch {
            length: 2,
            distance: 1,
        },
    ]);
    for round in 0..120u32 {
        ops.push(Op::LongMatch {
            length: 20 + round,
            distance: 1000 + round * 7,
        });
        ops.push(Op::Literal(u8::try_from(round).unwrap()));
    }
    ops
}

#[test]
fn rar_1_5_files_of_versions_13_to_15_are_decoded_to_their_bytes() {
    let ops = rar15_ops();
    let contents = Writer::output_of(&ops, &[]);
    for version in [13, 14, 15] {
        let packed = Writer::new().entry(&ops);
        let walked = walked(archive(&[of_version(version, "a.bin", &contents, packed)]));
        assert_eq!(
            walked.parts,
            std::slice::from_ref(&contents),
            "version {version}"
        );
        assert!(walked.reached.is_empty(), "{:?}", walked.reached);
    }
}

#[test]
fn a_rar_1_5_file_enters_and_leaves_the_literal_only_mode() {
    let mut ops = literals(&text(20, "literal only"));
    ops.push(Op::LongMatch {
        length: 30,
        distance: 41,
    });
    ops.extend(literals(
        b"and then literals again until the mode starts once more",
    ));
    ops.push(Op::ShortMatch {
        length: 5,
        distance: 9,
    });
    let contents = Writer::output_of(&ops, &[]);
    let walked = walked(archive(&[of_version(
        15,
        "a.txt",
        &contents,
        Writer::new().entry(&ops),
    )]));
    assert_eq!(walked.parts, [contents]);
}

#[test]
fn a_rar_1_5_file_is_decoded_past_its_declared_size_and_every_byte_is_scanned() {
    let mut ops = literals(b"fourteen bytes");
    ops.push(Op::LongMatch {
        length: 100,
        distance: 14,
    });
    let decoded = Writer::output_of(&ops, &[]);
    let walked = walked(archive(&[of_version(
        15,
        "a.txt",
        &decoded,
        Writer::new().entry(&ops),
    )
    .declaring(15)]));
    assert_eq!(walked.parts, [decoded]);
}

#[test]
fn a_rar_1_5_file_decoded_past_the_file_size_limit_is_not_scanned_and_ends_the_walk() {
    let mut ops = literals(b"fourteen bytes");
    ops.push(Op::LongMatch {
        length: 100,
        distance: 14,
    });
    let decoded = Writer::output_of(&ops, &[]);
    for (room, limit) in [
        (
            Room {
                largest_file: Some(100),
                ..UNBOUNDED
            },
            Limit::LargestFile,
        ),
        (
            Room {
                largest_file: Some(1000),
                scan_bytes_left: Some(100),
                ..UNBOUNDED
            },
            Limit::LargestScan,
        ),
    ] {
        let refused_then_stored = archive(&[
            of_version(15, "a.txt", &decoded, Writer::new().entry(&ops)).declaring(15),
            Entry::file("b.txt", b"the stored file after it"),
        ]);
        let walked = walked_in_room(
            refused_then_stored.clone(),
            DEFAULT_DECODER_HISTORY,
            room,
            UnprovedExtraContent::LeftOut,
        );
        assert_eq!(walked.parts, Vec::<Vec<u8>>::new(), "{limit:?}");
        assert_eq!(walked.reached, [limit]);
        let beyond = walked_in_room(
            refused_then_stored.clone(),
            DEFAULT_DECODER_HISTORY,
            room,
            UnprovedExtraContent::Scanned,
        );
        assert_eq!(
            beyond.parts,
            [b"the stored file after it".to_vec()],
            "{limit:?}"
        );
        assert_eq!(beyond.reached, [limit]);
        let mut refused_with_a_broken_header = refused_then_stored.clone();
        refused_with_a_broken_header[RAR4_FIRST_FILE_HEADER_AT] ^= 1;
        let not_beyond = walked_in_room(
            refused_with_a_broken_header,
            DEFAULT_DECODER_HISTORY,
            room,
            UnprovedExtraContent::Scanned,
        );
        assert_eq!(not_beyond.parts, Vec::<Vec<u8>>::new(), "{limit:?}");
        assert!(not_beyond.reached.contains(&limit), "{limit:?}");
    }
}

#[test]
fn a_rar_1_5_file_is_solid_when_the_archive_is_marked_solid_and_a_file_was_extracted_before() {
    let first_ops = literals(b"0123456789 the first file");
    let second_ops = [
        Op::LongMatch {
            length: 11,
            distance: 25,
        },
        Op::Literal(b'!'),
    ];
    let first = Writer::output_of(&first_ops, &[]);
    let second = Writer::output_of(&second_ops, &first);
    let mut writer = Writer::new();
    let first_packed = writer.entry(&first_ops);
    let second_packed = writer.entry(&second_ops);
    let solid = walked(
        Archive::new(
            Format::Rar4,
            &[
                of_version(15, "a.txt", &first, first_packed),
                of_version(15, "b.txt", &second, second_packed),
            ],
        )
        .marked_as_solid()
        .bytes(),
    );
    assert_eq!(solid.parts, [first.clone(), second]);

    let fresh_ops = literals(b"a file of its own");
    let fresh = Writer::output_of(&fresh_ops, &[]);
    let walked = walked(archive(&[
        of_version(15, "a.txt", &first, Writer::new().entry(&first_ops)),
        of_version(15, "b.txt", &fresh, Writer::new().entry(&fresh_ops)).solid(),
    ]));
    assert_eq!(walked.parts, [first, fresh]);
}

#[test]
fn a_rar_2_0_file_of_every_kind_of_match_is_decoded_to_its_bytes() {
    let mut tokens: Vec<Token> = text(300, "every match")
        .into_iter()
        .map(Token::Literal)
        .collect();
    tokens.extend([
        Token::Match {
            length: 3,
            distance: 1,
        },
        Token::Match {
            length: 259,
            distance: 0x2000,
        },
        Token::ShortMatch { distance: 200 },
        Token::RepeatLast,
        Token::RepeatOld { back: 2, length: 7 },
        Token::RepeatOld {
            back: 4,
            length: 12,
        },
        Token::Match {
            length: 40,
            distance: 5000,
        },
        Token::RepeatOld { back: 1, length: 5 },
        Token::ShortMatch { distance: 1 },
        Token::RepeatLast,
    ]);
    let contents = lz20_output(&tokens, &[]);
    let mut stream = Stream::new();
    stream.block(&Block::Lz(tokens));
    for version in [20, 26] {
        let walked = walked(archive(&[of_version(
            version,
            "a.txt",
            &contents,
            stream_bytes(&[Block::Lz(
                contents.iter().map(|b| Token::Literal(*b)).collect(),
            )]),
        )]));
        assert_eq!(
            walked.parts,
            std::slice::from_ref(&contents),
            "version {version}"
        );
    }
    let walked = walked(archive(&[of_version(
        20,
        "a.txt",
        &contents,
        stream.take_bytes(),
    )]));
    assert_eq!(walked.parts, [contents]);
}

fn stream_bytes(blocks: &[Block]) -> Vec<u8> {
    let mut stream = Stream::new();
    for block in blocks {
        stream.block(block);
    }
    stream.take_bytes()
}

fn wave(length: usize, channels: usize) -> Vec<u8> {
    (0..length)
        .map(|at| {
            let channel = at % channels;
            let step = at / channels;
            u8::try_from((step * (3 + channel) + (step * step) / 50) & 0xff).unwrap()
        })
        .collect()
}

#[test]
fn rar_2_0_audio_blocks_of_one_to_four_channels_are_decoded_to_their_bytes() {
    for channels in 1..=4 {
        let bytes = wave(600, channels);
        let walked = walked(archive(&[of_version(
            20,
            "a.wav",
            &bytes,
            stream_bytes(&[Block::Audio {
                channels,
                bytes: bytes.clone(),
            }]),
        )]));
        assert_eq!(walked.parts, [bytes], "{channels} channels");
        assert!(walked.reached.is_empty(), "{:?}", walked.reached);
    }
}

#[test]
fn a_rar_2_0_file_switches_between_lz_and_audio_blocks() {
    let lead = text(10, "lead");
    let audio = wave(300, 2);
    let tail = b"tail after the audio".to_vec();
    let mut contents = lead.clone();
    contents.extend(&audio);
    contents.extend(&tail);
    let walked = walked(archive(&[of_version(
        26,
        "a.bin",
        &contents,
        stream_bytes(&[
            Block::Lz(lead.iter().map(|b| Token::Literal(*b)).collect()),
            Block::Audio {
                channels: 2,
                bytes: audio,
            },
            Block::Lz(tail.iter().map(|b| Token::Literal(*b)).collect()),
        ]),
    )]));
    assert_eq!(walked.parts, [contents]);
}

#[test]
fn a_solid_rar_2_0_file_continues_the_tables_window_and_audio_state_the_file_before_left() {
    let first = wave(100, 3);
    let second = wave(160, 3)[100..].to_vec();
    let mut stream = Stream::new();
    stream.block(&Block::Audio {
        channels: 3,
        bytes: first.clone(),
    });
    let first_packed = stream.take_bytes();
    stream.audio(&second);
    let second_packed = stream.take_bytes();
    let walked = walked(archive(&[
        of_version(20, "a.wav", &first, first_packed),
        of_version(20, "b.wav", &second, second_packed).solid(),
    ]));
    assert_eq!(walked.parts, [first, second]);
}

#[test]
fn a_solid_rar_2_0_lz_file_s_first_match_copies_the_bytes_of_the_file_before() {
    let first_tokens: Vec<Token> = b"0123456789 written by the first file"
        .iter()
        .map(|b| Token::Literal(*b))
        .collect();
    let first = lz20_output(&first_tokens, &[]);
    let second_tokens = [
        Token::Match {
            length: 10,
            distance: 36,
        },
        Token::Literal(b'!'),
    ];
    let second = lz20_output(&second_tokens, &first);
    let mut stream = Stream::new();
    stream.block(&Block::Lz(first_tokens));
    let first_packed = stream.take_bytes();
    stream.tokens(&second_tokens);
    let walked = walked(archive(&[
        of_version(20, "a.txt", &first, first_packed),
        of_version(20, "b.txt", &second, stream.take_bytes()).solid(),
    ]));
    assert_eq!(second, b"0123456789!");
    assert_eq!(walked.parts, [first, second]);
}

#[test]
fn a_table_header_after_a_rar_2_0_file_s_last_byte_is_read_for_the_solid_file_after_it() {
    let first = b"literals before the audio header".to_vec();
    let audio = wave(64, 1);
    let mut stream = Stream::new();
    stream.block(&Block::Lz(
        first.iter().map(|b| Token::Literal(*b)).collect(),
    ));
    stream.block(&Block::Audio {
        channels: 1,
        bytes: Vec::new(),
    });
    let first_packed = stream.take_bytes();
    stream.audio(&audio);
    let walked = walked(archive(&[
        of_version(20, "a.txt", &first, first_packed),
        of_version(20, "b.wav", &audio, stream.take_bytes()).solid(),
    ]));
    assert_eq!(walked.parts, [first, audio]);
}

#[test]
fn rar_1_5_and_rar_2_0_files_of_one_solid_archive_share_one_window() {
    let first: Vec<Token> = b"window written by version 20"
        .iter()
        .map(|b| Token::Literal(*b))
        .collect();
    let first_bytes = lz20_output(&first, &[]);
    let second_ops = [
        Op::LongMatch {
            length: 18,
            distance: 28,
        },
        Op::Literal(b'.'),
    ];
    let second = Writer::output_of(&second_ops, &first_bytes);
    let walked = walked(
        Archive::new(
            Format::Rar4,
            &[
                of_version(20, "a.txt", &first_bytes, stream_bytes(&[Block::Lz(first)])),
                of_version(15, "b.txt", &second, Writer::new().entry(&second_ops)),
            ],
        )
        .marked_as_solid()
        .bytes(),
    );
    assert_eq!(walked.parts, [first_bytes, second]);
}

#[test]
fn a_rar_2_0_file_whose_first_table_header_fails_writes_nothing_and_names_damage() {
    let mut stream = Stream::new();
    stream.raw_bits(0, 2);
    for symbol in 0..19 {
        stream.raw_bits(u64::from(symbol == 16), 4);
    }
    stream.raw_bits(0, 1);
    let mut packed = stream.take_bytes();
    packed.extend([0u8; 40]);
    let walked = walked(archive(&[of_version(20, "a.txt", b"never", packed)]));
    assert_eq!(walked.parts, Vec::<Vec<u8>>::new());
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_rar_2_0_table_header_failing_after_a_file_s_last_byte_names_damage_and_its_solid_successor_decodes_on()
 {
    let first = b"literals before a failing table header".to_vec();
    let mut stream = Stream::new();
    stream.block(&Block::Lz(
        first.iter().map(|b| Token::Literal(*b)).collect(),
    ));
    let table_header_symbol_of_nine_bit_codes = 269;
    stream.raw_bits(table_header_symbol_of_nine_bit_codes, 9);
    stream.raw_bits(0b10, 2);
    stream.raw_bits(0, 2);
    for symbol in 0..19 {
        stream.raw_bits(u64::from(symbol == 16), 4);
    }
    stream.raw_bits(0, 1);
    let mut first_packed = stream.take_bytes();
    first_packed.extend([0u8; 8]);
    let walked = walked(archive(&[
        of_version(20, "a.txt", &first, first_packed),
        of_version(20, "b.wav", &[0; 20], vec![0; 60]).solid(),
    ]));
    assert_eq!(walked.parts, [first, vec![0; 20]]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn rar_1_5_and_rar_2_0_old_style_comments_are_decoded_and_scanned() {
    let ops = literals(b"a comment packed by the version 15 decoder");
    let comment = Writer::output_of(&ops, &[]);
    let after = b"the file after the comment".to_vec();
    let walked15 = walked(
        Archive::new(Format::Rar4, &[Entry::file("after.txt", &after)])
            .with_packed_old_style_comment_of_version(
                &comment,
                Writer::new().entry(&ops),
                u16::try_from(comment.len()).unwrap(),
                15,
            )
            .bytes(),
    );
    assert_eq!(walked15.parts, [nul_ended(&comment), after.clone()]);
    let comment = b"a comment packed by the version 20 decoder".to_vec();
    let walked20 = walked(
        Archive::new(Format::Rar4, &[Entry::file("after.txt", &after)])
            .with_packed_old_style_comment_of_version(
                &comment,
                stream_bytes(&[Block::Lz(
                    comment.iter().map(|b| Token::Literal(*b)).collect(),
                )]),
                u16::try_from(comment.len()).unwrap(),
                20,
            )
            .bytes(),
    );
    assert_eq!(walked20.parts, [nul_ended(&comment), after]);
}

#[test]
fn rar_1_5_and_rar_2_0_decoding_is_charged_until_the_scan_runs_out() {
    let ops = literals(&noise(120_000, 9));
    let contents = Writer::output_of(&ops, &[]);
    let rar15 = archive(&[of_version(
        15,
        "a.bin",
        &contents,
        Writer::new().entry(&ops),
    )]);
    let rar15_control = archive(&[of_version(
        15,
        "a.bin",
        b"x",
        Writer::new().entry(&literals(b"x")),
    )]);
    let mut stream = Stream::new();
    stream.block(&Block::Lz(vec![Token::Literal(b'x')]));
    for _ in 0..20_000 {
        stream.tokens(&[Token::ShortMatch { distance: 1 }]);
    }
    let matched = vec![b'x'; 1 + 2 * 20_000];
    let rar20 = archive(&[of_version(20, "a.bin", &matched, stream.take_bytes())]);
    let rar20_control = archive(&[of_version(
        20,
        "a.bin",
        b"x",
        stream_bytes(&[Block::Lz(vec![Token::Literal(b'x')])]),
    )]);
    let headers = |count: usize| {
        let mut stream = Stream::new();
        for _ in 0..count {
            stream.block(&Block::Lz(Vec::new()));
        }
        stream.tokens(&[Token::Literal(b'x')]);
        archive(&[of_version(20, "a.bin", b"x", stream.take_bytes())])
    };
    for (name, control, heavy, whole) in [
        ("1.5", rar15_control, rar15, contents),
        ("2.0", rar20_control, rar20, matched),
        ("2.0 headers", headers(1), headers(3000), b"x".to_vec()),
    ] {
        assert_eq!(walked(heavy.clone()).parts, [whole], "{name} unrestricted");
        let allowance = least_allowance_completing(&control);
        let walked = walked_with_work(heavy, &WorkMeter::allowing(allowance));
        assert!(
            matches!(walked, Err(ModuleError::Input(InputError::WorkSpent))),
            "{name}: {walked:?}"
        );
    }
}

#[test]
fn a_rar_1_5_or_rar_2_0_window_that_does_not_fit_the_decoder_memory_is_not_decoded() {
    let contents = b"a file with a four megabyte window".to_vec();
    let ops = literals(&contents);
    let walked = walked_within(
        archive(&[
            of_version(15, "a.txt", &contents, Writer::new().entry(&ops)).with_a_rar4_window_of(6),
            of_version(
                20,
                "b.txt",
                &contents,
                stream_bytes(&[Block::Lz(
                    contents.iter().map(|b| Token::Literal(*b)).collect(),
                )]),
            )
            .with_a_rar4_window_of(6),
        ]),
        1024 * 1024,
    );
    assert_eq!(walked.parts, Vec::<Vec<u8>>::new());
    assert_eq!(
        walked.reached,
        [Limit::LargestDecoderHistory, Limit::LargestDecoderHistory]
    );
}

fn nul_ended(comment: &[u8]) -> Vec<u8> {
    let mut ended = comment.to_vec();
    ended.push(0);
    ended
}

#[test]
fn a_zero_bit_after_two_rar_1_5_repeats_starts_the_repeat_count_again() {
    let mut ops = literals(b"abcdefgh");
    ops.extend([
        Op::ShortMatch {
            length: 4,
            distance: 4,
        },
        Op::Repeat,
        Op::Repeat,
        Op::RepeatByItsIndex,
        Op::Repeat,
        Op::Repeat,
        Op::Repeat,
        Op::Literal(b'.'),
    ]);
    let contents = Writer::output_of(&ops, &[]);
    let walked = walked(archive(&[of_version(
        15,
        "a.txt",
        &contents,
        Writer::new().entry(&ops),
    )]));
    assert_eq!(walked.parts, [contents]);
}

#[test]
fn a_rar_1_5_file_after_one_whose_window_did_not_fit_continues_it_and_is_named_not_decoded() {
    let first_ops = literals(b"the first file, whose window is four megabytes");
    let second_ops = [
        Op::LongMatch {
            length: 20,
            distance: 10,
        },
        Op::Literal(b'!'),
    ];
    let first = Writer::output_of(&first_ops, &[]);
    let second = Writer::output_of(&second_ops, &first);
    let mut writer = Writer::new();
    let first_packed = writer.entry(&first_ops);
    let second_packed = writer.entry(&second_ops);
    let walked = walked_within(
        Archive::new(
            Format::Rar4,
            &[
                of_version(15, "a.txt", &first, first_packed).with_a_rar4_window_of(6),
                of_version(15, "b.txt", &second, second_packed),
            ],
        )
        .marked_as_solid()
        .bytes(),
        1024 * 1024,
    );
    assert_eq!(walked.parts, Vec::<Vec<u8>>::new());
    assert_eq!(
        walked.reached,
        [Limit::LargestDecoderHistory, Limit::LargestDecoderHistory]
    );
}

#[test]
fn one_long_rar_1_5_or_rar_2_0_entry_stops_inside_the_entry_when_the_work_budget_runs_out() {
    let mut matching_ops = literals(b"abcdefg");
    matching_ops.extend((0..8_000).map(|_| Op::LongMatch {
        length: 200,
        distance: 7,
    }));
    for (name, ops) in [
        ("1.5 literals", literals(&noise(200_000, 9))),
        ("1.5 long matches", matching_ops),
    ] {
        let contents = Writer::output_of(&ops, &[]);
        let entry = of_version(15, "a.bin", &contents, Writer::new().entry(&ops));
        assert_the_work_budget_stops_inside_the_entry(name, walk_of(&archive(&[entry])));
    }
    let literal_tokens: Vec<Token> = noise(200_000, 9).into_iter().map(Token::Literal).collect();
    let mut matching_tokens = vec![Token::Literal(b'x')];
    matching_tokens.extend((0..8_000).map(|_| Token::Match {
        length: 200,
        distance: 1,
    }));
    for (name, tokens) in [
        ("2.0 literals", literal_tokens),
        ("2.0 long matches", matching_tokens),
    ] {
        let contents = lz20_output(&tokens, &[]);
        let entry = of_version(20, "a.bin", &contents, stream_bytes(&[Block::Lz(tokens)]));
        assert_the_work_budget_stops_inside_the_entry(name, walk_of(&archive(&[entry])));
    }
}
