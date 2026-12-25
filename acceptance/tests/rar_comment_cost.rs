#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;
#[path = "builders/rar20_compression.rs"]
#[allow(dead_code)]
mod rar20_compression;
#[path = "builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;

use std::path::Path;

use acceptance::{
    compile, instructions_to_measure_scan, release_binaries, run, scratch_directory, write_file,
};
use flate2::Crc;
use rar_archive::{Archive, Checksum, Entry, Format, rar_archive};
use rar3_compression::{FilterRecord, StandardFilter};
use rar3_ppmd_encoding::{PpmdEncoder, PpmdHeader};
use serde_json::Value;

const FILE_TYPES: &[u8] = b"0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR\n";
const ONE_SIGNATURE: &[u8] = b"Own.Mark:0:*:5a5a5a51\n";
const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
const COMMENTS: usize = 4;
const TINY_COMMENTS: usize = 500;
const COMMENTS_IN_FILE_HEADERS: usize = 60;
const LONG: usize = 2 * 1024 * 1024;
const SHORT: usize = 128 * 1024;
const LONGEST_IN_A_FILE_HEADER: usize = 65_000;
const FILTERED_BLOCK: u32 = 0x1_0000;
const BLOCKS_OF_ONE_BYTE: usize = 8_000;
const FILTERS_THAT_KEEP_WAITING: usize = 8_191;
const RELEASES_WALKING_OVER_THEM: usize = 500;
const FILTERS_BEFORE_A_BLOCK_NOT_YET_WHOLE: usize = 7_600;

fn letters(length: usize) -> Vec<u8> {
    (0u32..)
        .map(|at| at.wrapping_mul(2_654_435_761).to_le_bytes()[3])
        .take(length)
        .collect()
}

fn after_a_file(format: Format, comments: usize, comment: &Entry) -> Vec<u8> {
    let mut entries = vec![Entry::file("a", b"a file of words")];
    entries.extend(std::iter::repeat_n(comment.clone(), comments));
    rar_archive(format, &entries)
}

fn comment(contents: &[u8], packed: Vec<u8>) -> Entry {
    Entry::service("CMT", contents).packed_as(packed)
}

fn failing_its_crc(contents: &[u8], packed: Vec<u8>) -> Entry {
    let mut others = contents.to_vec();
    others[0] ^= 1;
    comment(&others, packed)
}

fn listing_another_hash(entry: Entry) -> Entry {
    Entry {
        checksum: Checksum::Blake2sp([0; 32]),
        ..entry
    }
}

fn in_utf_16(mut archive: Vec<u8>) -> Vec<u8> {
    const COMMENT_HEADER_START: [u8; 3] = [0x7a, 0x00, 0x80];
    const ATTRIBUTES_AT: usize = 28;
    let starts: Vec<usize> = archive
        .windows(COMMENT_HEADER_START.len())
        .enumerate()
        .filter(|(_, window)| *window == COMMENT_HEADER_START)
        .map(|(at, _)| at - 2)
        .collect();
    assert_eq!(starts.len(), COMMENTS);
    for at in starts {
        archive[at + ATTRIBUTES_AT..at + ATTRIBUTES_AT + 4].copy_from_slice(&[1, 0, 0, 0]);
        let size = usize::from(archive[at + 5]);
        let check = low_crc_of(&archive[at + 2..at + size]);
        archive[at..at + 2].copy_from_slice(&check);
    }
    archive
}

fn low_crc_of(bytes: &[u8]) -> [u8; 2] {
    let mut crc = Crc::new();
    crc.update(bytes);
    let [low, high, ..] = crc.sum().to_le_bytes();
    [low, high]
}

struct InAFileHeader {
    version: u8,
    method: u8,
    declared: usize,
    packed: Vec<u8>,
}

impl InAFileHeader {
    fn block(&self) -> Vec<u8> {
        let size = u16::try_from(13 + self.packed.len()).unwrap();
        let mut header = vec![0x75, 0, 0];
        header.extend(size.to_le_bytes());
        header.extend(u16::try_from(self.declared).unwrap().to_le_bytes());
        header.extend([self.version, self.method, 0xff, 0xff]);
        [low_crc_of(&header).as_slice(), &header, &self.packed].concat()
    }

    fn archive(&self, files: usize) -> Vec<u8> {
        const HOLDS_A_COMMENT: u8 = 0x08;
        let archive = Archive::new(Format::Rar4, &[Entry::file("a", b"a file of words")]);
        let at = archive.entry_offsets()[0];
        let bytes = archive.without_an_end().bytes();
        let (before, file) = bytes.split_at(at);
        let size = usize::from(u16::from_le_bytes([file[5], file[6]]));
        let block = self.block();
        let mut header = file[2..size].to_vec();
        header[1] |= HOLDS_A_COMMENT;
        let longer = u16::try_from(size + block.len()).unwrap();
        header[3..5].copy_from_slice(&longer.to_le_bytes());
        let file = [
            low_crc_of(&header).as_slice(),
            &header,
            &block,
            &file[size..],
        ]
        .concat();
        [before, &file.repeat(files)].concat()
    }
}

fn rar20(contents: &[u8]) -> Vec<u8> {
    use rar20_compression::Token;
    let mut tokens = vec![Token::Literal(contents[0])];
    let mut left = contents.len() - 1;
    while left > 2 {
        let length = left.min(200);
        tokens.push(Token::Match {
            length: u64::try_from(length).unwrap(),
            distance: 1,
        });
        left -= length;
    }
    tokens.extend(std::iter::repeat_n(Token::Literal(contents[0]), left));
    let mut stream = rar20_compression::Stream::new();
    stream.block(&rar20_compression::Block::Lz(tokens));
    stream.take_bytes()
}

fn rar20_audio(contents: &[u8]) -> Vec<u8> {
    let mut stream = rar20_compression::Stream::new();
    stream.block(&rar20_compression::Block::Audio {
        channels: 4,
        bytes: contents.to_vec(),
    });
    stream.take_bytes()
}

fn rar15(contents: &[u8]) -> Vec<u8> {
    rar15_compression::Writer::new().entry(&rar15_compression::literals(contents))
}

fn ppmd(contents: &[u8]) -> Vec<u8> {
    let mut encoder = PpmdEncoder::new();
    let mut symbols = encoder.text(contents);
    symbols.extend(encoder.end_of_file());
    encoder.block(PpmdHeader::reset(6, 0), &symbols)
}

fn filtered(filter: StandardFilter, registers: &[(usize, u32)]) -> (Vec<u8>, Vec<u8>) {
    const FILTERS_ON_THE_BLOCK: usize = 8;
    let record =
        FilterRecord::new_program(filter.program(), 0, FILTERED_BLOCK).with_registers(registers);
    let contents = vec![0; usize::try_from(FILTERED_BLOCK).unwrap()];
    let mut tokens = vec![rar3_compression::Token::Filter(record); FILTERS_ON_THE_BLOCK];
    tokens.extend(rar3_compression::tokens_for(&contents));
    let packed = rar3_compression::compressed_blocks(&[rar3_compression::Block::of(tokens)]);
    (contents, packed)
}

fn comments_after_a_file() -> Vec<(&'static str, Vec<u8>)> {
    let zeros = vec![0; LONG];
    let (words, stored) = (letters(SHORT), letters(LONG));
    let rar5 = rar5_compression::compressed(&zeros);
    let rar3 = rar3_compression::compressed(&zeros);
    let literals5 = rar5_compression::compressed_blocks(&[rar5_compression::Block::of(
        rar5_compression::literals(&words),
    )]);
    let literals3 = rar3_compression::compressed_blocks(&[rar3_compression::Block::of(
        rar3_compression::literals(&words),
    )]);
    let of_five = |entry: &Entry| after_a_file(Format::Rar5, COMMENTS, entry);
    let of_four = |entry: &Entry| after_a_file(Format::Rar4, COMMENTS, entry);
    let of_version = |version, contents: &[u8], packed| {
        after_a_file(
            Format::Rar4,
            COMMENTS,
            &failing_its_crc(contents, packed).of_rar4_version(version),
        )
    };
    vec![
        ("RAR 5, another hash", {
            of_five(&listing_another_hash(comment(&zeros, rar5.clone())))
        }),
        ("RAR 5, a failing CRC", {
            of_five(&failing_its_crc(&zeros, rar5.clone()))
        }),
        (
            "RAR 5, zero bytes only",
            of_five(&comment(&zeros, rar5.clone())),
        ),
        ("RAR 5, declared to hold less", {
            of_five(&failing_its_crc(&zeros, rar5).declaring(5))
        }),
        (
            "RAR 5, literals",
            of_five(&failing_its_crc(&words, literals5)),
        ),
        ("RAR 5, stored, another hash", {
            of_five(&listing_another_hash(Entry::service("CMT", &stored)))
        }),
        ("RAR 3, a failing CRC", {
            of_four(&failing_its_crc(&zeros, rar3.clone()))
        }),
        (
            "RAR 3, zero bytes only",
            of_four(&comment(&zeros, rar3.clone())),
        ),
        (
            "RAR 3, UTF-16",
            in_utf_16(of_four(&comment(&zeros, rar3.clone()))),
        ),
        ("RAR 3, declared to hold less", {
            of_four(&failing_its_crc(&zeros, rar3).declaring(5))
        }),
        (
            "RAR 3, literals",
            of_four(&failing_its_crc(&words, literals3)),
        ),
        (
            "RAR 3, PPMd",
            of_four(&failing_its_crc(&words, ppmd(&words))),
        ),
        ("RAR 2.0", of_version(20, &zeros, rar20(&zeros))),
        (
            "RAR 2.0, audio",
            of_version(20, &words, rar20_audio(&words)),
        ),
        ("RAR 1.5", of_version(15, &words, rar15(&words))),
    ]
}

fn filtered_comments() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("RAR 3, audio filters", StandardFilter::Audio, &[(0, 1)][..]),
        (
            "RAR 3, picture filters",
            StandardFilter::Picture,
            &[(0, 300)],
        ),
        ("RAR 3, delta filters", StandardFilter::Delta, &[(0, 1)]),
        ("RAR 3, x86 filters", StandardFilter::X86CallsAndJumps, &[]),
        ("RAR 3, Itanium filters", StandardFilter::Itanium, &[]),
    ]
    .into_iter()
    .map(|(name, filter, registers)| {
        let (contents, packed) = filtered(filter, registers);
        let comment = failing_its_crc(&contents, packed);
        (name, after_a_file(Format::Rar4, COMMENTS, &comment))
    })
    .collect()
}

fn filters_on_blocks_of_one_byte() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("RAR 3, delta filters of one byte", StandardFilter::Delta, 1),
        (
            "RAR 3, delta filters of more channels than bytes",
            StandardFilter::Delta,
            1_024,
        ),
        (
            "RAR 3, audio filters of more channels than bytes",
            StandardFilter::Audio,
            128,
        ),
    ]
    .into_iter()
    .map(|(name, filter, channels)| {
        let first =
            FilterRecord::new_program(filter.program(), 0, 1).with_registers(&[(0, channels)]);
        let again = FilterRecord {
            number: None,
            start: 0,
            length: None,
            registers: vec![(0, channels)],
            program: None,
        };
        let mut tokens = vec![
            rar3_compression::Token::Filter(first),
            rar3_compression::Token::Literal(1),
        ];
        for _ in 1..BLOCKS_OF_ONE_BYTE {
            tokens.push(rar3_compression::Token::Filter(again.clone()));
            tokens.push(rar3_compression::Token::Literal(1));
        }
        let packed = rar3_compression::compressed_blocks(&[rar3_compression::Block::of(tokens)]);
        let comment = failing_its_crc(&[1; BLOCKS_OF_ONE_BYTE], packed);
        (name, after_a_file(Format::Rar4, COMMENTS, &comment))
    })
    .collect()
}

fn walked_over_by_every_release() -> Vec<u8> {
    use rar5_compression::{Block, FilterKind, Token};
    let filter = |length| Token::Filter {
        start: 0,
        length,
        kind: FilterKind::Delta { channels: 1 },
    };
    let mut tokens = vec![Token::Literal(1)];
    tokens.extend(vec![filter(0); FILTERS_THAT_KEEP_WAITING]);
    for _ in 0..RELEASES_WALKING_OVER_THEM {
        tokens.push(filter(1));
        tokens.push(Token::Literal(1));
    }
    rar5_compression::compressed_blocks(&[Block::of(tokens)])
}

fn walked_over_twice_while_a_block_is_not_whole() -> Vec<u8> {
    use rar5_compression::{Block, FilterKind, Token};
    const LENGTH_OF_THE_BLOCK: u32 = 0x3_ffff;
    const MATCHES_TO_NEAR_THE_END_OF_THE_WINDOW: usize = 64;
    let filter = |length| Token::Filter {
        start: 0,
        length,
        kind: FilterKind::Unknown(7),
    };
    let mut tokens = vec![Token::Literal(1); 9];
    tokens.extend(vec![filter(0); FILTERS_BEFORE_A_BLOCK_NOT_YET_WHOLE]);
    tokens.push(filter(LENGTH_OF_THE_BLOCK));
    tokens.extend(vec![
        Token::Match {
            length: 4_000,
            distance: 1,
        };
        MATCHES_TO_NEAR_THE_END_OF_THE_WINDOW
    ]);
    tokens.push(Token::Match {
        length: 2_144,
        distance: 1,
    });
    for _ in 0..RELEASES_WALKING_OVER_THEM {
        tokens.push(filter(0));
        tokens.push(Token::Literal(1));
    }
    rar5_compression::compressed_blocks(&[Block::of(tokens)])
}

fn tiny_comments() -> Vec<(&'static str, Vec<u8>)> {
    let few = b"a few words";
    let many = |format, packed| after_a_file(format, TINY_COMMENTS, &failing_its_crc(few, packed));
    let many_stored = |format| {
        let stored = Entry {
            compressed: false,
            ..failing_its_crc(few, few.to_vec())
        };
        after_a_file(format, TINY_COMMENTS, &stored)
    };
    vec![
        ("RAR 5, many of a few words", {
            many(Format::Rar5, rar5_compression::compressed(few))
        }),
        ("RAR 3, many of a few words", {
            many(Format::Rar4, rar3_compression::compressed(few))
        }),
        ("RAR 5, many that do not decode", {
            many(Format::Rar5, vec![0; 3])
        }),
        ("RAR 3, many that do not decode", {
            many(Format::Rar4, vec![0; 3])
        }),
        ("RAR 5, many stored, a failing CRC", {
            many_stored(Format::Rar5)
        }),
        ("RAR 3, many stored, a failing CRC", {
            many_stored(Format::Rar4)
        }),
    ]
}

fn comments_in_file_headers() -> Vec<(&'static str, Vec<u8>)> {
    const BEST: u8 = 0x35;
    const STORED: u8 = 0x30;
    let zeros = vec![0; LONGEST_IN_A_FILE_HEADER];
    let few = b"a few words";
    [
        (
            "in a file header, RAR 1.5",
            15,
            BEST,
            8_000,
            rar15(&letters(8_000)),
            COMMENTS_IN_FILE_HEADERS,
        ),
        (
            "in a file header, RAR 2.0",
            20,
            BEST,
            zeros.len(),
            rar20(&zeros),
            COMMENTS_IN_FILE_HEADERS,
        ),
        (
            "in a file header, RAR 2.0, declared to hold less",
            20,
            BEST,
            5,
            rar20(&zeros),
            COMMENTS_IN_FILE_HEADERS,
        ),
        (
            "in a file header, RAR 3",
            29,
            BEST,
            zeros.len(),
            rar3_compression::compressed(&zeros),
            COMMENTS_IN_FILE_HEADERS,
        ),
        (
            "in a file header, RAR 3, declared to hold less",
            29,
            BEST,
            5,
            rar3_compression::compressed(&zeros),
            COMMENTS_IN_FILE_HEADERS,
        ),
        (
            "in a file header, stored",
            15,
            STORED,
            60_000,
            letters(60_000),
            COMMENTS_IN_FILE_HEADERS,
        ),
        (
            "in a file header, many of a few words, RAR 1.5",
            15,
            BEST,
            few.len(),
            rar15(few),
            TINY_COMMENTS,
        ),
        (
            "in a file header, many of a few words, RAR 2.0",
            20,
            BEST,
            few.len(),
            rar20(few),
            TINY_COMMENTS,
        ),
    ]
    .into_iter()
    .map(|(name, version, method, declared, packed, files)| {
        let comment = InAFileHeader {
            version,
            method,
            declared,
            packed,
        };
        (name, comment.archive(files))
    })
    .collect()
}

fn waiting_filters(count: usize) -> (Vec<u8>, Vec<u8>) {
    use rar3_compression::{Block, Token};
    let first =
        FilterRecord::new_program(StandardFilter::Delta.program(), 0, 1).with_registers(&[(0, 1)]);
    let later = FilterRecord {
        number: None,
        start: 0,
        length: None,
        registers: Vec::new(),
        program: None,
    };
    let mut tokens = vec![Token::Filter(first), Token::Literal(1)];
    for _ in 1..count {
        tokens.push(Token::Filter(later.clone()));
        tokens.push(Token::Literal(1));
    }
    (
        vec![1; count],
        rar3_compression::compressed_blocks(&[Block::of(tokens)]),
    )
}

fn long_codes(count: usize) -> Vec<u8> {
    use rar5_compression::{Block, Lengths, LengthsWritten, Token};
    let mut lengths = Lengths::complete();
    lengths.all.fill(0);
    lengths.all[65] = 14;
    lengths.all[262] = 15;
    lengths.all[306 + 10] = 15;
    lengths.all[306 + 64] = 15;
    lengths.all[306 + 64 + 16] = 15;
    let mut tokens = vec![Token::Literal(65); 40];
    tokens.extend(vec![
        Token::Match {
            length: 2,
            distance: 33
        };
        count
    ]);
    let block = Block {
        tokens,
        tables: Some((lengths, LengthsWritten::OneByOne)),
        last: true,
    };
    rar5_compression::compressed_blocks(&[block])
}

fn one_byte_filters(count: usize) -> Vec<u8> {
    use rar5_compression::{Block, FilterKind, Token};
    let mut tokens = Vec::new();
    for _ in 0..count {
        tokens.push(Token::Filter {
            start: 0,
            length: 1,
            kind: FilterKind::Delta { channels: 32 },
        });
        tokens.push(Token::Literal(1));
    }
    rar5_compression::compressed_blocks(&[Block::of(tokens)])
}

fn growing(rounds: usize) -> Vec<u8> {
    let text = b"a few words";
    let file = |shift| {
        Entry::file("a", text)
            .packed_as(rar5_compression::compressed(text))
            .with_a_dictionary_of(shift)
    };
    let mut entries = Vec::new();
    for _ in 0..rounds {
        entries.push(file(6));
        entries.push(file(7).solid());
        entries.push(file(13).solid());
    }
    rar_archive(Format::Rar5, &entries)
}

fn many_steps_that_write_little() -> Vec<(&'static str, Vec<u8>)> {
    const WAITING: usize = 8_000;
    const SYMBOLS: usize = 40_000;
    let not_utf_8 = vec![0xff; LONG];
    let (contents, waiting) = waiting_filters(WAITING);
    let of_five = |comments, entry: &Entry| after_a_file(Format::Rar5, comments, entry);
    vec![
        ("RAR 3, many waiting filters", {
            after_a_file(Format::Rar4, COMMENTS, &failing_its_crc(&contents, waiting))
        }),
        ("RAR 5, filters of one byte", {
            of_five(
                COMMENTS,
                &failing_its_crc(&vec![1; WAITING], one_byte_filters(WAITING)),
            )
        }),
        ("RAR 5, filters that keep waiting", {
            of_five(
                COMMENTS,
                &failing_its_crc(
                    &[1; RELEASES_WALKING_OVER_THEM + 1],
                    walked_over_by_every_release(),
                ),
            )
        }),
        ("RAR 5, filters waiting before a block not yet whole", {
            of_five(
                COMMENTS,
                &comment(b"other", walked_over_twice_while_a_block_is_not_whole())
                    .declaring(15 << 20),
            )
        }),
        ("RAR 5, long codes", {
            let contents = vec![65; 40 + 2 * SYMBOLS];
            of_five(COMMENTS, &failing_its_crc(&contents, long_codes(SYMBOLS)))
        }),
        ("RAR 5, no character of UTF-8", {
            let packed = rar5_compression::compressed(&not_utf_8);
            of_five(COMMENTS, &failing_its_crc(&not_utf_8, packed))
        }),
        ("RAR 5, files growing the window", growing(5)),
    ]
}

fn units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(
        std::process::Command::new(&release_binaries().unwrap().debar)
            .arg("measure-scan")
            .arg("--image")
            .arg(image)
            .arg(input),
    )
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured["work_units"].as_u64().unwrap()
}

fn charged_below_their_cost(
    group: &str,
    archives: Vec<(&'static str, Vec<u8>)>,
) -> Vec<&'static str> {
    let directory = scratch_directory(group).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES).unwrap();
    write_file(&databases.join("own.ndb"), ONE_SIGNATURE).unwrap();
    let image = compile(&databases, &directory, "rar-comment-cost")
        .unwrap()
        .image;
    let spent_and_charged = |archive: &[u8]| {
        let input = directory.join("input");
        write_file(&input, archive).unwrap();
        let spent =
            instructions_to_measure_scan(&image, std::slice::from_ref(&input), &directory).unwrap();
        (spent, units_to_scan(&image, &input))
    };
    let (least_spent, least_charged) = spent_and_charged(&rar_archive(
        Format::Rar5,
        &[Entry::file("a", b"a file of words")],
    ));
    let mut overspent = Vec::new();
    for (name, archive) in archives {
        let (spent, charged) = spent_and_charged(&archive);
        let (spent, charged) = (spent - least_spent, charged - least_charged);
        println!(
            "{name}: {} instructions a unit, {charged} units, {} bytes",
            spent / charged.max(1),
            archive.len()
        );
        if spent > charged * INSTRUCTIONS_A_UNIT_STANDS_FOR * MOST_WORK_DONE_FOR_THE_WORK_CHARGED {
            overspent.push(name);
        }
    }
    overspent
}

const NONE: [&str; 0] = [];

#[test]
fn a_rar_comment_no_byte_of_which_is_matched_is_charged_what_it_costs() {
    let archives = comments_after_a_file();
    assert_eq!(charged_below_their_cost("rar-comment-cost", archives), NONE);
}

#[test]
fn a_rar_comment_made_by_filters_is_charged_what_it_costs() {
    let archives = [filtered_comments(), filters_on_blocks_of_one_byte()].concat();
    assert_eq!(charged_below_their_cost("rar-filter-cost", archives), NONE);
}

#[test]
fn many_small_rar_comments_are_charged_what_they_cost() {
    let archives = [tiny_comments(), comments_in_file_headers()].concat();
    assert_eq!(
        charged_below_their_cost("rar-small-comment-cost", archives),
        NONE
    );
}

#[test]
fn a_rar_comment_of_many_steps_that_write_little_is_charged_what_it_costs() {
    let archives = many_steps_that_write_little();
    assert_eq!(charged_below_their_cost("rar-step-cost", archives), NONE);
}
