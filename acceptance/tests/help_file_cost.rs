#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};

use acceptance::help_file::{HelpFile, RESET_TABLE};
use acceptance::lzx_compression::{
    FRAME_BYTES, LzxBlock, LzxBlocks, LzxCodes, LzxSettings, LzxToken, lzx_frames, lzx_of_blocks,
};
use acceptance::{
    compile, instruction_counter, release_binaries, run, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &[u8] = b"0:0:49545346:Help:CL_TYPE_ANY:CL_TYPE_MSCHM\n";
const ONE_SIGNATURE: &[u8] = b"Own.Mark:0:*:5a5a5a51\n";
const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 18;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 60;
const WINDOW_BITS: u32 = 15;
const LONGEST_MATCH: usize = 257;
const DIRECTORY_PLACE_AT: usize = 72;
const DECLARED_LENGTH_AT: usize = 104;
const DIRECTORY_AT: usize = 120;
const DIRECTORY_HEADER_BYTES: usize = 84;
const BYTES_FROM_EITHER_END: usize = 4_000;
const INTERVALS_TOO_LONG_FOR_ONE_OBJECT: usize = 3_400;
const MEASURED_AT_ONCE: usize = 4;

struct Shape {
    what: String,
    file: Vec<u8>,
}

fn bytes_without_a_pattern(length: usize) -> Vec<u8> {
    (0..length)
        .scan(1u32, |state, _| {
            *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            Some(state.to_be_bytes()[0])
        })
        .collect()
}

fn coded(tokens: Vec<LzxToken>, length: usize) -> LzxBlock {
    LzxBlock::Coded {
        tokens,
        length,
        aligned: false,
        codes: LzxCodes::ByHowOftenTheyAreUsed,
    }
}

fn literals(bytes: &[u8]) -> Vec<LzxToken> {
    bytes.iter().copied().map(LzxToken::Literal).collect()
}

fn matches_of_two_bytes(aligned: bool, codes: LzxCodes) -> LzxBlock {
    let before = 600;
    let mut tokens = literals(&bytes_without_a_pattern(before));
    let mut at = before;
    for byte in bytes_without_a_pattern((FRAME_BYTES - before) / 2) {
        let spread = usize::from(byte) * 127;
        tokens.push(LzxToken::Match {
            length: 2,
            offset: 300 + spread % (at - 302),
        });
        at += 2;
    }
    LzxBlock::Coded {
        tokens,
        length: FRAME_BYTES,
        aligned,
        codes,
    }
}

fn matches_as_long_as_they_can_be() -> LzxBlock {
    let mut tokens = literals(b"ab");
    let mut left = FRAME_BYTES - 2;
    while left > 0 {
        let length = left.min(LONGEST_MATCH);
        if length < 2 {
            tokens.push(LzxToken::Literal(b'a'));
        } else {
            tokens.push(LzxToken::Match { length, offset: 2 });
        }
        left -= length;
    }
    coded(tokens, FRAME_BYTES)
}

fn blocks_of(count: usize, block: &LzxBlock, bytes_in_all: usize) -> Vec<LzxBlock> {
    let mut blocks = vec![block.clone(); count];
    let left = FRAME_BYTES - bytes_in_all;
    if left > 0 {
        blocks.push(coded(vec![LzxToken::Literal(0); left], left));
    }
    blocks
}

fn sections() -> Vec<(&'static str, usize, Vec<u8>)> {
    let nothing = |aligned| LzxBlock::Coded {
        tokens: Vec::new(),
        length: 0,
        aligned,
        codes: LzxCodes::ByHowOftenTheyAreUsed,
    };
    let text: Vec<u8> = (0..)
        .flat_map(|number: u32| format!("{number} ").into_bytes())
        .take(FRAME_BYTES)
        .collect();
    let longest = LzxCodes::AsLongAsTheyCanBe;
    let without_a_pattern = bytes_without_a_pattern(FRAME_BYTES);
    let encoded = |blocks: &[LzxBlock]| lzx_of_blocks(WINDOW_BITS, blocks).unwrap();
    let mut fails_at_its_end = encoded(&[matches_of_two_bytes(true, longest)]);
    fails_at_its_end.truncate(fails_at_its_end.len() - 6);
    fails_at_its_end.extend([0xff; 2048]);
    vec![
        (
            "digits, each a byte of its own",
            12,
            encoded(&[coded(literals(&text), FRAME_BYTES)]),
        ),
        (
            "two letters under the shortest codes",
            12,
            encoded(&[coded(literals(&b"ab".repeat(FRAME_BYTES / 2)), FRAME_BYTES)]),
        ),
        (
            "bytes of no pattern under the longest codes",
            12,
            encoded(&[LzxBlock::Coded {
                tokens: literals(&without_a_pattern),
                length: FRAME_BYTES,
                aligned: false,
                codes: longest,
            }]),
        ),
        (
            "the longest matches",
            60,
            encoded(&[matches_as_long_as_they_can_be()]),
        ),
        (
            "matches of two bytes",
            12,
            encoded(&[matches_of_two_bytes(true, LzxCodes::ByHowOftenTheyAreUsed)]),
        ),
        (
            "matches of two bytes under the longest codes",
            12,
            encoded(&[matches_of_two_bytes(true, longest)]),
        ),
        (
            "the same without aligned codes",
            12,
            encoded(&[matches_of_two_bytes(false, longest)]),
        ),
        ("a frame that fails at its end", 12, fails_at_its_end),
        (
            "bytes stored as they are",
            60,
            encoded(&[LzxBlock::Copied(without_a_pattern)]),
        ),
        (
            "stored blocks of nothing",
            2,
            encoded(&blocks_of(60_000, &LzxBlock::Copied(Vec::new()), 0)),
        ),
        (
            "stored blocks of one byte",
            2,
            encoded(&blocks_of(
                FRAME_BYTES,
                &LzxBlock::Copied(vec![0]),
                FRAME_BYTES,
            )),
        ),
        (
            "coded blocks of nothing",
            1,
            encoded(&blocks_of(3_000, &nothing(false), 0)),
        ),
        (
            "aligned blocks of nothing",
            1,
            encoded(&blocks_of(3_000, &nothing(true), 0)),
        ),
        (
            "coded blocks of one byte",
            1,
            encoded(&blocks_of(3_000, &coded(literals(&[0]), 1), 3_000)),
        ),
    ]
}

fn table_of_one_place(intervals: usize) -> Vec<u8> {
    let mut table: Vec<u8> = [2, u32::try_from(intervals).unwrap(), 8, 40]
        .iter()
        .flat_map(|number: &u32| number.to_le_bytes())
        .collect();
    let decoded = intervals * FRAME_BYTES;
    for number in [decoded, decoded, FRAME_BYTES] {
        table.extend_from_slice(&u64::try_from(number).unwrap().to_le_bytes());
    }
    table.resize(table.len() + intervals * 8, 0);
    table
}

fn help_file_decoding_the_same(encoded: &[u8], intervals: usize) -> HelpFile {
    let mut help = HelpFile {
        interval_frames: 1,
        table: Some(table_of_one_place(intervals)),
        encoded: Some([encoded, &[0; 4096]].concat()),
        declared_length: Some(u64::try_from(intervals * FRAME_BYTES).unwrap()),
        ..HelpFile::default()
    };
    help.compressed_with.window_bits = WINDOW_BITS;
    help
}

fn chunk(signature: &[u8], links: &[u32], entries: &[u8], count: usize, bytes: usize) -> Vec<u8> {
    let mut chunk = signature.to_vec();
    let free = bytes - signature.len() - 4 * (links.len() + 1) - entries.len();
    chunk.extend_from_slice(&u32::try_from(free).unwrap().to_le_bytes());
    for link in links {
        chunk.extend_from_slice(&link.to_le_bytes());
    }
    chunk.extend_from_slice(entries);
    chunk.resize(bytes - 2, 0);
    chunk.extend_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
    chunk
}

fn listing(entry: &[u8], next: u32, bytes: usize) -> Vec<u8> {
    let count = (bytes - 22) / entry.len();
    chunk(b"PMGL", &[0, 0, next], &entry.repeat(count), count, bytes)
}

fn entry_of(name: &[u8]) -> Vec<u8> {
    let mut entry = Vec::new();
    if name.len() >= 0x80 {
        entry.push(0x80 | u8::try_from(name.len() >> 7).unwrap());
    }
    entry.push(u8::try_from(name.len() & 0x7f).unwrap());
    entry.extend_from_slice(name);
    entry.extend_from_slice(&[0, 0, 0]);
    entry
}

struct Directory {
    index_root: u32,
    last_listing_chunk: u32,
    declared_chunks: u32,
    chunks: Vec<Vec<u8>>,
}

fn with_the_directory(directory: &Directory) -> Vec<u8> {
    let mut file = HelpFile::of(&[("/page.htm", b"a page")])
        .written()
        .unwrap()
        .bytes;
    let mut header = file[DIRECTORY_AT..DIRECTORY_AT + DIRECTORY_HEADER_BYTES].to_vec();
    let chunk_bytes = u32::try_from(directory.chunks[0].len()).unwrap();
    for (at, number) in [
        (16, chunk_bytes),
        (28, directory.index_root),
        (32, 0),
        (36, directory.last_listing_chunk),
        (44, directory.declared_chunks),
    ] {
        header[at..at + 4].copy_from_slice(&number.to_le_bytes());
    }
    let moved_to = u64::try_from(file.len()).unwrap();
    file[DIRECTORY_PLACE_AT..DIRECTORY_PLACE_AT + 8].copy_from_slice(&moved_to.to_le_bytes());
    file[DECLARED_LENGTH_AT..DECLARED_LENGTH_AT + 8].copy_from_slice(&(1u64 << 40).to_le_bytes());
    file.extend_from_slice(&header);
    file.extend(directory.chunks.concat());
    file
}

fn directories() -> Vec<(String, Vec<u8>)> {
    const NO_INDEX: u32 = u32::MAX;
    let mut shapes = Vec::new();
    let near = &RESET_TABLE.as_bytes()[..RESET_TABLE.len() - 1];
    for (bytes, steps, indexed) in [
        (64, 20_000, b":".as_slice()),
        (8192, 20_000, b":"),
        (1024, 2_000, near),
        (8192, 400, near),
        (1300, 2_000, b""),
    ] {
        let mut entry = entry_of(indexed);
        entry.truncate(entry.len() - 3);
        entry.push(1);
        let count = if indexed == b":" {
            1
        } else {
            (bytes - 14) / entry.len()
        };
        let itself = chunk(b"PMGI", &[], &entry.repeat(count), count, bytes);
        let one_page = chunk(b"PMGL", &[0, 0, NO_INDEX], &entry_of(b"/a"), 1, bytes);
        shapes.push((
            format!(
                "an index chunk of {bytes} bytes that leads to itself, of {count} names of {} bytes",
                indexed.len()
            ),
            with_the_directory(&Directory {
                index_root: 1,
                last_listing_chunk: 0,
                declared_chunks: steps,
                chunks: vec![one_page, itself],
            }),
        ));
        if indexed != b":" {
            continue;
        }
        let to_each_other = [1, 0].map(|next| listing(&entry_of(b"/a"), next, bytes));
        shapes.push((
            format!("two listing chunks of {bytes} bytes that lead to each other"),
            with_the_directory(&Directory {
                index_root: NO_INDEX,
                last_listing_chunk: 1,
                declared_chunks: steps / 20,
                chunks: to_each_other.to_vec(),
            }),
        ));
    }
    let nearly = b"::DataSpace/Storage/MSCompressed/Conten!";
    for (what, name) in [
        ("names of nothing", b"".as_slice()),
        ("names of one letter", b"a"),
        ("names nearly those of the format", nearly),
        ("names as long as a chunk", &[b'n'; 8000]),
    ] {
        let count = 200u32;
        let chunks = (1..=count)
            .map(|next| listing(&entry_of(name), next, 8192))
            .collect();
        shapes.push((
            what.to_owned(),
            with_the_directory(&Directory {
                index_root: NO_INDEX,
                last_listing_chunk: count - 1,
                declared_chunks: count,
                chunks,
            }),
        ));
    }
    shapes
}

fn entry_at(name: &str, place: [usize; 3]) -> Vec<u8> {
    let mut entry = entry_of(name.as_bytes());
    entry.truncate(entry.len() - 3);
    for number in place {
        let mut sevens = vec![u8::try_from(number % 128).unwrap()];
        let mut left = number / 128;
        while left > 0 {
            sevens.push(0x80 | u8::try_from(left % 128).unwrap());
            left /= 128;
        }
        sevens.reverse();
        entry.extend(sevens);
    }
    entry
}

fn stretches_of_one_byte() -> Vec<Shape> {
    let count = 3_000;
    let in_order: Vec<usize> = (0..count).collect();
    let backwards = in_order.iter().rev().copied().collect();
    let shuffled = in_order.iter().map(|at| at * 1_009 % count).collect();
    [
        ("in order", in_order),
        ("backwards", backwards),
        ("out of order", shuffled),
    ]
    .map(|(what, order)| {
        let entries: Vec<Vec<u8>> = order
            .into_iter()
            .enumerate()
            .map(|(number, at)| entry_at(&format!("::{number:05}"), [0, 200 + at * 4, 1]))
            .collect();
        let in_each = (8192 - 22) / 12;
        let chunks: Vec<Vec<u8>> = (1..)
            .zip(entries.chunks(in_each))
            .map(|(next, listed)| {
                chunk(b"PMGL", &[0, 0, next], &listed.concat(), listed.len(), 8192)
            })
            .collect();
        let listed = u32::try_from(chunks.len()).unwrap();
        let mut file = with_the_directory(&Directory {
            index_root: u32::MAX,
            last_listing_chunk: listed - 1,
            declared_chunks: listed,
            chunks,
        });
        file.extend(bytes_without_a_pattern(4 * count));
        Shape {
            what: format!("entries of one stored byte, {what}"),
            file,
        }
    })
    .into()
}

fn frames_cut_by_the_end_of_the_file(intervals: usize) -> Shape {
    let whole = lzx_of_blocks(
        WINDOW_BITS,
        &[LzxBlock::Copied(bytes_without_a_pattern(FRAME_BYTES))],
    )
    .unwrap();
    let mut help = help_file_decoding_the_same(&[], intervals);
    help.encoded = Some(whole[..64].to_vec());
    let help = (0..intervals).fold(help, |help, interval| {
        help.with_entry(
            &format!("/{interval:05}"),
            1,
            interval * FRAME_BYTES + 7,
            60,
        )
    });
    Shape {
        what: "intervals whose block the end of the file cuts".to_owned(),
        file: help.written().unwrap().bytes,
    }
}

fn a_byte_repeated_passed_over_many_times() -> Shape {
    let intervals = 40;
    let mut tokens = literals(b"aa");
    let mut left = FRAME_BYTES - 2;
    while left > 0 {
        let length = left.min(LONGEST_MATCH - 1);
        tokens.push(LzxToken::Match { length, offset: 1 });
        left -= length;
    }
    let encoded = lzx_of_blocks(WINDOW_BITS, &[coded(tokens, FRAME_BYTES)]).unwrap();
    let help = help_file_decoding_the_same(&encoded, intervals);
    let help = (0..100).fold(help, |help, entry| {
        help.with_entry(&format!("::{entry:03}"), 1, 0, intervals * FRAME_BYTES)
    });
    Shape {
        what: "one byte repeated, passed over many times".to_owned(),
        file: help.written().unwrap().bytes,
    }
}

fn entries_over_every_interval(help: HelpFile, intervals: usize, entries: usize) -> HelpFile {
    (0..entries).fold(help, |help, entry| {
        help.with_entry(
            &format!("::{entry:05}"),
            1,
            entry,
            intervals * FRAME_BYTES - entry,
        )
    })
}

fn intervals_kept_one_by_one_and_passed_over() -> Shape {
    let intervals = INTERVALS_TOO_LONG_FOR_ONE_OBJECT;
    let mut tokens = literals(b"ab");
    let mut left = FRAME_BYTES - 2;
    while left > 0 {
        let length = left.min(LONGEST_MATCH - 1);
        tokens.push(LzxToken::Match { length, offset: 2 });
        left -= length;
    }
    let encoded = lzx_of_blocks(WINDOW_BITS, &[coded(tokens, FRAME_BYTES)]).unwrap();
    let help = help_file_decoding_the_same(&encoded, intervals);
    let help = (0..intervals).fold(help, |help, interval| {
        help.with_entry(&format!("/{interval:05}"), 1, interval * FRAME_BYTES, 0)
            .with_entry(&format!("/{interval:05}."), 1, interval * FRAME_BYTES, 6)
    });
    Shape {
        what: "entries over intervals kept one by one".to_owned(),
        file: entries_over_every_interval(help, intervals, 600)
            .written()
            .unwrap()
            .bytes,
    }
}

fn pages_of_several_intervals_in_turn(
    what: &str,
    window_bits: u32,
    translation_size: Option<u32>,
    frame: &[u8],
    page_bytes: usize,
) -> Shape {
    let intervals = 4;
    let frames = 48;
    let settings = LzxSettings {
        window_bits,
        blocks: LzxBlocks::Verbatim,
        translation_size,
    };
    let mut one = frame.repeat(frames);
    if translation_size.is_some() {
        one.iter_mut().step_by(5).for_each(|byte| *byte = 0xe8);
    }
    let encoded = lzx_frames(&one, settings).unwrap().concat();
    let help = HelpFile {
        interval_frames: frames,
        compressed_with: settings,
        ..help_file_decoding_the_same(&encoded, intervals * frames)
    };
    let help = (0..intervals * frames).fold(help, |help, page| {
        let frame = page % intervals * frames + page / intervals;
        help.with_entry(&format!("/{page:03}"), 1, frame * FRAME_BYTES, page_bytes)
            .with_entry(
                &format!("/{page:03}-drops-the-decoder"),
                1,
                intervals * frames * FRAME_BYTES,
                1,
            )
    });
    Shape {
        what: format!("pages of several intervals in turn, {what}"),
        file: help.written().unwrap().bytes,
    }
}

fn intervals_past_the_end_of_the_file(intervals: usize, entries: usize) -> Shape {
    let mut help = help_file_decoding_the_same(&[], intervals);
    if let Some(table) = &mut help.table {
        let places = table.len() - 8 * intervals;
        table[places..]
            .chunks_mut(8)
            .for_each(|place| place.copy_from_slice(&u64::from(u32::MAX).to_le_bytes()));
    }
    Shape {
        what: format!(
            "{intervals} intervals past the end of the file, passed over {entries} times"
        ),
        file: entries_over_every_interval(help, intervals, entries)
            .written()
            .unwrap()
            .bytes,
    }
}

fn shapes() -> Vec<Shape> {
    let mut shapes = Vec::new();
    for (what, intervals, encoded) in sections() {
        let help = help_file_decoding_the_same(&encoded, intervals);
        let decoded = intervals * FRAME_BYTES;
        let with_pages = (0..intervals).fold(help.clone(), |help, interval| {
            help.with_entry(&format!("/{interval}"), 1, interval * FRAME_BYTES + 7, 6)
        });
        let passed_over = help.with_entry("::everything", 1, 0, decoded);
        for (read, help) in [("listed", with_pages), ("passed over", passed_over)] {
            shapes.push(Shape {
                what: format!("{what}, {read}"),
                file: help.written().unwrap().bytes,
            });
        }
    }
    shapes.extend(sections_read_again_and_again());
    shapes.extend(stretches_of_one_byte());
    shapes.push(frames_cut_by_the_end_of_the_file(2_000));
    shapes.push(a_byte_repeated_passed_over_many_times());
    shapes.push(intervals_kept_one_by_one_and_passed_over());
    let lines: Vec<u8> = (0..)
        .flat_map(|line: u32| format!("line {line} of an interval\n").into_bytes())
        .take(FRAME_BYTES)
        .collect();
    shapes.push(pages_of_several_intervals_in_turn(
        "a small window",
        15,
        None,
        &lines,
        FRAME_BYTES,
    ));
    shapes.push(pages_of_several_intervals_in_turn(
        "a large window",
        21,
        None,
        &lines,
        FRAME_BYTES,
    ));
    shapes.push(pages_of_several_intervals_in_turn(
        "calls translated back",
        21,
        Some(1 << 24),
        &lines,
        FRAME_BYTES,
    ));
    shapes.push(pages_of_several_intervals_in_turn(
        "a large window over one letter, a few bytes of each frame",
        21,
        None,
        &vec![b'a'; FRAME_BYTES],
        100,
    ));
    shapes.push(intervals_past_the_end_of_the_file(20_000, 1));
    shapes.push(intervals_past_the_end_of_the_file(2_000, 60));
    shapes.extend(
        directories()
            .into_iter()
            .map(|(what, file)| Shape { what, file }),
    );
    shapes
}

fn sections_read_again_and_again() -> Vec<Shape> {
    let text: Vec<u8> = (0..)
        .flat_map(|line: u32| format!("line {line} of a section\n").into_bytes())
        .take(8 * FRAME_BYTES)
        .collect();
    let from_either_end = |help: HelpFile| {
        (0..8).fold(help, |help, entry| {
            let from_the_start = entry * BYTES_FROM_EITHER_END;
            let offset = if entry % 2 == 0 {
                from_the_start
            } else {
                text.len() - BYTES_FROM_EITHER_END - from_the_start
            };
            help.with_entry(&format!("/{entry:02}"), 1, offset, BYTES_FROM_EITHER_END)
        })
    };
    let section = HelpFile::default().with_unlisted_compressed(&text);
    let mut chained = section.clone();
    chained.each_interval_begins_anew = false;
    let translated = section.compressed_by(LzxSettings {
        window_bits: 15,
        blocks: LzxBlocks::Verbatim,
        translation_size: Some(1 << 20),
    });
    let mut read_across_every_interval = translated.clone();
    for page in 0..32 {
        read_across_every_interval =
            read_across_every_interval.with_entry(&format!("/{page:02}"), 1, page, text.len() - 40);
    }
    let fails_at_once = help_file_decoding_the_same(&[0xff; 64], 2_000);
    let passed_over_many_times = (0..64).fold(fails_at_once, |help, entry| {
        help.with_entry(&format!("::{entry:02}"), 1, 0, 2_000 * FRAME_BYTES)
    });
    [
        ("only the first interval decodes", from_either_end(chained)),
        ("calls translated back", from_either_end(translated)),
        (
            "calls translated back across every interval",
            read_across_every_interval,
        ),
        (
            "a section no interval of which decodes",
            passed_over_many_times,
        ),
    ]
    .map(|(what, help)| Shape {
        what: what.to_owned(),
        file: help.written().unwrap().bytes,
    })
    .into()
}

fn measured(image: &Path, input: &Path) -> (u64, u64) {
    let profile = input.with_extension("callgrind");
    let output = run(instruction_counter("callgrind")
        .arg(format!("--callgrind-out-file={}", profile.display()))
        .arg(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let instructions = std::fs::read_to_string(&profile)
        .unwrap()
        .lines()
        .find_map(|line| {
            line.strip_prefix("summary:")
                .or_else(|| line.strip_prefix("totals:"))
        })
        .and_then(|count| count.trim().parse().ok())
        .unwrap();
    let report: Value = serde_json::from_slice(&output).unwrap();
    (instructions, report["work_units"].as_u64().unwrap())
}

fn image_in(directory: &Path) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES).unwrap();
    write_file(&databases.join("own.ndb"), ONE_SIGNATURE).unwrap();
    compile(&databases, directory, "help-files").unwrap().image
}

#[test]
fn reading_a_help_file_is_charged_what_it_costs() {
    let directory = scratch_directory("help-file-cost").unwrap();
    let image = image_in(&directory);
    let ordinary = directory.join("ordinary");
    let page = HelpFile::of(&[("/page.htm", b"a page")]);
    write_file(&ordinary, &page.written().unwrap().bytes).unwrap();
    let (without, units_without) = measured(&image, &ordinary);
    let calibrated = LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK;
    let shapes: Vec<(usize, Shape)> = shapes().into_iter().enumerate().collect();
    let mut mischarged = Vec::new();
    for at_once in shapes.chunks(MEASURED_AT_ONCE) {
        let costs: Vec<(u64, u64)> = std::thread::scope(|threads| {
            let measuring: Vec<_> = at_once
                .iter()
                .map(|(number, shape)| {
                    let input = directory.join(format!("shape-{number}"));
                    write_file(&input, &shape.file).unwrap();
                    let image = &image;
                    threads.spawn(move || measured(image, &input))
                })
                .collect();
            measuring
                .into_iter()
                .map(|cost| cost.join().unwrap())
                .collect()
        });
        for ((_, Shape { what, .. }), (instructions, units)) in at_once.iter().zip(costs) {
            let instructions = instructions.saturating_sub(without);
            let units = units.saturating_sub(units_without).max(1);
            let per_unit = instructions / units;
            println!("{what}: {per_unit} instructions a unit of work, {units} units");
            if !calibrated.contains(&per_unit) {
                mischarged.push(format!("{what}: {per_unit}"));
            }
        }
    }
    assert!(
        mischarged.is_empty(),
        "instructions a unit of work outside {calibrated:?}: {mischarged:?}"
    );
}
