#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::ops::Range;

use std::fmt::Write as _;

use acceptance::apple_disk_image::{DiskImage, Holding, Partition, SECTOR, apple_disk_image};
use acceptance::cabinet::{Compression, File, Folder as CabinetFolder, cabinet};
use acceptance::seven_zip_archive::{
    Archive, Branches, Entry, Folder, Method, RangeCodedDamage, seven_zip_archive,
};
use acceptance::xz_files::{Check, lzma2_block_with_filter_properties, xz_stream};
use lzma_rust2::{Lzma2Options, Lzma2Writer, LzmaOptions, LzmaWriter};
use std::io::Write as _;

use super::costliest_inputs::{costly_archives, costly_decoding};
use super::egg_archive::{self, Block, egg_archive, solid_egg_archive};
use super::lzma_symbols::{LARGEST_LZMA2_CHUNK, Lzma2Chunks, LzmaSymbols};
use super::mew_packed::{self, Mew, Variant};
use super::upx_packed::{Decompressor, UpxPacked, lzma_compressed};

const LARGE_DICTIONARY_PROPERTY: u8 = 22;
const LARGE_DICTIONARY: u32 = 8 << 20;
const X86_FILTER: u8 = 0x04;
const ARM_FILTER: u8 = 0x07;
const ARM_THUMB_FILTER: u8 = 0x08;
const DELTA_FILTER: u8 = 0x03;
const LONGEST_MATCH: usize = 273;
const MOST_PACKED_IN_A_CHUNK: usize = 60_000;
const PAST_THE_RECENT_OUTPUT: usize = (1 << 20) + (1 << 18);
const PACKED_IN_A_TINY_CHUNK: usize = 14;
const ROOM_BESIDE_THE_PACKED_DATA: u32 = 0x8000;
const ROOM_FOR_MEW_TABLES: i64 = 0x10_0000;
const ROOM_FOR_MEW_PROCEDURES: u32 = 0x18_0000;
const SMALLEST_PPMD_MEMORY: u32 = 1 << 11;
const PPMD_MEMORY: u32 = 16 << 20;
const HIGHEST_PPMD_ORDER: u8 = 64;
const USUAL_PPMD_ORDER: u8 = 6;
const LOWEST_PPMD_ORDER: u8 = 2;
const LETTERS_BEFORE_THE_LIST_MOVES_ON: usize = 64;
const SMALL_FILES: usize = 100;
const EGG_LZMA: u8 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ordinary,
    OrdinarySmallFiles,
    Hostile,
}

pub struct Shape {
    pub named: &'static str,
    pub kind: Kind,
    pub build: fn(usize) -> Vec<u8>,
}

const fn hostile(named: &'static str, build: fn(usize) -> Vec<u8>) -> Shape {
    Shape {
        named,
        kind: Kind::Hostile,
        build,
    }
}

const fn ordinary(named: &'static str, build: fn(usize) -> Vec<u8>) -> Shape {
    Shape {
        named,
        kind: Kind::Ordinary,
        build,
    }
}

struct Drawn(u32);

impl Drawn {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn below(&mut self, end: usize) -> usize {
        usize::try_from(self.next()).unwrap() % end
    }
}

fn noise(length: usize) -> Vec<u8> {
    let mut drawn = Drawn(0x2545_f491);
    (0..length)
        .map(|_| u8::try_from(drawn.next() >> 24).unwrap())
        .collect()
}

fn letters(length: usize, of: usize) -> Vec<u8> {
    let mut drawn = Drawn(0x1234_5678);
    (0..length)
        .map(|_| b'a' + u8::try_from(drawn.below(of)).unwrap())
        .collect()
}

fn text(length: usize) -> Vec<u8> {
    const WORDS: [&str; 24] = [
        "the", "scan", "of", "a", "file", "that", "holds", "many", "parts", "is", "charged", "for",
        "what", "it", "costs", "and", "each", "member", "reads", "its", "own", "window", "again",
        "later",
    ];
    let mut drawn = Drawn(0x0bad_cafe);
    let mut text = String::new();
    while text.len() < length {
        text.push_str(WORDS[drawn.below(WORDS.len())]);
        match drawn.below(12) {
            0 => writeln!(text, ".").unwrap(),
            1 => write!(text, " {} ", drawn.below(5000)).unwrap(),
            _ => text.push(' '),
        }
    }
    text.into_bytes()[..length].to_vec()
}

fn program(length: usize) -> Vec<u8> {
    const OPCODES: [&[u8]; 12] = [
        &[0x55, 0x8b, 0xec],
        &[0x8b, 0x45],
        &[0x89, 0x45],
        &[0x83, 0xc4],
        &[0x5d, 0xc3],
        &[0x85, 0xc0, 0x74],
        &[0x6a, 0x00],
        &[0x50, 0xff, 0x15],
        &[0x8d, 0x4d],
        &[0x33, 0xc0],
        &[0x0f, 0xb6],
        &[0xcc, 0xcc],
    ];
    let mut drawn = Drawn(0x5eed_1234);
    let mut code = Vec::new();
    while code.len() < length {
        if drawn.below(9) == 0 {
            let target = u32::try_from(drawn.below(length)).unwrap();
            let next = u32::try_from(code.len() + 5).unwrap();
            code.push(0xe8);
            code.extend_from_slice(&target.wrapping_sub(next).to_le_bytes());
        }
        code.extend_from_slice(OPCODES[drawn.below(OPCODES.len())]);
        code.push(u8::try_from(drawn.below(24) * 4).unwrap());
    }
    code.truncate(length);
    code
}

fn chunks_of(
    length: usize,
    mut chunks: Lzma2Chunks,
    mut step: impl FnMut(&mut LzmaSymbols, usize),
) -> (Vec<u8>, Vec<u8>) {
    let start = chunks.symbols.decoded().len();
    let mut steps = 0;
    while chunks.symbols.decoded().len() - start < length {
        step(&mut chunks.symbols, steps);
        steps += 1;
        if chunks.symbols.packed_so_far() > MOST_PACKED_IN_A_CHUNK
            || chunks.unpacked_in_the_chunk() + 4 * LONGEST_MATCH > LARGEST_LZMA2_CHUNK
        {
            chunks.end_the_chunk();
        }
    }
    chunks.finish()
}

fn xz_of((lzma2, contents): (Vec<u8>, Vec<u8>)) -> Vec<u8> {
    xz_filtered((lzma2, contents), &[])
}

fn xz_checked_by(check: Check, (lzma2, contents): (Vec<u8>, Vec<u8>)) -> Vec<u8> {
    let block =
        lzma2_block_with_filter_properties(lzma2, &contents, check, LARGE_DICTIONARY_PROPERTY, &[]);
    xz_stream(&[block], check)
}

fn xz_filtered((lzma2, contents): (Vec<u8>, Vec<u8>), filters: &[(u8, &[u8])]) -> Vec<u8> {
    let block = lzma2_block_with_filter_properties(
        lzma2,
        &contents,
        Check::None,
        LARGE_DICTIONARY_PROPERTY,
        filters,
    );
    xz_stream(&[block], Check::None)
}

fn thrown_away((lzma2, contents): (Vec<u8>, Vec<u8>)) -> Vec<u8> {
    disk_image(1, xz_of((lzma2, contents)))
}

fn disk_image(sectors: usize, xz: Vec<u8>) -> Vec<u8> {
    let partition = Partition::named("decoded")
        .followed_by(Holding::Stored, 1, vec![b'A'; SECTOR])
        .followed_by(Holding::Lzma, sectors, xz);
    apple_disk_image(&DiskImage::of(vec![partition.terminated()])).bytes
}

fn literals_of(contents: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut chunks = Lzma2Chunks::new();
    chunks.stored(b"A");
    chunks_of(contents.len(), chunks, |symbols, at| {
        symbols.literal(contents[at]);
    })
}

fn after_a_literal(
    length: usize,
    mut step: impl FnMut(&mut LzmaSymbols, usize),
) -> (Vec<u8>, Vec<u8>) {
    let mut chunks = Lzma2Chunks::new();
    chunks.stored(&noise(4096));
    chunks_of(length, chunks, |symbols, at| step(symbols, at))
}

fn short_repeats(length: usize) -> (Vec<u8>, Vec<u8>) {
    after_a_literal(length, |symbols, _| symbols.copied_short_rep())
}

fn repeats(length: usize, older: usize, of: usize) -> (Vec<u8>, Vec<u8>) {
    after_a_literal(length, |symbols, _| symbols.copied_repeat(older, of))
}

fn literals_after_repeats(length: usize) -> (Vec<u8>, Vec<u8>) {
    let mut drawn = Drawn(7);
    after_a_literal(length, move |symbols, at| {
        if at % 2 == 0 {
            symbols.copied_short_rep();
        } else {
            symbols.literal(u8::try_from(drawn.next() >> 24).unwrap());
        }
    })
}

fn matches(length: usize, of: usize, from: usize, up_to: usize) -> (Vec<u8>, Vec<u8>) {
    let before = if up_to > 4096 {
        PAST_THE_RECENT_OUTPUT
    } else {
        4096
    };
    matches_into(&noise(before), length, of, from..up_to)
}

fn matches_into(
    before: &[u8],
    length: usize,
    of: usize,
    distances: Range<usize>,
) -> (Vec<u8>, Vec<u8>) {
    let mut chunks = Lzma2Chunks::new();
    for piece in before.chunks(1 << 16) {
        chunks.stored(piece);
    }
    let mut drawn = Drawn(11);
    chunks_of(length, chunks, move |symbols, _| {
        symbols.copied_match(distances.start + drawn.below(distances.len()), of);
    })
}

fn all_kinds_of_symbols(length: usize) -> (Vec<u8>, Vec<u8>) {
    let mut drawn = Drawn(13);
    after_a_literal(length, move |symbols, _| match drawn.below(5) {
        0 => symbols.literal(u8::try_from(drawn.next() >> 24).unwrap()),
        1 => symbols.copied_short_rep(),
        2 => symbols.copied_repeat(drawn.below(4), 2 + drawn.below(20)),
        _ => symbols.copied_match(drawn.below(4000), 2 + drawn.below(30)),
    })
}

fn lzma2_encoded(contents: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut options = Lzma2Options::with_preset(6);
    options.lzma_options.dict_size = LARGE_DICTIONARY;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(contents).unwrap();
    (writer.finish().unwrap(), contents.to_vec())
}

fn seven_zip(folder: Folder, contents: &[u8]) -> Vec<u8> {
    let entries = vec![Entry::file("decoded", contents, 0)];
    seven_zip_archive(&Archive::new(&[folder], entries))
        .unwrap()
        .bytes
}

fn seven_zip_by(method: Method, contents: &[u8]) -> Vec<u8> {
    seven_zip(Folder::of(method), contents)
}

fn ppmd(order: u8, memory: u32, contents: &[u8]) -> Vec<u8> {
    seven_zip_by(Method::PpmdOfOrder { order, memory }, contents)
}

fn rar_ppmd(order: u8, contents: &[u8]) -> Vec<u8> {
    costly_archives::rar3_ppmd_of_order(u32::from(order), contents)
}

fn letters_last_in_a_long_list(length: usize) -> Vec<u8> {
    noise(length)
        .into_iter()
        .enumerate()
        .map(|(at, drawn)| {
            let moved_on = at / LETTERS_BEFORE_THE_LIST_MOVES_ON;
            u8::MAX
                .wrapping_sub(drawn % 8)
                .wrapping_sub(u8::try_from(moved_on % 256).unwrap())
        })
        .collect()
}

fn ppmd_folders(length: usize) -> Vec<u8> {
    let folders = length >> 11;
    let method = Method::PpmdOfOrder {
        order: HIGHEST_PPMD_ORDER,
        memory: SMALLEST_PPMD_MEMORY,
    };
    let entries = (0..folders)
        .map(|folder| Entry::file(&format!("{folder}"), b"A", folder))
        .collect();
    seven_zip_archive(&Archive::new(&vec![Folder::of(method); folders], entries))
        .unwrap()
        .bytes
}

fn far_matches_into(repeated: &[u8], length: usize, filter: u8) -> Vec<u8> {
    let before = repeated.repeat(PAST_THE_RECENT_OUTPUT / repeated.len());
    xz_filtered(
        matches_into(&before, length, 2, 1 << 20..before.len()),
        &[(filter, &[])],
    )
}

fn branches(length: usize) -> Vec<u8> {
    noise(length)
        .chunks(5)
        .flat_map(|chunk| {
            let mut call = [0xe8, 0, 0, 0, 0];
            for (to, from) in call[1..].iter_mut().zip(chunk) {
                *to = *from;
            }
            call[4] = 0;
            call
        })
        .collect()
}

fn small_mszip_files(length: usize) -> Vec<u8> {
    let files = (0..length / SMALL_FILES)
        .map(|at| File::new(&format!("{at}"), &text(SMALL_FILES)))
        .collect();
    cabinet(&[CabinetFolder::of(Compression::Mszip, files)]).unwrap()
}

fn mszip(contents: &[u8]) -> Vec<u8> {
    cabinet(&[CabinetFolder::of(
        Compression::Mszip,
        vec![File::new("decoded", contents)],
    )])
    .unwrap()
}

fn frames(length: usize) -> usize {
    length.div_ceil(32 << 10)
}

fn tiny_chunks(length: usize) -> Vec<u8> {
    let mut chunks = Lzma2Chunks::new();
    chunks.stored(b"A");
    let until = length;
    while chunks.symbols.decoded().len() < until {
        chunks.symbols.literal(b'A');
        if chunks.symbols.packed_so_far() > PACKED_IN_A_TINY_CHUNK {
            chunks.end_the_chunk();
        }
    }
    xz_of(chunks.finish())
}

struct LzmaStream {
    properties: u8,
    data: Vec<u8>,
}

fn lzma_stream(contents: &[u8]) -> LzmaStream {
    let mut options = LzmaOptions::with_preset(6);
    options.dict_size = LARGE_DICTIONARY;
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, false).unwrap();
    let properties = writer.props();
    writer.write_all(contents).unwrap();
    let data = writer.finish().unwrap();
    LzmaStream { properties, data }
}

fn egg_block(contents: &[u8]) -> Block {
    let LzmaStream { properties, data } = lzma_stream(contents);
    let packed = [
        [4, 0x41, 5, 0, properties].as_slice(),
        &LARGE_DICTIONARY.to_le_bytes(),
        &data,
    ]
    .concat();
    Block::packed_as(EGG_LZMA, contents, packed)
}

fn egg(contents: &[u8]) -> Vec<u8> {
    egg_archive(&[egg_archive::Entry::of("a", vec![egg_block(contents)])])
}

fn egg_not_handed_on(contents: &[u8]) -> Vec<u8> {
    let (first, second) = contents.split_at(contents.len() / 2);
    let block = egg_block(contents).with_the_check_of_other_bytes();
    solid_egg_archive(&[("a", first), ("b", second)], &[block])
}

fn egg_of_small_blocks(blocks: usize) -> Vec<u8> {
    let blocks = (0..blocks).map(|_| egg_block(b"a")).collect();
    egg_archive(&[egg_archive::Entry::of("a", blocks)])
}

fn flash(contents: &[u8]) -> Vec<u8> {
    let LzmaStream { properties, data } = lzma_stream(contents);
    [
        b"ZWS\x0a".as_slice(),
        &u32::try_from(contents.len() + 8).unwrap().to_le_bytes(),
        &u32::try_from(data.len()).unwrap().to_le_bytes(),
        &[properties],
        &LARGE_DICTIONARY.to_le_bytes(),
        &data,
    ]
    .concat()
}

fn upx(contents: &[u8]) -> Vec<u8> {
    UpxPacked {
        packed: lzma_compressed(contents, 3, 2),
        decompressor: Decompressor::Lzma {
            output_length: u32::try_from(contents.len()).unwrap(),
        },
        room_in_memory: u32::try_from(contents.len().next_multiple_of(1 << 16)).unwrap()
            + ROOM_BESIDE_THE_PACKED_DATA,
        packed_room_in_memory: None,
        wide: false,
        bytes_after_the_entry_point: None,
        skew: 0,
        import_pointer: None,
        packed_address: None,
        file_alignment: None,
        packed_bytes_in_the_file: None,
        entry_point_address: None,
        image_base: None,
    }
    .bytes()
}

fn mew(contents: &[u8]) -> Vec<u8> {
    let stream = mew_packed::lzma_stream(contents);
    mew_of(contents.len(), &[(contents.len(), stream)], Variant::Normal)
}

fn mew_of_symbols(length: usize, mut step: impl FnMut(&mut LzmaSymbols)) -> Vec<u8> {
    let mut decoded = 0;
    let stream = mew_packed::lzma_symbols(|symbols| {
        symbols.literals(&noise(4096));
        while symbols.decoded().len() < length {
            step(symbols);
        }
        decoded = symbols.decoded().len();
    });
    mew_of(decoded, &[(decoded, stream)], Variant::Normal)
}

fn mew_of_calls(length: usize) -> Vec<u8> {
    let stream = mew_packed::lzma_symbols(|symbols| {
        symbols.literals(&branches(4096));
        while symbols.decoded().len() < length {
            symbols.copied_match(4095, LONGEST_MATCH);
        }
    });
    let calls_fixed = Variant::Special(u32::try_from(length).unwrap());
    mew_of(length, &[(length, stream)], calls_fixed)
}

fn mew_of(length: usize, streams: &[(usize, Vec<u8>)], variant: Variant) -> Vec<u8> {
    let length = u32::try_from(length).unwrap();
    let blocks: Vec<Vec<u8>> = streams
        .iter()
        .map(|(length, stream)| mew_packed::block(u32::try_from(*length).unwrap(), 0, stream, None))
        .collect();
    let mut packed = Mew::lzma_with(
        &blocks,
        variant,
        length.next_multiple_of(1 << 12),
        ROOM_FOR_MEW_TABLES,
        ROOM_FOR_MEW_PROCEDURES,
    );
    packed.packed_room = 1 << 21;
    packed.bytes()
}

pub const PROGRAMS: &[Shape] = &[
    ordinary("UPX program of LZMA", |n| upx(&program(4 * n))),
    hostile("UPX program of LZMA noise", |n| upx(&noise(n))),
    hostile("UPX program of LZMA two letters", |n| upx(&letters(n, 2))),
    ordinary("MEW program of LZMA", |n| mew(&program(2 * n))),
    hostile("MEW program of LZMA noise", |n| mew(&noise(n))),
    hostile("MEW program of LZMA two letters", |n| mew(&letters(n, 2))),
    hostile("MEW program of LZMA short repeats", |n| {
        mew_of_symbols(n, LzmaSymbols::copied_short_rep)
    }),
    hostile("MEW program of LZMA near matches of two bytes", |n| {
        let mut drawn = Drawn(23);
        mew_of_symbols(n, move |symbols| {
            symbols.copied_match(1 + drawn.below(4000), 2);
        })
    }),
    hostile("MEW program of the longest LZMA repeats", |n| {
        mew_of_symbols(8 * n, |symbols| symbols.copied_repeat(0, LONGEST_MATCH))
    }),
    hostile("MEW program of LZMA calls to fix", |n| mew_of_calls(8 * n)),
    hostile("MEW program of LZMA blocks of one byte", |n| {
        let block = (1, mew_packed::lzma_symbols(|symbols| symbols.literal(b'A')));
        mew_of(n, &vec![block; n >> 7], Variant::Normal)
    }),
];

pub const LZMA_KEPT: &[Shape] = &[
    ordinary("xz of text", |n| xz_of(lzma2_encoded(&text(16 * n)))),
    ordinary("xz of text checked by CRC-64", |n| {
        xz_checked_by(Check::Crc64, lzma2_encoded(&text(16 * n)))
    }),
    hostile("xz of the longest repeats checked by CRC-64", |n| {
        xz_checked_by(Check::Crc64, repeats(16 * n, 0, LONGEST_MATCH))
    }),
    hostile("xz of the longest repeats checked by SHA-256", |n| {
        xz_checked_by(Check::Sha256, repeats(16 * n, 0, LONGEST_MATCH))
    }),
    ordinary("xz of a program", |n| xz_of(lzma2_encoded(&program(4 * n)))),
    ordinary("xz of a program behind the x86 filter", |n| {
        xz_filtered(lzma2_encoded(&program(4 * n)), &[(X86_FILTER, &[])])
    }),
    hostile("xz of literals of noise", |n| xz_of(literals_of(&noise(n)))),
    hostile("xz of literals of one letter", |n| {
        xz_of(literals_of(&vec![b'A'; n]))
    }),
    hostile("xz of short repeats", |n| xz_of(short_repeats(n))),
    hostile("xz of literals after short repeats", |n| {
        xz_of(literals_after_repeats(n))
    }),
    hostile("xz of repeats of two bytes", |n| xz_of(repeats(n, 0, 2))),
    hostile("xz of older repeats of two bytes", |n| {
        xz_of(repeats(n, 3, 2))
    }),
    hostile("xz of repeats of eighteen bytes", |n| {
        xz_of(repeats(4 * n, 0, 18))
    }),
    hostile("xz of near matches of two bytes", |n| {
        xz_of(matches(n, 2, 1, 4))
    }),
    hostile("xz of matches of two bytes at modelled distances", |n| {
        xz_of(matches(n, 2, 64, 127))
    }),
    hostile("xz of every kind of symbol", |n| {
        xz_of(all_kinds_of_symbols(n))
    }),
    hostile("xz of matches of two bytes past the recent output", |n| {
        xz_of(matches(n / 2, 2, 1 << 20, PAST_THE_RECENT_OUTPUT))
    }),
    hostile(
        "xz of far matches of two bytes behind the x86 filter",
        |n| {
            xz_filtered(
                matches(n / 2, 2, 1 << 20, PAST_THE_RECENT_OUTPUT),
                &[(X86_FILTER, &[])],
            )
        },
    ),
    hostile(
        "xz of far matches of two bytes behind the ARM filter",
        |n| {
            xz_filtered(
                matches(n / 2, 2, 1 << 20, PAST_THE_RECENT_OUTPUT),
                &[(ARM_FILTER, &[])],
            )
        },
    ),
    hostile(
        "xz of far matches into call opcodes behind the x86 filter",
        |n| far_matches_into(&[0xe8], n / 2, X86_FILTER),
    ),
    hostile("xz of far matches into calls behind the x86 filter", |n| {
        far_matches_into(&[0xe8, 1, 2, 3, 0], n / 2, X86_FILTER)
    }),
    hostile(
        "xz of far matches into branches behind the ARM-Thumb filter",
        |n| far_matches_into(&[1, 0xf0, 2, 0xf8], n / 2, ARM_THUMB_FILTER),
    ),
    hostile(
        "xz of far matches of two bytes behind the delta filter",
        |n| {
            xz_filtered(
                matches(n / 2, 2, 1 << 20, PAST_THE_RECENT_OUTPUT),
                &[(DELTA_FILTER, &[255])],
            )
        },
    ),
    hostile("xz of chunks of a few packed bytes", |n| tiny_chunks(4 * n)),
    ordinary("Flash of LZMA text", |n| flash(&text(16 * n))),
    hostile("Flash of LZMA noise", |n| flash(&noise(n))),
    ordinary("EGG of LZMA text", |n| egg(&text(16 * n))),
    ordinary("EGG of an LZMA program", |n| egg(&program(4 * n))),
    hostile("EGG of LZMA noise", |n| egg(&noise(n))),
    hostile("EGG of LZMA of one letter", |n| egg(&vec![b'a'; 16 * n])),
    hostile("solid EGG of LZMA text that fails its check", |n| {
        egg_not_handed_on(&text(16 * n))
    }),
    hostile(
        "solid EGG of LZMA of one letter that fails its check",
        |n| egg_not_handed_on(&vec![b'a'; 64 * n]),
    ),
    hostile("EGG of LZMA blocks of one byte", |n| {
        egg_of_small_blocks(n / 64)
    }),
    hostile(
        "xz of the longest repeats behind three delta filters",
        |n| {
            let delta: (u8, &[u8]) = (DELTA_FILTER, &[0]);
            xz_filtered(repeats(16 * n, 0, LONGEST_MATCH), &[delta, delta, delta])
        },
    ),
];

pub const LZMA_THROWN_AWAY: &[Shape] = &[
    ordinary("disk image of xz of text", |n| {
        let contents = text(32 * n);
        let sectors = contents.len() / SECTOR;
        disk_image(sectors, xz_of(lzma2_encoded(&contents)))
    }),
    hostile("xz of text, thrown away", |n| {
        thrown_away(lzma2_encoded(&text(8 * n)))
    }),
    hostile("xz of literals of noise, thrown away", |n| {
        thrown_away(literals_of(&noise(n)))
    }),
    hostile("xz of literals of one letter, thrown away", |n| {
        thrown_away(literals_of(&vec![b'A'; n]))
    }),
    hostile("xz of short repeats, thrown away", |n| {
        thrown_away(short_repeats(n))
    }),
    hostile("xz of repeats of two bytes, thrown away", |n| {
        thrown_away(repeats(n, 0, 2))
    }),
    hostile("xz of older repeats of two bytes, thrown away", |n| {
        thrown_away(repeats(n, 3, 2))
    }),
    hostile("xz of near matches, thrown away", |n| {
        thrown_away(matches(n, 2, 1, 4))
    }),
    hostile("xz of far matches, thrown away", |n| {
        thrown_away(matches(n, 2, 1 << 20, PAST_THE_RECENT_OUTPUT))
    }),
    hostile("xz of far matches of forty bytes, thrown away", |n| {
        thrown_away(matches(8 * n, 40, 1 << 20, PAST_THE_RECENT_OUTPUT))
    }),
    hostile("xz of the longest repeats, thrown away", |n| {
        thrown_away(repeats(64 * n, 0, LONGEST_MATCH))
    }),
    hostile("xz of stored noise, thrown away", |n| {
        let mut chunks = Lzma2Chunks::new();
        chunks.stored(&noise(16 * n));
        thrown_away(chunks.finish())
    }),
];

pub const SEVEN_ZIP: &[Shape] = &[
    ordinary("7z LZMA of text", |n| {
        seven_zip_by(Method::Lzma, &text(16 * n))
    }),
    ordinary("7z LZMA2 of a program", |n| {
        seven_zip_by(Method::Lzma2, &program(4 * n))
    }),
    ordinary("7z LZMA of a program behind the x86 filter", |n| {
        seven_zip(
            Folder::with_branches(Method::Lzma, Branches::X86),
            &program(4 * n),
        )
    }),
    ordinary("7z LZMA of a program in four streams", |n| {
        seven_zip(
            Folder::with_branches(Method::Lzma, Branches::X86InFourStreams),
            &program(4 * n),
        )
    }),
    hostile("7z LZMA of noise", |n| {
        seven_zip_by(Method::Lzma, &noise(n))
    }),
    hostile("7z LZMA of two letters", |n| {
        seven_zip_by(Method::Lzma, &letters(n, 2))
    }),
    hostile("7z LZMA of one letter", |n| {
        seven_zip_by(Method::Lzma, &vec![b'A'; 64 * n])
    }),
    hostile("7z LZMA of calls behind the x86 filter", |n| {
        seven_zip(
            Folder::with_branches(Method::Lzma, Branches::X86),
            &branches(n),
        )
    }),
    hostile("7z stored calls behind the x86 filter", |n| {
        seven_zip(
            Folder::with_branches(Method::Copy, Branches::X86),
            &branches(4 * n),
        )
    }),
    hostile("7z stored bytes without a branch in four streams", |n| {
        seven_zip(
            Folder::with_branches(Method::Copy, Branches::X86InFourStreams),
            &vec![0; 8 * n],
        )
    }),
    hostile("7z stored jump escapes in four streams", |n| {
        seven_zip(
            Folder::with_branches(Method::Copy, Branches::X86InFourStreams),
            &vec![0x0f; 8 * n],
        )
    }),
    hostile("7z stored calls in four streams", |n| {
        seven_zip(
            Folder::with_branches(Method::Copy, Branches::X86InFourStreams),
            &branches(4 * n),
        )
    }),
    hostile("7z stored call opcodes in four streams", |n| {
        seven_zip(
            Folder::with_branches(Method::Copy, Branches::X86InFourStreams),
            &vec![0xe8; 4 * n],
        )
    }),
    hostile(
        "7z stored calls in four streams that outgrow their length",
        |n| {
            let calls = branches(4 * n);
            let folder = Folder::with_branches(Method::Copy, Branches::X86InFourStreams);
            let half = Entry::file("decoded", &calls[..calls.len() / 2], 0);
            seven_zip_archive(&Archive::new(&[folder], vec![half]))
                .unwrap()
                .bytes
        },
    ),
    hostile("7z stored noise in four streams that break off", |n| {
        let cut = RangeCodedDamage::Cut { kept: 200 };
        let damaged = Branches::X86InFourStreamsWithADamagedRangeCodedStream(cut);
        seven_zip(Folder::with_branches(Method::Copy, damaged), &noise(8 * n))
    }),
    hostile(
        "7z LZMA of one letter in four streams that break off at their end",
        |n| {
            let cut = RangeCodedDamage::Cut { kept: 5 };
            let damaged = Branches::X86InFourStreamsWithADamagedRangeCodedStream(cut);
            let calls_at_the_end = [vec![0; 8 * n], vec![0xe8; 400]].concat();
            seven_zip(
                Folder::with_branches(Method::Lzma, damaged),
                &calls_at_the_end,
            )
        },
    ),
    hostile("7z LZMA of calls in four streams", |n| {
        seven_zip(
            Folder::with_branches(Method::Lzma, Branches::X86InFourStreams),
            &branches(n),
        )
    }),
    hostile("7z stored noise", |n| {
        seven_zip_by(Method::Copy, &noise(16 * n))
    }),
];

pub const PPMD: &[Shape] = &[
    ordinary("7z PPMd of text", |n| {
        ppmd(USUAL_PPMD_ORDER, PPMD_MEMORY, &text(8 * n))
    }),
    ordinary("7z PPMd of a program", |n| {
        ppmd(USUAL_PPMD_ORDER, PPMD_MEMORY, &program(2 * n))
    }),
    hostile("7z PPMd of noise", |n| {
        ppmd(USUAL_PPMD_ORDER, PPMD_MEMORY, &noise(n / 2))
    }),
    hostile("7z PPMd of noise at the highest order", |n| {
        ppmd(HIGHEST_PPMD_ORDER, PPMD_MEMORY, &noise(n / 2))
    }),
    hostile("7z PPMd of noise in the least memory", |n| {
        ppmd(HIGHEST_PPMD_ORDER, SMALLEST_PPMD_MEMORY, &noise(n / 4))
    }),
    hostile("7z PPMd of noise in little memory", |n| {
        ppmd(USUAL_PPMD_ORDER, 100_000, &noise(n / 2))
    }),
    hostile("7z PPMd of one letter", |n| {
        ppmd(HIGHEST_PPMD_ORDER, PPMD_MEMORY, &vec![b'A'; 4 * n])
    }),
    hostile("7z PPMd of a context at every order", |n| {
        ppmd(HIGHEST_PPMD_ORDER, PPMD_MEMORY, &letters(n / 2, 4))
    }),
    hostile("7z PPMd of five letters in little memory", |n| {
        ppmd(HIGHEST_PPMD_ORDER, 200_000, &letters(n, 5))
    }),
    hostile("7z PPMd of sixty letters at the lowest order", |n| {
        ppmd(LOWEST_PPMD_ORDER, PPMD_MEMORY, &letters(n, 60))
    }),
    hostile("7z PPMd of letters last in a long list", |n| {
        ppmd(
            LOWEST_PPMD_ORDER,
            PPMD_MEMORY,
            &letters_last_in_a_long_list(n / 2),
        )
    }),
    hostile("7z PPMd folders of one byte", ppmd_folders),
    hostile("RAR 3.x PPMd of noise", |n| {
        rar_ppmd(USUAL_PPMD_ORDER, &noise(n / 2))
    }),
    hostile("RAR 3.x PPMd of noise at the highest order", |n| {
        rar_ppmd(HIGHEST_PPMD_ORDER, &noise(n / 2))
    }),
    hostile("RAR 3.x PPMd of a context at every order", |n| {
        rar_ppmd(HIGHEST_PPMD_ORDER, &letters(n / 2, 4))
    }),
    hostile("RAR 3.x PPMd of sixty letters at the lowest order", |n| {
        rar_ppmd(LOWEST_PPMD_ORDER, &letters(n, 60))
    }),
    hostile("RAR 3.x PPMd of letters last in a long list", |n| {
        rar_ppmd(LOWEST_PPMD_ORDER, &letters_last_in_a_long_list(n / 2))
    }),
];

pub const MSZIP: &[Shape] = &[
    ordinary("cabinet of MSZIP text", |n| mszip(&text(16 * n))),
    ordinary("cabinet of an MSZIP program", |n| mszip(&program(4 * n))),
    Shape {
        named: "cabinet of small MSZIP files",
        kind: Kind::OrdinarySmallFiles,
        build: |n| small_mszip_files(n / 4),
    },
    hostile("cabinet of MSZIP noise", |n| mszip(&noise(4 * n))),
    hostile("cabinet of MSZIP literals of the shortest codes", |n| {
        costly_decoding::mszip_literals_of_the_shortest_codes(frames(n))
    }),
    hostile("cabinet of MSZIP literals of the longest codes", |n| {
        costly_decoding::mszip_literals_of_the_longest_codes(frames(n))
    }),
    hostile("cabinet of MSZIP repeats of three bytes", |n| {
        costly_decoding::mszip_repeats_of_three_bytes(frames(n))
    }),
    hostile("cabinet of MSZIP repeats of eight bytes", |n| {
        costly_decoding::mszip_repeats_of_eight_bytes(frames(n))
    }),
    hostile("cabinet of MSZIP repeats of the longest codes", |n| {
        costly_decoding::mszip_repeats_of_the_longest_codes(frames(n))
    }),
    hostile("cabinet of MSZIP near matches of the longest codes", |n| {
        costly_decoding::mszip_near_matches_of_the_longest_codes(frames(n))
    }),
    hostile("cabinet of MSZIP far matches of the longest codes", |n| {
        costly_decoding::mszip_far_matches_of_the_longest_codes(frames(n))
    }),
    hostile("cabinet of MSZIP empty fixed blocks", |n| {
        costly_decoding::mszip_empty_fixed_blocks(frames(n))
    }),
    hostile("cabinet of MSZIP empty stored blocks", |n| {
        costly_decoding::mszip_empty_stored_blocks(frames(n))
    }),
    hostile("cabinet of MSZIP empty blocks of codes in runs", |n| {
        costly_decoding::mszip_empty_blocks_of_codes_in_runs(frames(n))
    }),
    hostile("cabinet of MSZIP empty blocks of codes one by one", |n| {
        costly_decoding::mszip_empty_blocks_of_codes_one_by_one(frames(n))
    }),
    hostile("cabinet of MSZIP literals of the fixed codes", |n| {
        costly_decoding::mszip_literals_of_the_fixed_codes(frames(n))
    }),
    hostile("cabinet of MSZIP stored blocks of one byte", |n| {
        costly_decoding::mszip_stored_blocks_of_one_byte(frames(n))
    }),
];

pub const SIZES: [usize; 3] = [32 << 10, 64 << 10, 128 << 10];
