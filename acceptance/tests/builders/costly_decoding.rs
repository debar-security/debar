use std::iter::repeat_n;

use acceptance::cabinet::{BLOCK_BYTES, Compression, File, Folder, cabinet_listing};
use acceptance::lzx_compression::{
    LzxBlocks, LzxCodeLengths, LzxPiece, LzxSettings, lzx_frames, lzx_frames_of_pieces,
    main_symbols,
};

use super::rar_archive::{Entry, Format, rar_archive};
use super::{
    BitWriter, HeaderLengths, RUN_CODE_LENGTH_CODES, canonical, code_length_lengths,
    dynamic_header, empty_dynamic_blocks,
};
use super::{rar3_compression, rar5_compression, rar20_compression};

const SMALL_WINDOW_BITS: u32 = 15;
const LARGE_WINDOW_BITS: u32 = 21;
const TRANSLATE_EVERYWHERE: u32 = 0x7fff_ffff;
const CALL: u8 = 0xe8;
const LITERALS_IN_LZX: u16 = 256;
const LENGTH_HEADERS: u16 = 8;
const LZX_LENGTH_SYMBOLS: usize = 249;
const FOOTER_OF_A_MATCH_OF_32: u16 = 23;
const FILES_HOLDING_THE_START: usize = 600;
const OFFSET_IN_A_FILE_ENTRY: usize = 4;
const DEFLATE_LITERAL_SYMBOLS: usize = 286;
const DEFLATE_DISTANCE_SYMBOLS: usize = 30;
const END_OF_BLOCK: usize = 256;
const PACKED_BYTES_OF_EMPTY_BLOCKS: usize = 30_000;
const RAR3_MAIN: usize = 299;
const RAR3_DISTANCES: usize = 60;
const RAR3_LOW_DISTANCES: usize = 17;
const RAR3_LENGTHS: usize = 28;
const RAR20_MAIN: usize = 298;
const RAR20_DISTANCES: usize = 48;
const RAR20_LENGTHS: usize = 28;
const RAR5_MAIN: usize = 306;
const RAR5_DISTANCES: usize = 64;
const RAR5_LOW_DISTANCES: usize = 16;
const RAR5_LENGTHS: usize = 44;
const RAR3_VERSION: u8 = 29;
const RAR20_VERSION: u8 = 20;
const STEPS: usize = 64 * 1024;
const FILTERED_BLOCKS: usize = 4000;
const ONE_BYTE_FILTERS: usize = 8000;

fn complete_code(used: &[usize], symbols: usize, bits: u8) -> Vec<u8> {
    let mut lengths = vec![0; symbols];
    for symbol in used {
        lengths[*symbol] = bits;
    }
    let mut free: Vec<usize> = (0..symbols)
        .filter(|symbol| !used.contains(symbol))
        .collect();
    let room = (1usize << bits) - used.len();
    for length in 1..=bits {
        if room & (1 << (bits - length)) != 0 {
            lengths[free.pop().unwrap()] = length;
        }
    }
    lengths
}

fn code_of(lengths: &[(usize, u8)], symbols: usize) -> Vec<u8> {
    let mut all = vec![0; symbols];
    for (symbol, length) in lengths {
        all[*symbol] = *length;
    }
    all
}

fn one_bit_each(symbols: usize) -> Vec<u8> {
    code_of(&[(0, 1), (1, 1)], symbols)
}

fn drawn(at: usize) -> usize {
    let mixed = u64::try_from(at)
        .unwrap()
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    usize::try_from(mixed >> 40).unwrap()
}

fn last_byte_of_frames(compression: Compression, frames: Vec<Vec<u8>>) -> Vec<u8> {
    let before = vec![0; frames.len() * BLOCK_BYTES - 1];
    let files = vec![File::new("before", &before), File::new("last", &[0])];
    let folder = Folder::of(compression, files).with_packed_frames(frames);
    cabinet_listing(&[folder], &[(0, 1)]).unwrap().bytes
}

struct LzxStream {
    window_bits: u32,
    blocks: LzxBlocks,
    translation_size: Option<u32>,
    main: Vec<u8>,
    length: Vec<u8>,
}

impl LzxStream {
    fn of(main: Vec<u8>) -> Self {
        Self {
            window_bits: SMALL_WINDOW_BITS,
            blocks: LzxBlocks::Verbatim,
            translation_size: None,
            main,
            length: one_bit_each(LZX_LENGTH_SYMBOLS),
        }
    }

    fn cabinet(&self, frames: &[Vec<LzxPiece>]) -> Vec<u8> {
        let settings = LzxSettings {
            window_bits: self.window_bits,
            blocks: self.blocks,
            translation_size: self.translation_size,
        };
        let widened = |lengths: &[u8]| lengths.iter().map(|length| u32::from(*length)).collect();
        let lengths = LzxCodeLengths {
            main: widened(&self.main),
            length: widened(&self.length),
        };
        let packed = lzx_frames_of_pieces(settings, &lengths, frames).unwrap();
        last_byte_of_frames(Compression::Lzx(settings), packed)
    }
}

fn lzx_of_literals(main: Vec<u8>, frames: usize) -> Vec<u8> {
    let frames: Vec<Vec<LzxPiece>> = (0..frames)
        .map(|frame| {
            (0..BLOCK_BYTES)
                .map(|at| {
                    let bit = drawn(frame * BLOCK_BYTES + at) & 1;
                    LzxPiece::Main(1 + u16::try_from(bit).unwrap())
                })
                .collect()
        })
        .collect();
    LzxStream::of(main).cabinet(&frames)
}

pub fn lzx_literals_of_the_shortest_codes() -> Vec<u8> {
    let main = code_of(&[(1, 1), (2, 1)], main_symbols(SMALL_WINDOW_BITS));
    lzx_of_literals(main, 8)
}

pub fn lzx_literals_of_the_longest_codes() -> Vec<u8> {
    let main = complete_code(&[1, 2], main_symbols(SMALL_WINDOW_BITS), 15);
    lzx_of_literals(main, 4)
}

fn matches_after_one_literal(
    literal: u16,
    matched: &[LzxPiece],
    length: usize,
    frames: usize,
) -> Vec<Vec<LzxPiece>> {
    (0..frames)
        .map(|frame| {
            let first = usize::from(frame == 0);
            let left = BLOCK_BYTES - first;
            let mut pieces = vec![LzxPiece::Main(literal); first];
            for _ in 0..left / length {
                pieces.extend_from_slice(matched);
            }
            pieces.extend(repeat_n(LzxPiece::Main(literal), left % length));
            pieces
        })
        .collect()
}

fn lzx_of_repeats_of(length: u16, frames: usize) -> Vec<u8> {
    let symbol = LITERALS_IN_LZX + length - 2;
    let main = code_of(
        &[(0, 2), (1, 2), (usize::from(symbol), 1)],
        main_symbols(SMALL_WINDOW_BITS),
    );
    let matched = [LzxPiece::Main(symbol)];
    let pieces = matches_after_one_literal(0, &matched, usize::from(length), frames);
    LzxStream::of(main).cabinet(&pieces)
}

pub fn lzx_repeats_of_two_bytes() -> Vec<u8> {
    lzx_of_repeats_of(2, 4)
}

pub fn lzx_repeats_of_eight_bytes() -> Vec<u8> {
    lzx_of_repeats_of(8, 12)
}

pub fn lzx_translated_calls() -> Vec<u8> {
    let symbol = LITERALS_IN_LZX + LENGTH_HEADERS - 1;
    let main = code_of(
        &[(usize::from(CALL), 1), (usize::from(symbol), 1)],
        main_symbols(SMALL_WINDOW_BITS),
    );
    let footer = usize::from(FOOTER_OF_A_MATCH_OF_32);
    let mut stream = LzxStream::of(main);
    stream.length = code_of(&[(footer, 1), (footer + 1, 1)], LZX_LENGTH_SYMBOLS);
    stream.translation_size = Some(TRANSLATE_EVERYWHERE);
    let matched = [
        LzxPiece::Main(symbol),
        LzxPiece::Length(FOOTER_OF_A_MATCH_OF_32),
    ];
    stream.cabinet(&matches_after_one_literal(
        u16::from(CALL),
        &matched,
        32,
        16,
    ))
}

fn lzx_of_far_matches(slot: u16, length: u16, blocks: LzxBlocks, frames: usize) -> Vec<u8> {
    let symbol = LITERALS_IN_LZX + slot * LENGTH_HEADERS + length - 2;
    let main = complete_code(
        &[0, usize::from(symbol)],
        main_symbols(LARGE_WINDOW_BITS),
        2,
    );
    let mut stream = LzxStream::of(main);
    stream.window_bits = LARGE_WINDOW_BITS;
    stream.blocks = blocks;
    let count = u32::from((slot - 2) / 2);
    let length = usize::from(length);
    let mut pieces = vec![vec![LzxPiece::Main(0); BLOCK_BYTES]; 2];
    pieces.extend((0..frames).map(|frame| {
        let mut pieces = Vec::new();
        for at in 0..BLOCK_BYTES / length {
            let value = drawn(frame * BLOCK_BYTES + at) % (1 << count);
            pieces.push(LzxPiece::Main(symbol));
            pieces.push(LzxPiece::Bits {
                value: u64::try_from(value).unwrap(),
                count,
            });
        }
        pieces.extend(repeat_n(LzxPiece::Main(0), BLOCK_BYTES % length));
        pieces
    }));
    stream.cabinet(&pieces)
}

pub fn lzx_far_matches_of_few_offset_bits() -> Vec<u8> {
    lzx_of_far_matches(8, 2, LzxBlocks::Verbatim, 4)
}

pub fn lzx_far_matches_of_aligned_offset_bits() -> Vec<u8> {
    lzx_of_far_matches(10, 2, LzxBlocks::Aligned, 4)
}

pub fn lzx_far_matches_of_many_offset_bits() -> Vec<u8> {
    lzx_of_far_matches(28, 8, LzxBlocks::Verbatim, 12)
}

pub fn files_each_holding_the_start_of_an_lzx_folder() -> Vec<u8> {
    let settings = LzxSettings {
        window_bits: SMALL_WINDOW_BITS,
        blocks: LzxBlocks::Verbatim,
        translation_size: None,
    };
    let frames = lzx_frames(&vec![0; BLOCK_BYTES], settings).unwrap();
    let files: Vec<File> = (1..=FILES_HOLDING_THE_START)
        .map(|length| File::new(&format!("{length:04}"), &vec![0; length]))
        .collect();
    let listing: Vec<_> = (0..files.len()).map(|file| (0, file)).collect();
    let folder = Folder::of(Compression::Lzx(settings), files).with_packed_frames(frames);
    let mut built = cabinet_listing(&[folder], &listing).unwrap();
    for entry in built.layout.file_entries_at {
        built.bytes[entry + OFFSET_IN_A_FILE_ENTRY..][..4].fill(0);
    }
    built.bytes
}

struct DeflateCodes {
    literal: Vec<u8>,
    distance: Vec<u8>,
}

impl DeflateCodes {
    fn mszip(
        &self,
        frames: usize,
        body: impl Fn(&mut BitWriter, &[(u32, u32)], &[(u32, u32)]),
    ) -> Vec<u8> {
        let every_length: Vec<(usize, u8)> = (0..16).map(|length| (length, 4)).collect();
        let mut writer = BitWriter::raw();
        dynamic_header(
            &mut writer,
            true,
            &self.literal,
            &self.distance,
            &code_length_lengths(&every_length),
            HeaderLengths::EachCoded,
        );
        let literals = canonical(&self.literal);
        body(&mut writer, &literals, &canonical(&self.distance));
        writer.code(literals[END_OF_BLOCK]);
        let frame = [b"CK".as_slice(), &writer.bytes].concat();
        last_byte_of_frames(Compression::Mszip, vec![frame; frames])
    }
}

fn mszip_of_literals(literal: Vec<u8>, frames: usize) -> Vec<u8> {
    let codes = DeflateCodes {
        literal,
        distance: one_bit_each(2),
    };
    codes.mszip(frames, |writer, literals, _| {
        for at in 0..BLOCK_BYTES {
            writer.code(literals[1 + (drawn(at) & 1)]);
        }
    })
}

pub fn mszip_literals_of_the_shortest_codes(frames: usize) -> Vec<u8> {
    let literal = code_of(&[(1, 1), (2, 2), (END_OF_BLOCK, 2)], END_OF_BLOCK + 1);
    mszip_of_literals(literal, frames)
}

pub fn mszip_literals_of_the_longest_codes(frames: usize) -> Vec<u8> {
    let literal = complete_code(&[1, 2, END_OF_BLOCK], DEFLATE_LITERAL_SYMBOLS, 15);
    mszip_of_literals(literal, frames)
}

fn mszip_of_repeats(literal: Vec<u8>, length: usize, frames: usize) -> Vec<u8> {
    let codes = DeflateCodes {
        literal,
        distance: one_bit_each(2),
    };
    let symbol = END_OF_BLOCK + length - 2;
    codes.mszip(frames, |writer, literals, distances| {
        writer.code(literals[0]);
        for _ in 0..(BLOCK_BYTES - 1) / length {
            writer.code(literals[symbol]);
            writer.code(distances[0]);
        }
        for _ in 0..(BLOCK_BYTES - 1) % length {
            writer.code(literals[0]);
        }
    })
}

fn short_codes_of_a_match_of(length: usize) -> Vec<u8> {
    let symbol = END_OF_BLOCK + length - 2;
    code_of(&[(0, 2), (END_OF_BLOCK, 2), (symbol, 1)], symbol + 1)
}

pub fn mszip_repeats_of_three_bytes(frames: usize) -> Vec<u8> {
    mszip_of_repeats(short_codes_of_a_match_of(3), 3, frames)
}

pub fn mszip_repeats_of_eight_bytes(frames: usize) -> Vec<u8> {
    mszip_of_repeats(short_codes_of_a_match_of(8), 8, frames)
}

pub fn mszip_repeats_of_the_longest_codes(frames: usize) -> Vec<u8> {
    let literal = complete_code(
        &[0, END_OF_BLOCK, END_OF_BLOCK + 1],
        DEFLATE_LITERAL_SYMBOLS,
        15,
    );
    mszip_of_repeats(literal, 3, frames)
}

fn mszip_of_far_matches(distance_symbol: usize, frames: usize) -> Vec<u8> {
    let codes = DeflateCodes {
        literal: complete_code(
            &[1, END_OF_BLOCK, END_OF_BLOCK + 1],
            DEFLATE_LITERAL_SYMBOLS,
            15,
        ),
        distance: complete_code(&[0, distance_symbol], DEFLATE_DISTANCE_SYMBOLS, 15),
    };
    let extra = u32::try_from(distance_symbol / 2 - 1).unwrap();
    codes.mszip(frames, |writer, literals, distances| {
        let half = BLOCK_BYTES / 2;
        for _ in 0..half {
            writer.code(literals[1]);
        }
        for at in 0..(BLOCK_BYTES - half) / 3 {
            writer.code(literals[END_OF_BLOCK + 1]);
            writer.code(distances[distance_symbol]);
            writer.put(
                u32::try_from(drawn(at) % (1 << extra.min(12))).unwrap(),
                extra,
            );
        }
        for _ in 0..(BLOCK_BYTES - half) % 3 {
            writer.code(literals[1]);
        }
    })
}

pub fn mszip_near_matches_of_the_longest_codes(frames: usize) -> Vec<u8> {
    mszip_of_far_matches(6, frames)
}

pub fn mszip_far_matches_of_the_longest_codes(frames: usize) -> Vec<u8> {
    mszip_of_far_matches(26, frames)
}

fn mszip_after(frames: usize, blocks: impl Fn(&mut BitWriter)) -> Vec<u8> {
    let mut writer = BitWriter::raw();
    while writer.bytes.len() < PACKED_BYTES_OF_EMPTY_BLOCKS {
        blocks(&mut writer);
    }
    fixed_block_filling_a_frame(&mut writer);
    writer.align();
    let frame = [b"CK".as_slice(), &writer.bytes].concat();
    last_byte_of_frames(Compression::Mszip, vec![frame; frames])
}

fn fixed_codes() -> Vec<(u32, u32)> {
    let lengths: Vec<u8> = [(144, 8), (112, 9), (24, 7), (8, 8)]
        .into_iter()
        .flat_map(|(symbols, bits)| repeat_n(bits, symbols))
        .collect();
    canonical(&lengths)
}

fn fixed_block_filling_a_frame(writer: &mut BitWriter) {
    const LONGEST: usize = 258;
    const SYMBOL_OF_THE_LONGEST: usize = 285;
    let codes = fixed_codes();
    writer.put(0b011, 3);
    for _ in 0..BLOCK_BYTES % LONGEST {
        writer.code(codes[0]);
    }
    for _ in 0..BLOCK_BYTES / LONGEST {
        writer.code(codes[SYMBOL_OF_THE_LONGEST]);
        writer.put(0, 5);
    }
    writer.code(codes[END_OF_BLOCK]);
}

pub fn mszip_empty_fixed_blocks(frames: usize) -> Vec<u8> {
    let codes = fixed_codes();
    mszip_after(frames, |writer| {
        writer.put(0b010, 3);
        writer.code(codes[END_OF_BLOCK]);
    })
}

pub fn mszip_empty_stored_blocks(frames: usize) -> Vec<u8> {
    mszip_after(frames, |writer| {
        writer.put(0, 3);
        writer.align();
        writer.put(0, 16);
        writer.put(0xffff, 16);
    })
}

pub fn mszip_empty_blocks_of_codes_in_runs(frames: usize) -> Vec<u8> {
    mszip_after(frames, |writer| {
        empty_dynamic_blocks(
            writer,
            1,
            false,
            &RUN_CODE_LENGTH_CODES,
            HeaderLengths::InRuns,
        );
    })
}

pub fn mszip_empty_blocks_of_codes_one_by_one(frames: usize) -> Vec<u8> {
    let literal = complete_code(&[END_OF_BLOCK], DEFLATE_LITERAL_SYMBOLS, 15);
    let distance = complete_code(&[0], DEFLATE_DISTANCE_SYMBOLS, 15);
    let every_length: Vec<(usize, u8)> = (0..16).map(|length| (length, 4)).collect();
    let codes = canonical(&literal);
    mszip_after(frames, |writer| {
        dynamic_header(
            writer,
            false,
            &literal,
            &distance,
            &code_length_lengths(&every_length),
            HeaderLengths::EachCoded,
        );
        writer.code(codes[END_OF_BLOCK]);
    })
}

pub fn mszip_literals_of_the_fixed_codes(frames: usize) -> Vec<u8> {
    let codes = fixed_codes();
    let mut writer = BitWriter::raw();
    writer.put(0b011, 3);
    for at in 0..BLOCK_BYTES {
        writer.code(codes[drawn(at) & 0x7f]);
    }
    writer.code(codes[END_OF_BLOCK]);
    writer.align();
    let frame = [b"CK".as_slice(), &writer.bytes].concat();
    last_byte_of_frames(Compression::Mszip, vec![frame; frames])
}

pub fn mszip_stored_blocks_of_one_byte(frames: usize) -> Vec<u8> {
    const STORED: usize = 6000;
    let mut writer = BitWriter::raw();
    for _ in 0..STORED {
        writer.put(0, 3);
        writer.align();
        writer.put(1, 16);
        writer.put(0xfffe, 16);
        writer.put(u32::from(b'A'), 8);
    }
    let codes = fixed_codes();
    writer.put(0b011, 3);
    for _ in STORED..BLOCK_BYTES {
        writer.code(codes[0]);
    }
    writer.code(codes[END_OF_BLOCK]);
    writer.align();
    let frame = [b"CK".as_slice(), &writer.bytes].concat();
    last_byte_of_frames(Compression::Mszip, vec![frame; frames])
}

fn rar4_entry(contents: &[u8], packed: Vec<u8>, version: u8) -> Vec<u8> {
    let entry = Entry::file("decoded", contents)
        .packed_as(packed)
        .of_rar4_version(version);
    rar_archive(Format::Rar4, &[entry])
}

fn rar20_of(
    contents: &[u8],
    lengths: &[Vec<u8>; 3],
    tokens: Vec<rar20_compression::Token>,
) -> Vec<u8> {
    let mut stream = rar20_compression::Stream::new();
    stream.block(&rar20_compression::Block::Coded {
        lengths: lengths.concat(),
        tokens,
    });
    rar4_entry(contents, stream.take_bytes(), RAR20_VERSION)
}

pub fn rar20_repeats() -> Vec<u8> {
    use rar20_compression::Token;
    let mut tokens = vec![Token::Literal(0); 4];
    tokens.push(Token::Match {
        length: 3,
        distance: 1,
    });
    tokens.extend(repeat_n(Token::RepeatLast, STEPS));
    let lengths = [
        code_of(&[(0, 2), (256, 1), (270, 2)], RAR20_MAIN),
        one_bit_each(RAR20_DISTANCES),
        one_bit_each(RAR20_LENGTHS),
    ];
    rar20_of(&vec![0; 3 * STEPS], &lengths, tokens)
}

pub fn rar20_matches_of_the_longest_codes() -> Vec<u8> {
    use rar20_compression::Token;
    let mut tokens = vec![Token::Literal(0); 300];
    tokens.extend((0..STEPS / 2).map(|at| Token::Match {
        length: 3,
        distance: u64::try_from(65 + drawn(at) % 32).unwrap(),
    }));
    let lengths = [
        complete_code(&[0, 256, 270], RAR20_MAIN, 15),
        complete_code(&[0, 12], RAR20_DISTANCES, 15),
        complete_code(&[0, 1], RAR20_LENGTHS, 15),
    ];
    rar20_of(&vec![0; 3 * STEPS / 2], &lengths, tokens)
}

fn rar3_block(main: Vec<u8>, tokens: Vec<rar3_compression::Token>) -> rar3_compression::Block {
    let mut block = rar3_compression::Block::of(tokens);
    block.lengths.all = [
        main,
        one_bit_each(RAR3_DISTANCES),
        one_bit_each(RAR3_LOW_DISTANCES),
        one_bit_each(RAR3_LENGTHS),
    ]
    .concat();
    block
}

fn rar3_of(main: Vec<u8>, tokens: Vec<rar3_compression::Token>) -> Vec<u8> {
    let packed = rar3_compression::compressed_blocks(&[rar3_block(main, tokens)]);
    rar4_entry(b"A", packed, RAR3_VERSION)
}

pub fn rar3_repeats_of_six_bytes() -> Vec<u8> {
    use rar3_compression::Token;
    let mut tokens = vec![Token::Literal(0); 8];
    tokens.push(Token::Match {
        length: 6,
        distance: 1,
    });
    tokens.extend(repeat_n(Token::RepeatLast, STEPS));
    tokens.push(Token::EndOfFile { new_tables: false });
    rar3_of(
        code_of(&[(0, 3), (256, 3), (258, 1), (274, 2)], RAR3_MAIN),
        tokens,
    )
}

pub fn rar3_literals_of_short_codes() -> Vec<u8> {
    use rar3_compression::Token;
    let mut tokens: Vec<_> = (0..2 * STEPS)
        .map(|at| Token::Literal(b'A' + u8::try_from(drawn(at) % 4).unwrap()))
        .collect();
    tokens.push(Token::EndOfFile { new_tables: false });
    rar3_of(complete_code(&[65, 66, 67, 68, 256], RAR3_MAIN, 3), tokens)
}

pub fn rar3_prefixes_no_code_covers() -> Vec<u8> {
    let mut stream = rar3_compression::Stream::new();
    stream.block(&rar3_block(code_of(&[(298, 15)], RAR3_MAIN), Vec::new()));
    stream.table_header_bytes(&vec![0xff; 2 * STEPS * 15 / 8]);
    rar4_entry(b"A", stream.take_bytes(), RAR3_VERSION)
}

fn rar5_tables(
    main: Vec<u8>,
    distance: Vec<u8>,
    low_distance: Vec<u8>,
    length: Vec<u8>,
) -> (rar5_compression::Lengths, rar5_compression::LengthsWritten) {
    let lengths = rar5_compression::Lengths {
        distance_symbols: distance.len(),
        all: [main, distance, low_distance, length].concat(),
    };
    (lengths, rar5_compression::LengthsWritten::OneByOne)
}

fn rar5_of(contents: &[u8], blocks: &[rar5_compression::Block]) -> Vec<u8> {
    let entry =
        Entry::file("decoded", contents).packed_as(rar5_compression::compressed_blocks(blocks));
    rar_archive(Format::Rar5, &[entry])
}

fn rar5_with_codes(
    main: Vec<u8>,
    length: Vec<u8>,
    tokens: Vec<rar5_compression::Token>,
) -> Vec<u8> {
    let mut block = rar5_compression::Block::of(tokens);
    block.tables = Some(rar5_tables(
        main,
        one_bit_each(RAR5_DISTANCES),
        one_bit_each(RAR5_LOW_DISTANCES),
        length,
    ));
    rar5_of(b"A", &[block])
}

fn rar5_repeats_of(length: usize) -> Vec<u8> {
    use rar5_compression::Token;
    let mut tokens = vec![Token::Literal(0); 4];
    tokens.push(Token::Match {
        length,
        distance: 1,
    });
    tokens.extend(repeat_n(Token::RepeatLast, STEPS));
    let main = code_of(&[(0, 2), (257, 1), (260 + length, 2)], RAR5_MAIN);
    rar5_with_codes(main, one_bit_each(RAR5_LENGTHS), tokens)
}

pub fn rar5_repeats_of_two_bytes() -> Vec<u8> {
    rar5_repeats_of(2)
}

pub fn rar5_repeats_of_six_bytes() -> Vec<u8> {
    rar5_repeats_of(6)
}

pub fn rar5_matches_of_an_old_distance() -> Vec<u8> {
    use rar5_compression::Token;
    let mut tokens = vec![Token::Literal(0); 8];
    tokens.extend(repeat_n(
        Token::Match {
            length: 3,
            distance: 1,
        },
        4,
    ));
    tokens.extend(repeat_n(
        Token::RepeatOld {
            index: 3,
            length: 3,
        },
        STEPS,
    ));
    rar5_with_codes(
        complete_code(&[0, 261, 263], RAR5_MAIN, 10),
        complete_code(&[1, 2], RAR5_LENGTHS, 10),
        tokens,
    )
}

fn rar5_of_far_matches(bits: u8) -> Vec<u8> {
    use rar5_compression::{Block, Token};
    let mut history = vec![Token::Literal(0)];
    history.extend(repeat_n(
        Token::Match {
            length: 4000,
            distance: 1,
        },
        16,
    ));
    let mut matches = Block::of(
        (0..STEPS / 2)
            .map(|at| Token::Match {
                length: 4,
                distance: u64::try_from(32_769 + 16 * (drawn(at) % 1000) + 3 + (at & 1)).unwrap(),
            })
            .collect(),
    );
    matches.tables = Some(rar5_tables(
        complete_code(&[0, 262], RAR5_MAIN, bits),
        complete_code(&[0, 30], RAR5_DISTANCES, bits),
        complete_code(&[3, 4], RAR5_LOW_DISTANCES, bits),
        complete_code(&[1, 2], RAR5_LENGTHS, bits),
    ));
    rar5_of(b"A", &[Block::of(history).not_last(), matches])
}

pub fn rar5_far_matches_of_short_codes() -> Vec<u8> {
    rar5_of_far_matches(2)
}

pub fn rar5_far_matches_of_the_longest_codes() -> Vec<u8> {
    rar5_of_far_matches(15)
}

fn rar5_of_filtered_small_blocks(kind: rar5_compression::FilterKind) -> Vec<u8> {
    use rar5_compression::{Block, Token};
    let block = [CALL, 0, 0, 0, 0];
    let mut tokens = Vec::new();
    for _ in 0..FILTERED_BLOCKS {
        tokens.push(Token::Filter {
            start: 0,
            length: 64,
            kind,
        });
        tokens.extend(block.map(Token::Literal));
        tokens.push(Token::Match {
            length: 59,
            distance: 5,
        });
    }
    let contents: Vec<u8> = block
        .into_iter()
        .cycle()
        .take(64 * FILTERED_BLOCKS)
        .collect();
    rar5_of(&contents, &[Block::of(tokens)])
}

pub fn rar5_x86_filters_over_small_blocks() -> Vec<u8> {
    rar5_of_filtered_small_blocks(rar5_compression::FilterKind::E8)
}

pub fn rar5_delta_filters_over_small_blocks() -> Vec<u8> {
    rar5_of_filtered_small_blocks(rar5_compression::FilterKind::Delta { channels: 1 })
}

pub fn rar5_filters_of_one_byte() -> Vec<u8> {
    use rar5_compression::{Block, FilterKind, Token};
    let tokens = (0..ONE_BYTE_FILTERS)
        .flat_map(|_| {
            [
                Token::Filter {
                    start: 0,
                    length: 1,
                    kind: FilterKind::Delta { channels: 32 },
                },
                Token::Literal(1),
            ]
        })
        .collect();
    rar5_of(&vec![1; ONE_BYTE_FILTERS], &[Block::of(tokens)])
}
