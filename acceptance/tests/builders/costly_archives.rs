use acceptance::cabinet::{
    BLOCK_BYTES, Compression, File, Folder, LARGEST_PACKED_BLOCK_BYTES, cabinet_listing,
};
use acceptance::lzx_compression::LzxBlocks;
use acceptance::quantum_compression::{QUANTUM_WINDOW_BITS, QuantumMatches};

use super::rar_archive::{Entry, Format, rar_archive};
use super::{rar3_compression, rar3_ppmd_encoding, rar5_compression, rar20_compression};
use rar3_compression::{FilterRecord, StandardFilter};
use rar3_ppmd_encoding::{PpmdEncoder, PpmdHeader, PpmdSymbol};

const LZX_WINDOW_BITS: u32 = 15;
const DECODED_BLOCKS: usize = 16;
const FILES_BEFORE_ONE_ANOTHER: usize = 8;
const FILES_IN_TURN: usize = 2000;
const LITERALS: usize = 128 * 1024;
const STEPS_THAT_WRITE_NOTHING: usize = 256 * 1024;
const FILTERS_ON_ONE_BLOCK: u32 = 8;
const LARGEST_PREDICTED_BLOCK: u32 = 0x2_0000;
const LARGEST_CONVERTED_BLOCK: u32 = 0x3_fff0;
const FILTERS_WAITING: usize = 8000;
const FILTERS_READ: usize = 32 * 1024;
const FILTER_PAST_THE_WINDOW: u32 = 0x7fff_ffff;
const BYTES_PAST_THE_WINDOW: usize = 600 * 1024;
const FAR_AHEAD: u32 = 200_000;
const LONGEST_RAR3_MATCH: usize = 257;
const HIGHEST_PPMD_ORDER: u32 = 64;
const PPMD_MEGABYTES_PAST_THE_FIRST: u8 = 7;
const PPMD_CONTENT: usize = 64 * 1024;
const PPMD_LETTERS: usize = 200 * 1024;
const PPMD_LETTERS_DECLARED: u64 = 10;
const PPMD_ESCAPE_AT_THE_START: u8 = 2;
const PPMD_ESCAPE_BYTES: usize = 200 * 1024;
const PPMD_RUNS: usize = 16 * 1024;
const SHORTEST_PPMD_RUN: usize = 4;
const PPMD_RESTARTS: usize = 1000;
const PPMD_MODELS: usize = 16;
const RAR3_VERSION: u8 = 29;
const ITANIUM_BRANCH_TEMPLATE: u8 = 0x16;
const ITANIUM_BRANCH_OPERATION: u8 = 5;
const RAR20_VERSION: u8 = 20;
const RAR20_AUDIO_CHANNELS: usize = 4;
const LARGER_DICTIONARY_SHIFT: u64 = 8;
const MAIN_SYMBOLS_OF_RAR3: usize = 299;
const LONGEST_RAR_CODE_BITS: u8 = 15;

const QUANTUM_CONTENT: usize = 256 * 1024;
const WORDS_REPEATED: usize = 64;
const WORD_BYTES: usize = 3;
const BYTES_JOINED: usize = 8000;
const FILES_OF_THE_BYTES_JOINED: usize = 1000;

fn noise(length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at.wrapping_mul(2_654_435_761) >> 13 & 0xff).unwrap())
        .collect()
}

fn lzx() -> Compression {
    Compression::lzx(LZX_WINDOW_BITS, LzxBlocks::Verbatim)
}

fn listed(folders: &[Folder], listing: &[(usize, usize)]) -> Vec<u8> {
    cabinet_listing(folders, listing).unwrap().bytes
}

fn last_byte_of(compression: Compression, contents: &[u8]) -> Vec<u8> {
    let (last, before) = contents.split_last().unwrap();
    let files = vec![File::new("before", before), File::new("last", &[*last])];
    listed(&[Folder::of(compression, files)], &[(0, 1)])
}

pub fn cabinet_of_the_last_byte_of_mszip_content() -> Vec<u8> {
    last_byte_of(Compression::Mszip, &noise(DECODED_BLOCKS * BLOCK_BYTES))
}

fn quantum() -> Compression {
    Compression::quantum(*QUANTUM_WINDOW_BITS.end(), QuantumMatches::WithinTheWindow)
}

pub fn cabinet_of_the_last_byte_of_quantum_literals() -> Vec<u8> {
    last_byte_of(quantum(), &noise(QUANTUM_CONTENT))
}

pub fn cabinet_of_the_last_byte_of_short_quantum_matches() -> Vec<u8> {
    let words = noise(WORDS_REPEATED * WORD_BYTES);
    let contents: Vec<u8> = noise(QUANTUM_CONTENT / WORD_BYTES)
        .into_iter()
        .flat_map(|chosen| {
            let start = usize::from(chosen) % WORDS_REPEATED * WORD_BYTES;
            words[start..start + WORD_BYTES].to_vec()
        })
        .collect();
    last_byte_of(quantum(), &contents)
}

pub fn cabinet_of_the_last_byte_of_long_quantum_matches() -> Vec<u8> {
    last_byte_of(quantum(), &vec![b'A'; 8 * QUANTUM_CONTENT])
}

pub fn cabinet_of_the_last_byte_of_lzx_content() -> Vec<u8> {
    last_byte_of(lzx(), &noise(DECODED_BLOCKS * BLOCK_BYTES))
}

pub fn cabinet_of_the_last_byte_of_lzx_matches() -> Vec<u8> {
    last_byte_of(lzx(), &vec![0; 8 * DECODED_BLOCKS * BLOCK_BYTES])
}

pub fn cabinet_of_files_each_before_the_last() -> Vec<u8> {
    let mut contents = noise(DECODED_BLOCKS * BLOCK_BYTES);
    let ends = contents.split_off(contents.len() - FILES_BEFORE_ONE_ANOTHER);
    let mut files = vec![File::new("before", &contents)];
    files.extend(ends.iter().map(|byte| File::new("one", &[*byte])));
    let listing: Vec<_> = (1..files.len()).rev().map(|file| (0, file)).collect();
    listed(&[Folder::of(Compression::Mszip, files)], &listing)
}

pub fn cabinet_of_a_file_joined_from_the_bytes_of_others() -> Vec<u8> {
    let read_by_each = File::new("same", &noise(BYTES_JOINED));
    let stored = Folder::of(Compression::Stored, vec![read_by_each]);
    let joined = listed(&[stored], &vec![(0, 0); FILES_OF_THE_BYTES_JOINED]);
    let (before, bytes_joined) = joined.split_at(joined.len() - BYTES_JOINED);
    let mut files = vec![File::new("before", before)];
    files.extend(bytes_joined.iter().map(|byte| File::new("one", &[*byte])));
    let whole = (0, 0);
    let listing: Vec<_> = (0..files.len())
        .map(|file| (0, file))
        .chain([whole])
        .collect();
    let mut built = cabinet_listing(&[Folder::of(lzx(), files)], &listing).unwrap();
    let length_at = *built.layout.file_entries_at.last().unwrap();
    let length = u32::try_from(joined.len()).unwrap().to_le_bytes();
    built.bytes[length_at..length_at + length.len()].copy_from_slice(&length);
    built.bytes
}

pub fn cabinet_of_mszip_blocks_without_a_mark() -> Vec<u8> {
    let frames = vec![vec![b'C'; LARGEST_PACKED_BLOCK_BYTES]; DECODED_BLOCKS];
    let contents = vec![0; DECODED_BLOCKS * BLOCK_BYTES];
    let folder = Folder::of(Compression::Mszip, vec![File::new("lost", &contents)])
        .with_packed_frames(frames);
    listed(&[folder], &[(0, 0)])
}

pub fn cabinet_of_files_of_two_folders_in_turn(compression: Compression) -> Vec<u8> {
    let folder = Folder::of(compression, vec![File::new("lost", b"A")])
        .with_packed_frames(vec![vec![0xff; 8]]);
    let listing: Vec<_> = (0..FILES_IN_TURN).map(|file| (file % 2, 0)).collect();
    listed(&[folder.clone(), folder], &listing)
}

pub fn cabinet_of_files_of_two_lzx_folders_in_turn() -> Vec<u8> {
    cabinet_of_files_of_two_folders_in_turn(lzx())
}

fn rar3(contents: &[u8], block: &rar3_compression::Block) -> Vec<u8> {
    let packed = rar3_compression::compressed_blocks(std::slice::from_ref(block));
    rar_archive(
        Format::Rar4,
        &[Entry::file("decoded", contents)
            .packed_as(packed)
            .of_rar4_version(RAR3_VERSION)],
    )
}

fn rar3_repeating(pattern: &[u8], length: usize) -> Vec<rar3_compression::Token> {
    let mut tokens = rar3_compression::literals(pattern);
    let mut left = length - pattern.len();
    while left >= LONGEST_RAR3_MATCH {
        tokens.push(rar3_compression::Token::Match {
            length: LONGEST_RAR3_MATCH,
            distance: u64::try_from(pattern.len()).unwrap(),
        });
        left -= LONGEST_RAR3_MATCH;
    }
    let written = length - left;
    tokens.extend(
        (written..length).map(|at| rar3_compression::Token::Literal(pattern[at % pattern.len()])),
    );
    tokens
}

fn rar3_filtered(records: Vec<FilterRecord>, pattern: &[u8], length: usize) -> Vec<u8> {
    let mut tokens: Vec<_> = records
        .into_iter()
        .map(rar3_compression::Token::Filter)
        .collect();
    tokens.extend(rar3_repeating(pattern, length));
    tokens.push(rar3_compression::Token::EndOfFile { new_tables: false });
    let contents: Vec<u8> = pattern.iter().copied().cycle().take(length).collect();
    rar3(&contents, &rar3_compression::Block::of(tokens))
}

fn rar3_block_filtered_again_and_again(
    filter: StandardFilter,
    size: u32,
    registers: &[(usize, u32)],
    pattern: &[u8],
) -> Vec<u8> {
    let first = FilterRecord::new_program(filter.program(), 0, size).with_registers(registers);
    let again = FilterRecord {
        program: None,
        length: None,
        ..first.clone()
    };
    let mut records = vec![first.numbered(0)];
    records.extend((1..FILTERS_ON_ONE_BLOCK).map(|_| again.clone()));
    rar3_filtered(records, pattern, usize::try_from(size).unwrap())
}

pub fn rar3_audio_filtered_again_and_again() -> Vec<u8> {
    rar3_block_filtered_again_and_again(
        StandardFilter::Audio,
        LARGEST_PREDICTED_BLOCK,
        &[(0, 1)],
        &[0x55],
    )
}

pub fn rar3_picture_filtered_again_and_again() -> Vec<u8> {
    rar3_block_filtered_again_and_again(
        StandardFilter::Picture,
        LARGEST_PREDICTED_BLOCK,
        &[(0, 6)],
        &[0x55],
    )
}

pub fn rar3_delta_filtered_again_and_again() -> Vec<u8> {
    rar3_block_filtered_again_and_again(
        StandardFilter::Delta,
        LARGEST_PREDICTED_BLOCK,
        &[(0, 1)],
        &[0x55],
    )
}

pub fn rar3_calls_filtered_again_and_again() -> Vec<u8> {
    rar3_block_filtered_again_and_again(
        StandardFilter::X86CallsAndJumps,
        LARGEST_CONVERTED_BLOCK,
        &[],
        &[0x55],
    )
}

pub fn rar3_itanium_branches_filtered_again_and_again() -> Vec<u8> {
    rar3_block_filtered_again_and_again(
        StandardFilter::Itanium,
        LARGEST_CONVERTED_BLOCK,
        &[],
        &bundle_of_three_branches(),
    )
}

fn bundle_of_three_branches() -> [u8; 16] {
    (0..3)
        .fold(u128::from(ITANIUM_BRANCH_TEMPLATE), |bundle, slot| {
            bundle | u128::from(ITANIUM_BRANCH_OPERATION) << (5 + 41 * slot + 37)
        })
        .to_le_bytes()
}

fn rar3_filters_waiting(first: FilterRecord, start: u32, length: usize) -> Vec<u8> {
    let waiting = FilterRecord {
        start,
        ..FilterRecord::default()
    };
    let mut records = vec![first.numbered(0)];
    records.extend(vec![waiting; FILTERS_WAITING]);
    rar3_filtered(records, &[0x55], length)
}

pub fn rar3_of_filters_behind_one_never_released() -> Vec<u8> {
    let never = FilterRecord::new_program(
        StandardFilter::X86Calls.program(),
        0,
        FILTER_PAST_THE_WINDOW,
    );
    rar3_filters_waiting(never, FAR_AHEAD, BYTES_PAST_THE_WINDOW)
}

pub fn rar3_of_filters_of_empty_blocks() -> Vec<u8> {
    let empty = FilterRecord::new_program(StandardFilter::X86Calls.program(), 0, 0);
    rar3_filters_waiting(empty, 0, 2)
}

pub fn rar3_of_repeats_of_no_match() -> Vec<u8> {
    let mut tokens = vec![rar3_compression::Token::Literal(b'A')];
    tokens.extend(vec![
        rar3_compression::Token::RepeatLast;
        STEPS_THAT_WRITE_NOTHING
    ]);
    tokens.push(rar3_compression::Token::EndOfFile { new_tables: false });
    rar3(b"A", &rar3_compression::Block::of(tokens))
}

pub fn rar3_of_literals() -> Vec<u8> {
    let contents = noise(LITERALS);
    let mut tokens = rar3_compression::literals(&contents);
    tokens.push(rar3_compression::Token::EndOfFile { new_tables: false });
    rar3(&contents, &rar3_compression::Block::of(tokens))
}

pub fn rar3_of_literals_of_the_longest_codes() -> Vec<u8> {
    let mut block = rar3_compression::Block::of(Vec::new());
    let main = &mut block.lengths.all[..MAIN_SYMBOLS_OF_RAR3];
    main.fill(0);
    for (length, slot) in (1..LONGEST_RAR_CODE_BITS).zip(main.iter_mut()) {
        *slot = length;
    }
    let longest = usize::from(LONGEST_RAR_CODE_BITS) - 1;
    main[longest] = LONGEST_RAR_CODE_BITS;
    main[256] = LONGEST_RAR_CODE_BITS;
    let contents: Vec<u8> = noise(LITERALS)
        .iter()
        .map(|byte| u8::try_from(longest).unwrap() - byte % 3)
        .collect();
    block.tokens = rar3_compression::literals(&contents);
    block
        .tokens
        .push(rar3_compression::Token::EndOfFile { new_tables: false });
    rar3(&contents, &block)
}

fn rar3_ppmd(contents: &[u8], symbols: impl FnOnce(&PpmdEncoder) -> Vec<PpmdSymbol>) -> Vec<u8> {
    rar_archive(
        Format::Rar4,
        &[rar3_ppmd_entry(HIGHEST_PPMD_ORDER, contents, symbols)],
    )
}

pub fn rar3_ppmd_of_order(order: u32, contents: &[u8]) -> Vec<u8> {
    let entry = rar3_ppmd_entry(order, contents, |encoder| encoder.text(contents));
    rar_archive(Format::Rar4, &[entry])
}

fn rar3_ppmd_entry(
    order: u32,
    contents: &[u8],
    symbols: impl FnOnce(&PpmdEncoder) -> Vec<PpmdSymbol>,
) -> Entry {
    let mut encoder = PpmdEncoder::new();
    let mut symbols = symbols(&encoder);
    symbols.extend(encoder.end_of_file());
    let header = PpmdHeader::reset(order, PPMD_MEGABYTES_PAST_THE_FIRST);
    let packed = encoder.block(header, &symbols);
    Entry::file("ppmd", contents).packed_as(packed)
}

fn irregular(length: usize) -> impl Iterator<Item = u32> {
    let mut state = 1u32;
    (0..length).map(move |_| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        state
    })
}

pub fn rar3_ppmd_of_noise() -> Vec<u8> {
    let contents: Vec<u8> = irregular(PPMD_CONTENT)
        .map(|state| u8::try_from(state >> 24).unwrap())
        .collect();
    rar3_ppmd(&contents, |encoder| encoder.text(&contents))
}

pub fn rar3_ppmd_of_contexts_at_every_order() -> Vec<u8> {
    let contents: Vec<u8> = irregular(PPMD_CONTENT)
        .map(|state| b'a' + u8::try_from(state >> 30).unwrap())
        .collect();
    rar3_ppmd(&contents, |encoder| encoder.text(&contents))
}

pub fn rar3_ppmd_of_letters_past_the_declared_size() -> Vec<u8> {
    let contents: Vec<u8> = irregular(PPMD_LETTERS)
        .map(|state| b'a' + u8::try_from((state >> 16) % 5).unwrap())
        .collect();
    let entry = rar3_ppmd_entry(HIGHEST_PPMD_ORDER, &contents, |encoder| {
        encoder.text(&contents)
    });
    rar_archive(Format::Rar4, &[entry.declaring(PPMD_LETTERS_DECLARED)])
}

pub fn rar3_ppmd_of_the_escape_byte() -> Vec<u8> {
    let contents = vec![PPMD_ESCAPE_AT_THE_START; PPMD_ESCAPE_BYTES];
    rar3_ppmd(&contents, |encoder| encoder.text(&contents))
}

pub fn rar3_ppmd_of_the_shortest_runs() -> Vec<u8> {
    let contents = vec![b'a'; 1 + PPMD_RUNS * SHORTEST_PPMD_RUN];
    rar3_ppmd(&contents, |encoder| {
        let mut symbols = encoder.text(b"a");
        for _ in 0..PPMD_RUNS {
            symbols.extend(encoder.run(SHORTEST_PPMD_RUN));
        }
        symbols
    })
}

fn rar3_ppmd_of_empty_blocks(blocks: usize, megabytes: impl Fn(usize) -> u8) -> Vec<u8> {
    let mut encoder = PpmdEncoder::new();
    let empty = encoder.back_to_lz();
    let mut packed = Vec::new();
    for block in 0..blocks {
        let header = PpmdHeader::reset(HIGHEST_PPMD_ORDER, megabytes(block));
        packed.extend(encoder.block(header, &empty));
    }
    let mut last = encoder.text(b"A");
    last.extend(encoder.end_of_file());
    packed.extend(encoder.block(PpmdHeader::reset(HIGHEST_PPMD_ORDER, 0), &last));
    rar_archive(Format::Rar4, &[Entry::file("ppmd", b"A").packed_as(packed)])
}

pub fn rar3_ppmd_of_models_restarted() -> Vec<u8> {
    rar3_ppmd_of_empty_blocks(PPMD_RESTARTS, |_| 0)
}

pub fn rar3_ppmd_of_models_of_two_sizes_in_turn() -> Vec<u8> {
    rar3_ppmd_of_empty_blocks(PPMD_MODELS, |block| {
        PPMD_MEGABYTES_PAST_THE_FIRST + u8::from(block % 2 == 0)
    })
}

fn rar20(contents: &[u8], block: &rar20_compression::Block) -> Vec<u8> {
    let mut stream = rar20_compression::Stream::new();
    stream.block(block);
    rar_archive(
        Format::Rar4,
        &[Entry::file("decoded", contents)
            .packed_as(stream.take_bytes())
            .of_rar4_version(RAR20_VERSION)],
    )
}

pub fn rar20_of_literals() -> Vec<u8> {
    let contents = noise(LITERALS);
    let literals = contents
        .iter()
        .map(|byte| rar20_compression::Token::Literal(*byte))
        .collect();
    rar20(&contents, &rar20_compression::Block::Lz(literals))
}

pub fn rar20_of_audio() -> Vec<u8> {
    let contents = noise(LITERALS);
    let block = rar20_compression::Block::Audio {
        channels: RAR20_AUDIO_CHANNELS,
        bytes: contents.clone(),
    };
    rar20(&contents, &block)
}

fn rar5(contents: &[u8], tokens: Vec<rar5_compression::Token>) -> Entry {
    Entry::file("decoded", contents).packed_as(rar5_compression::compressed_blocks(&[
        rar5_compression::Block::of(tokens),
    ]))
}

pub fn rar5_of_literals() -> Vec<u8> {
    let contents = noise(LITERALS);
    let literals = rar5_compression::literals(&contents);
    rar_archive(Format::Rar5, &[rar5(&contents, literals)])
}

pub fn rar5_of_repeats_of_no_match() -> Vec<u8> {
    let mut tokens = vec![rar5_compression::Token::Literal(b'A')];
    tokens.extend(vec![
        rar5_compression::Token::RepeatLast;
        STEPS_THAT_WRITE_NOTHING
    ]);
    rar_archive(Format::Rar5, &[rar5(b"A", tokens)])
}

pub fn rar5_of_filters_never_reached() -> Vec<u8> {
    let mut tokens = vec![rar5_compression::Token::Literal(b'A')];
    tokens.extend(vec![
        rar5_compression::Token::Filter {
            start: FAR_AHEAD,
            length: 16,
            kind: rar5_compression::FilterKind::E8,
        };
        FILTERS_READ
    ]);
    rar_archive(Format::Rar5, &[rar5(b"A", tokens)])
}

pub fn rar5_solid_with_a_larger_window() -> Vec<u8> {
    let literal = |byte| vec![rar5_compression::Token::Literal(byte)];
    rar_archive(
        Format::Rar5,
        &[
            rar5(b"A", literal(b'A')).with_a_dictionary_of(LARGER_DICTIONARY_SHIFT - 1),
            rar5(b"B", literal(b'B'))
                .solid()
                .with_a_dictionary_of(LARGER_DICTIONARY_SHIFT),
        ],
    )
}
