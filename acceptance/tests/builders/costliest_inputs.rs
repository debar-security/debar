#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "costly_archives.rs"]
mod costly_archives;
#[path = "costly_decoding.rs"]
pub mod costly_decoding;
#[path = "rar15_compression.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects, clippy::panic)]
mod rar15_compression;
#[path = "rar20_compression.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects, clippy::panic)]
mod rar20_compression;
#[path = "rar3_compression.rs"]
#[allow(clippy::arithmetic_side_effects, clippy::panic)]
mod rar3_compression;
#[path = "rar3_ppmd_encoding.rs"]
#[allow(clippy::arithmetic_side_effects, clippy::panic, unreachable_pub)]
mod rar3_ppmd_encoding;
#[path = "rar5_compression.rs"]
#[allow(clippy::arithmetic_side_effects, clippy::panic)]
mod rar5_compression;
#[path = "rar_archive.rs"]
#[allow(dead_code, clippy::arithmetic_side_effects, clippy::panic)]
pub mod rar_archive;

use std::io::Write as _;

use acceptance::bzip2_files::bzip2_file_in_blocks_of;
use acceptance::cabinet::{Compression, File, Folder, cabinet};
use acceptance::lzx_compression::{LzxBlocks, LzxSettings, lzx_frame_in_blocks_of};
use acceptance::quantum_compression::{QUANTUM_WINDOW_BITS, QuantumMatches};
use acceptance::seven_zip_archive::{
    Archive, Entry as SevenZipEntry, Folder as SevenZipFolder, Method, seven_zip_archive,
};
use acceptance::xz_files::{Check, lzma2_block, stored_block, xz_stream};
use acceptance::zip_archive::{Member, zip_archive};
use lzma_rust2::{LzmaOptions, LzmaWriter};

use rar_archive::{Entry as RarEntry, Format, rar_archive};
use rar5_compression::{Block, LengthsWritten, Token, compressed_blocks};

pub struct CostlyInput {
    pub format: &'static str,
    pub input: &'static str,
    pub build: fn() -> Vec<u8>,
}

pub const FILE_TYPES: &str = "\
0:0:45474741:EGG:CL_TYPE_ANY:CL_TYPE_EGG
0:0:435753:SWF (zlib compressed):CL_TYPE_ANY:CL_TYPE_SWF:71
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ
0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:5a5753:SWF (LZMA compressed):CL_TYPE_ANY:CL_TYPE_SWF:81
1:EOF-512:6b6f6c79:DMG container:CL_TYPE_ANY:CL_TYPE_DMG:73
";

const BODY_BYTES: usize = 256 * 1024;
const MEMBERS: usize = 2000;
const EMPTY_DYNAMIC_BLOCKS: usize = 1500;
const MSZIP_DYNAMIC_BLOCKS: usize = 350;
const MSZIP_FIXED_BLOCKS: usize = 30_000;
const DEFLATE64_FIXED_BLOCKS: usize = 200_000;
const LZX_VERBATIM_BLOCKS: usize = 300;
const LZX_UNCOMPRESSED_BLOCKS: usize = 1500;
const RAR_BLOCKS: usize = 1000;
const RAR15_LITERALS: usize = 64 * 1024;
const QUANTUM_LITERALS: usize = 200_000;
const RAR15_VERSION: u8 = 15;
const RAR20_VERSION: u8 = 20;
const RAR3_VERSION: u8 = 29;
const RAR20_AUDIO_CHANNELS: usize = 4;
const BZIP2_BLOCKS: usize = 2000;
const XZ_BLOCKS: usize = 4000;
const LZMA2_CHUNKS: usize = 4000;
const SEVEN_ZIP_FOLDERS: usize = 400;
const PDF_OBJECTS: u32 = 2000;
const PDF_DICTIONARY_NAMES: u32 = 40;
const DEFLATE64_METHOD: u16 = 9;
const DEFLATE_METHOD: u16 = 8;
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const LZMA2_CHUNK_RESETTING_EVERYTHING: u8 = 0xe0;
const END_OF_LZMA2: u8 = 0x00;

pub const COSTLIEST_INPUTS: &[CostlyInput] = &[
    CostlyInput {
        format: "Web page",
        input: "a script of member names",
        build: || page_with_a_script_repeating("a."),
    },
    CostlyInput {
        format: "Web page",
        input: "a script of member names beside a call to decode",
        build: || page_with_a_script_repeating(&format!("eval;{}", "a.".repeat(BODY_BYTES))),
    },
    CostlyInput {
        format: "Web page",
        input: "a script of calls to decode left open",
        build: || page_with_a_script_repeating("eval("),
    },
    CostlyInput {
        format: "Web page",
        input: "a script of calls to decode nothing",
        build: || page_with_a_script_repeating("dF('');"),
    },
    CostlyInput {
        format: "Flash",
        input: "15-bit literal codes",
        build: long_literal_codes,
    },
    CostlyInput {
        format: "Flash",
        input: "1-bit literal codes",
        build: one_bit_literal_codes,
    },
    CostlyInput {
        format: "Flash",
        input: "text at best compression",
        build: text_at_best_compression,
    },
    CostlyInput {
        format: "Flash",
        input: "one stored stream",
        build: one_stored_stream,
    },
    CostlyInput {
        format: "Flash",
        input: "one-byte stored blocks",
        build: one_byte_stored_blocks,
    },
    CostlyInput {
        format: "Flash",
        input: "empty fixed blocks",
        build: || flash_of_fixed_blocks(false),
    },
    CostlyInput {
        format: "Flash",
        input: "fixed blocks of one literal",
        build: || flash_of_fixed_blocks(true),
    },
    CostlyInput {
        format: "Flash",
        input: "empty dynamic blocks with the longest code-length codes",
        build: || {
            flash_of_empty_dynamic_blocks(&LONGEST_CODE_LENGTH_CODES, HeaderLengths::EachCoded)
        },
    },
    CostlyInput {
        format: "Flash",
        input: "empty dynamic blocks with the shortest code-length codes",
        build: || {
            flash_of_empty_dynamic_blocks(&SHORTEST_CODE_LENGTH_CODES, HeaderLengths::EachCoded)
        },
    },
    CostlyInput {
        format: "Flash",
        input: "empty dynamic blocks with lengths in runs",
        build: || flash_of_empty_dynamic_blocks(&RUN_CODE_LENGTH_CODES, HeaderLengths::InRuns),
    },
    CostlyInput {
        format: "ZIP",
        input: "many empty Deflate members",
        build: || {
            many_zip_members(|name| Member::coded(name, DEFLATE_METHOD, 0, &[0x03, 0x00], b""))
        },
    },
    CostlyInput {
        format: "ZIP",
        input: "many empty stored members",
        build: || many_zip_members(|name| Member::stored(name, b"")),
    },
    CostlyInput {
        format: "ZIP",
        input: "many one-byte stored members",
        build: || many_zip_members(|name| Member::stored(name, b"x")),
    },
    CostlyInput {
        format: "ZIP",
        input: "a Deflate member of empty dynamic blocks",
        build: zip_deflate_member_of_empty_dynamic_blocks,
    },
    CostlyInput {
        format: "ZIP",
        input: "a Deflate64 member of empty fixed blocks",
        build: zip_deflate64_member_of_empty_fixed_blocks,
    },
    CostlyInput {
        format: "ZIP",
        input: "a Deflate64 member of empty dynamic blocks",
        build: zip_deflate64_member_of_empty_dynamic_blocks,
    },
    CostlyInput {
        format: "gzip",
        input: "many empty members",
        build: gzip_of_many_empty_members,
    },
    CostlyInput {
        format: "gzip",
        input: "a member of empty dynamic blocks",
        build: gzip_of_empty_dynamic_blocks,
    },
    CostlyInput {
        format: "PDF",
        input: "a FlateDecode stream of empty dynamic blocks",
        build: pdf_stream_of_empty_dynamic_blocks,
    },
    CostlyInput {
        format: "PDF",
        input: "many objects with no dictionary",
        build: || pdf_of_many_objects(|number| format!("{number} 0 obj\n1\nendobj\n")),
    },
    CostlyInput {
        format: "PDF",
        input: "many objects with a one-byte stream after a dictionary of 40 names",
        build: || {
            let names = (1..=PDF_DICTIONARY_NAMES)
                .map(|name| format!("/K{name} {name}"))
                .collect::<Vec<_>>()
                .join(" ");
            pdf_of_many_objects(|number| {
                format!("{number} 0 obj\n<< /Length 1 {names} >>\nstream\nX\nendstream\nendobj\n")
            })
        },
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP empty fixed blocks",
        build: cabinet_of_mszip_empty_fixed_blocks,
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP empty dynamic blocks",
        build: cabinet_of_mszip_empty_dynamic_blocks,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX one-byte verbatim blocks",
        build: || cabinet_of_one_byte_lzx_blocks(LzxBlocks::Verbatim, LZX_VERBATIM_BLOCKS),
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX one-byte uncompressed blocks",
        build: || cabinet_of_one_byte_lzx_blocks(LzxBlocks::Uncompressed, LZX_UNCOMPRESSED_BLOCKS),
    },
    CostlyInput {
        format: "cabinet",
        input: "Quantum literals",
        build: cabinet_of_quantum_literals,
    },
    CostlyInput {
        format: "cabinet",
        input: "the last byte of a folder of Quantum literals",
        build: costly_archives::cabinet_of_the_last_byte_of_quantum_literals,
    },
    CostlyInput {
        format: "cabinet",
        input: "the last byte of a folder of short Quantum matches",
        build: costly_archives::cabinet_of_the_last_byte_of_short_quantum_matches,
    },
    CostlyInput {
        format: "cabinet",
        input: "the last byte of a folder of long Quantum matches",
        build: costly_archives::cabinet_of_the_last_byte_of_long_quantum_matches,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 1.5 literals",
        build: rar15_of_literals,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 2.0 empty blocks, each with its tables",
        build: || rar20_of_empty_blocks(&rar20_compression::Block::Lz(Vec::new())),
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 2.0 empty four-channel audio blocks, each with its tables",
        build: || {
            rar20_of_empty_blocks(&rar20_compression::Block::Audio {
                channels: RAR20_AUDIO_CHANNELS,
                bytes: Vec::new(),
            })
        },
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x empty blocks, each with its tables",
        build: rar3_of_empty_blocks_with_tables,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 empty blocks, each with its tables",
        build: rar5_of_empty_blocks_with_tables,
    },
    CostlyInput {
        format: "cabinet",
        input: "the last byte of a folder of MSZIP content",
        build: costly_archives::cabinet_of_the_last_byte_of_mszip_content,
    },
    CostlyInput {
        format: "cabinet",
        input: "the last byte of a folder of LZX content",
        build: costly_archives::cabinet_of_the_last_byte_of_lzx_content,
    },
    CostlyInput {
        format: "cabinet",
        input: "the last byte of a folder of LZX matches",
        build: costly_archives::cabinet_of_the_last_byte_of_lzx_matches,
    },
    CostlyInput {
        format: "cabinet",
        input: "files each before the one listed ahead of it",
        build: costly_archives::cabinet_of_files_each_before_the_last,
    },
    CostlyInput {
        format: "cabinet",
        input: "a cabinet joined from thousands of files of one byte, its files read through all of them",
        build: costly_archives::cabinet_of_a_file_joined_from_the_bytes_of_others,
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP blocks without a mark",
        build: costly_archives::cabinet_of_mszip_blocks_without_a_mark,
    },
    CostlyInput {
        format: "cabinet",
        input: "files of two MSZIP folders in turn",
        build: || costly_archives::cabinet_of_files_of_two_folders_in_turn(Compression::Mszip),
    },
    CostlyInput {
        format: "cabinet",
        input: "files of two LZX folders in turn",
        build: costly_archives::cabinet_of_files_of_two_lzx_folders_in_turn,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 2.0 literals",
        build: costly_archives::rar20_of_literals,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 2.0 four-channel audio",
        build: costly_archives::rar20_of_audio,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x literals",
        build: costly_archives::rar3_of_literals,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x literals of the longest codes",
        build: costly_archives::rar3_of_literals_of_the_longest_codes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x repeats of no match",
        build: costly_archives::rar3_of_repeats_of_no_match,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x PPMd content of noise",
        build: costly_archives::rar3_ppmd_of_noise,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x PPMd content that makes a context at every order",
        build: costly_archives::rar3_ppmd_of_contexts_at_every_order,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x PPMd content of irregular letters past its declared size",
        build: costly_archives::rar3_ppmd_of_letters_past_the_declared_size,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x PPMd content of the escape byte",
        build: costly_archives::rar3_ppmd_of_the_escape_byte,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x PPMd content of the shortest runs",
        build: costly_archives::rar3_ppmd_of_the_shortest_runs,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x PPMd blocks that each restart the model",
        build: costly_archives::rar3_ppmd_of_models_restarted,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x PPMd blocks that each make a model of another size",
        build: costly_archives::rar3_ppmd_of_models_of_two_sizes_in_turn,
    },
    CostlyInput {
        format: "RAR",
        input: "a RAR 3.x block passed through eight audio filters",
        build: costly_archives::rar3_audio_filtered_again_and_again,
    },
    CostlyInput {
        format: "RAR",
        input: "a RAR 3.x block passed through eight picture filters",
        build: costly_archives::rar3_picture_filtered_again_and_again,
    },
    CostlyInput {
        format: "RAR",
        input: "a RAR 3.x block passed through eight delta filters",
        build: costly_archives::rar3_delta_filtered_again_and_again,
    },
    CostlyInput {
        format: "RAR",
        input: "a RAR 3.x block passed through eight filters of x86 calls",
        build: costly_archives::rar3_calls_filtered_again_and_again,
    },
    CostlyInput {
        format: "RAR",
        input: "a RAR 3.x block passed through eight filters of Itanium branches",
        build: costly_archives::rar3_itanium_branches_filtered_again_and_again,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x filters behind one never released",
        build: costly_archives::rar3_of_filters_behind_one_never_released,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x filters of empty blocks",
        build: costly_archives::rar3_of_filters_of_empty_blocks,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 literals",
        build: costly_archives::rar5_of_literals,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 repeats of no match",
        build: costly_archives::rar5_of_repeats_of_no_match,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 filters never reached",
        build: costly_archives::rar5_of_filters_never_reached,
    },
    CostlyInput {
        format: "RAR",
        input: "a solid RAR5 entry with a larger window",
        build: costly_archives::rar5_solid_with_a_larger_window,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX literals of the shortest codes",
        build: costly_decoding::lzx_literals_of_the_shortest_codes,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX literals of the longest codes",
        build: costly_decoding::lzx_literals_of_the_longest_codes,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX repeats of two bytes",
        build: costly_decoding::lzx_repeats_of_two_bytes,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX repeats of eight bytes",
        build: costly_decoding::lzx_repeats_of_eight_bytes,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX far matches of few offset bits",
        build: costly_decoding::lzx_far_matches_of_few_offset_bits,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX far matches of aligned offset bits",
        build: costly_decoding::lzx_far_matches_of_aligned_offset_bits,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX far matches of many offset bits",
        build: costly_decoding::lzx_far_matches_of_many_offset_bits,
    },
    CostlyInput {
        format: "cabinet",
        input: "LZX calls that are translated",
        build: costly_decoding::lzx_translated_calls,
    },
    CostlyInput {
        format: "cabinet",
        input: "files that each hold the start of one LZX folder, each a byte longer",
        build: costly_decoding::files_each_holding_the_start_of_an_lzx_folder,
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP literals of the shortest codes",
        build: || costly_decoding::mszip_literals_of_the_shortest_codes(8),
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP literals of the longest codes",
        build: || costly_decoding::mszip_literals_of_the_longest_codes(3),
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP repeats of three bytes",
        build: || costly_decoding::mszip_repeats_of_three_bytes(8),
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP repeats of eight bytes",
        build: || costly_decoding::mszip_repeats_of_eight_bytes(16),
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP repeats of the longest codes",
        build: || costly_decoding::mszip_repeats_of_the_longest_codes(4),
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP near matches of the longest codes",
        build: || costly_decoding::mszip_near_matches_of_the_longest_codes(4),
    },
    CostlyInput {
        format: "cabinet",
        input: "MSZIP far matches of the longest codes",
        build: || costly_decoding::mszip_far_matches_of_the_longest_codes(4),
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 2.0 repeats",
        build: costly_decoding::rar20_repeats,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 2.0 matches of the longest codes",
        build: costly_decoding::rar20_matches_of_the_longest_codes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x repeats of six bytes",
        build: costly_decoding::rar3_repeats_of_six_bytes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x literals of short codes",
        build: costly_decoding::rar3_literals_of_short_codes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR 3.x prefixes no code covers",
        build: costly_decoding::rar3_prefixes_no_code_covers,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 repeats of two bytes",
        build: costly_decoding::rar5_repeats_of_two_bytes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 repeats of six bytes",
        build: costly_decoding::rar5_repeats_of_six_bytes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 matches of an old distance",
        build: costly_decoding::rar5_matches_of_an_old_distance,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 far matches of short codes",
        build: costly_decoding::rar5_far_matches_of_short_codes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 far matches of the longest codes",
        build: costly_decoding::rar5_far_matches_of_the_longest_codes,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 x86 filters over small blocks",
        build: costly_decoding::rar5_x86_filters_over_small_blocks,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 delta filters over small blocks",
        build: costly_decoding::rar5_delta_filters_over_small_blocks,
    },
    CostlyInput {
        format: "RAR",
        input: "RAR5 delta filters of one byte",
        build: costly_decoding::rar5_filters_of_one_byte,
    },
    CostlyInput {
        format: "bzip2",
        input: "one-byte blocks",
        build: || {
            let contents: Vec<u8> = (0..BZIP2_BLOCKS)
                .map(|at| b'A' + u8::try_from(at % 26).unwrap())
                .collect();
            bzip2_file_in_blocks_of(&contents, 1)
        },
    },
    CostlyInput {
        format: "xz",
        input: "empty blocks",
        build: || {
            let blocks: Vec<_> = (0..XZ_BLOCKS)
                .map(|_| stored_block(&[], Check::None))
                .collect();
            xz_stream(&blocks, Check::None)
        },
    },
    CostlyInput {
        format: "xz",
        input: "one-byte LZMA2 chunks, each resetting its model",
        build: || {
            let contents = vec![b'A'; LZMA2_CHUNKS];
            let block = lzma2_block(
                one_byte_lzma2_chunks(LZMA2_CHUNKS),
                &contents,
                Check::None,
                0,
                &[],
            );
            xz_stream(&[block], Check::None)
        },
    },
    CostlyInput {
        format: "7z",
        input: "one-byte LZMA2 folders",
        build: || seven_zip_of_one_byte_folders(Method::Lzma2),
    },
    CostlyInput {
        format: "7z",
        input: "one-byte LZMA folders of the most literal coders",
        build: || seven_zip_of_one_byte_folders(Method::LzmaOfTheMostLiteralCoders),
    },
];

const LONGEST_CODE_LENGTH_CODES: [(usize, u8); 9] = [
    (0, 1),
    (1, 2),
    (2, 3),
    (3, 4),
    (6, 5),
    (4, 7),
    (5, 7),
    (8, 7),
    (9, 7),
];
const SHORTEST_CODE_LENGTH_CODES: [(usize, u8); 4] = [(4, 2), (5, 2), (8, 2), (9, 2)];
const RUN_CODE_LENGTH_CODES: [(usize, u8); 5] = [(16, 1), (4, 3), (5, 3), (8, 3), (9, 3)];

struct BitWriter {
    bytes: Vec<u8>,
    at: usize,
}

impl BitWriter {
    fn raw() -> Self {
        Self {
            bytes: Vec::new(),
            at: 0,
        }
    }

    fn zlib() -> Self {
        Self {
            bytes: vec![0x78, 0x01],
            at: 16,
        }
    }

    fn put(&mut self, value: u32, count: u32) {
        for place in 0..count {
            if self.at.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let last = self.bytes.len() - 1;
            self.bytes[last] |= u8::try_from((value >> place) & 1).unwrap() << (self.at % 8);
            self.at += 1;
        }
    }

    fn code(&mut self, (code, length): (u32, u32)) {
        for place in (0..length).rev() {
            self.put((code >> place) & 1, 1);
        }
    }

    fn align(&mut self) {
        self.at = self.at.next_multiple_of(8);
    }

    fn zlib_finished(self, body: &[u8]) -> Vec<u8> {
        let mut stream = self.bytes;
        stream.extend_from_slice(&adler(body).to_be_bytes());
        stream
    }
}

fn adler(bytes: &[u8]) -> u32 {
    let (low, high) = bytes.iter().fold((1u32, 0u32), |(low, high), byte| {
        let low = (low + u32::from(*byte)) % 65_521;
        (low, (high + low) % 65_521)
    });
    (high << 16) | low
}

fn canonical(lengths: &[u8]) -> Vec<(u32, u32)> {
    let mut counts = [0u32; 16];
    for length in lengths {
        counts[usize::from(*length)] += 1;
    }
    counts[0] = 0;
    let mut next = [0u32; 16];
    let mut code = 0;
    for bits in 1..16 {
        code = (code + counts[bits - 1]) << 1;
        next[bits] = code;
    }
    lengths
        .iter()
        .map(|length| {
            let length = usize::from(*length);
            let code = next[length];
            next[length] += 1;
            (code, u32::try_from(length).unwrap())
        })
        .collect()
}

fn fixed_literal_codes() -> Vec<(u32, u32)> {
    let mut fixed = vec![8u8; 144];
    fixed.extend([9; 112]);
    fixed.extend([7; 24]);
    fixed.extend([8; 8]);
    canonical(&fixed)
}

#[derive(Clone, Copy)]
enum HeaderLengths {
    EachCoded,
    InRuns,
}

fn dynamic_header(
    writer: &mut BitWriter,
    last: bool,
    literal_lengths: &[u8],
    distance_lengths: &[u8],
    code_length_lengths: &[u8; 19],
    coded: HeaderLengths,
) {
    writer.put(u32::from(last), 1);
    writer.put(2, 2);
    writer.put(u32::try_from(literal_lengths.len() - 257).unwrap(), 5);
    writer.put(u32::try_from(distance_lengths.len() - 1).unwrap(), 5);
    writer.put(15, 4);
    for at in CODE_LENGTH_ORDER {
        writer.put(u32::from(code_length_lengths[at]), 3);
    }
    let length_codes = canonical(code_length_lengths);
    let lengths = [literal_lengths, distance_lengths].concat();
    let mut at = 0;
    while at < lengths.len() {
        let length = lengths[at];
        writer.code(length_codes[usize::from(length)]);
        at += 1;
        let mut run = 0;
        while matches!(coded, HeaderLengths::InRuns)
            && at + run < lengths.len()
            && lengths[at + run] == length
            && run < 6
        {
            run += 1;
        }
        if run >= 3 {
            writer.code(length_codes[16]);
            writer.put(u32::try_from(run - 3).unwrap(), 2);
            at += run;
        }
    }
}

fn code_length_lengths(lengths: &[(usize, u8)]) -> [u8; 19] {
    let mut code_length_lengths = [0u8; 19];
    for (symbol, length) in lengths {
        code_length_lengths[*symbol] = *length;
    }
    code_length_lengths
}

fn empty_dynamic_blocks(
    writer: &mut BitWriter,
    blocks: usize,
    last_is_final: bool,
    code_length_codes: &[(usize, u8)],
    coded: HeaderLengths,
) {
    let literal_lengths = [[8u8; 226].as_slice(), &[9; 60]].concat();
    let distance_lengths = [[4u8; 2].as_slice(), &[5; 28]].concat();
    let end_of_block = canonical(&literal_lengths)[256];
    let code_length_lengths = code_length_lengths(code_length_codes);
    for block in 0..blocks {
        dynamic_header(
            writer,
            last_is_final && block + 1 == blocks,
            &literal_lengths,
            &distance_lengths,
            &code_length_lengths,
            coded,
        );
        writer.code(end_of_block);
    }
}

fn raw_deflate_of_empty_dynamic_blocks(blocks: usize) -> Vec<u8> {
    let mut writer = BitWriter::raw();
    empty_dynamic_blocks(
        &mut writer,
        blocks,
        true,
        &SHORTEST_CODE_LENGTH_CODES,
        HeaderLengths::EachCoded,
    );
    writer.bytes
}

fn zlib_of_empty_dynamic_blocks(blocks: usize) -> Vec<u8> {
    let mut writer = BitWriter::zlib();
    empty_dynamic_blocks(
        &mut writer,
        blocks,
        true,
        &SHORTEST_CODE_LENGTH_CODES,
        HeaderLengths::EachCoded,
    );
    writer.align();
    writer.zlib_finished(&[])
}

fn compressed_flash(stream: &[u8], body_bytes: usize) -> Vec<u8> {
    let declared = u32::try_from(body_bytes + 8).unwrap();
    [b"CWS\x0a".as_slice(), &declared.to_le_bytes(), stream].concat()
}

fn literal_codes_flash(literal_lengths: &[u8], literal: impl Fn(usize) -> u8) -> Vec<u8> {
    let mut code_length_lengths = [0u8; 19];
    code_length_lengths[..16].fill(4);
    let codes = canonical(literal_lengths);
    let mut writer = BitWriter::zlib();
    dynamic_header(
        &mut writer,
        true,
        literal_lengths,
        &[1],
        &code_length_lengths,
        HeaderLengths::EachCoded,
    );
    let body: Vec<u8> = (0..BODY_BYTES).map(literal).collect();
    for byte in &body {
        writer.code(codes[usize::from(*byte)]);
    }
    writer.code(codes[256]);
    compressed_flash(&writer.zlib_finished(&body), body.len())
}

fn long_literal_codes() -> Vec<u8> {
    let mut literal_lengths = vec![15u8; 256];
    literal_lengths.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
    literal_codes_flash(&literal_lengths, |at| {
        u8::try_from((at.wrapping_mul(2_654_435_761) >> 13) & 0xff).unwrap()
    })
}

fn one_bit_literal_codes() -> Vec<u8> {
    let mut literal_lengths = vec![0u8; 257];
    literal_lengths[usize::from(b'A')] = 1;
    literal_lengths[256] = 1;
    literal_codes_flash(&literal_lengths, |_| b'A')
}

fn text_at_best_compression() -> Vec<u8> {
    let text: Vec<u8> = (0..)
        .flat_map(|line: u32| format!("line {line} of {}\n", line * 7919 % 1013).into_bytes())
        .take(BODY_BYTES)
        .collect();
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&text).unwrap();
    compressed_flash(&encoder.finish().unwrap(), text.len())
}

fn one_stored_stream() -> Vec<u8> {
    let body: Vec<u8> = (0..BODY_BYTES)
        .map(|at| u8::try_from(at * 7919 % 251).unwrap())
        .collect();
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
    encoder.write_all(&body).unwrap();
    compressed_flash(&encoder.finish().unwrap(), body.len())
}

fn one_byte_stored_blocks() -> Vec<u8> {
    let blocks = BODY_BYTES / 8;
    let mut writer = BitWriter::zlib();
    let mut body = Vec::new();
    for block in 0..blocks {
        writer.put(u32::from(block + 1 == blocks), 1);
        writer.put(0, 2);
        writer.align();
        writer.put(1, 16);
        writer.put(0xfffe, 16);
        let byte = b'A' + u8::try_from(block % 26).unwrap();
        writer.put(u32::from(byte), 8);
        body.push(byte);
    }
    compressed_flash(&writer.zlib_finished(&body), body.len())
}

fn fixed_blocks(writer: &mut BitWriter, blocks: usize, with_a_literal: bool) -> Vec<u8> {
    let codes = fixed_literal_codes();
    let mut body = Vec::new();
    for block in 0..blocks {
        writer.put(u32::from(block + 1 == blocks), 1);
        writer.put(1, 2);
        if with_a_literal {
            writer.code(codes[usize::from(b'A')]);
            body.push(b'A');
        }
        writer.code(codes[256]);
    }
    body
}

fn flash_of_fixed_blocks(with_a_literal: bool) -> Vec<u8> {
    let mut writer = BitWriter::zlib();
    let body = fixed_blocks(&mut writer, BODY_BYTES / 2, with_a_literal);
    compressed_flash(&writer.zlib_finished(&body), body.len())
}

fn flash_of_empty_dynamic_blocks(
    code_length_codes: &[(usize, u8)],
    coded: HeaderLengths,
) -> Vec<u8> {
    let mut writer = BitWriter::zlib();
    empty_dynamic_blocks(
        &mut writer,
        EMPTY_DYNAMIC_BLOCKS,
        true,
        code_length_codes,
        coded,
    );
    writer.align();
    compressed_flash(&writer.zlib_finished(&[]), 0)
}

fn many_zip_members(member: impl Fn(&str) -> Member) -> Vec<u8> {
    let members: Vec<Member> = (0..MEMBERS).map(|at| member(&format!("{at:06}"))).collect();
    zip_archive(&members)
}

fn zip_deflate_member_of_empty_dynamic_blocks() -> Vec<u8> {
    let stream = raw_deflate_of_empty_dynamic_blocks(EMPTY_DYNAMIC_BLOCKS);
    zip_archive(&[Member::coded("blocks", DEFLATE_METHOD, 0, &stream, b"")])
}

fn zip_deflate64_member_of_empty_fixed_blocks() -> Vec<u8> {
    let mut writer = BitWriter::raw();
    fixed_blocks(&mut writer, DEFLATE64_FIXED_BLOCKS, false);
    zip_archive(&[Member::coded(
        "blocks",
        DEFLATE64_METHOD,
        0,
        &writer.bytes,
        b"",
    )])
}

fn zip_deflate64_member_of_empty_dynamic_blocks() -> Vec<u8> {
    let stream = raw_deflate_of_empty_dynamic_blocks(EMPTY_DYNAMIC_BLOCKS);
    zip_archive(&[Member::coded("blocks", DEFLATE64_METHOD, 0, &stream, b"")])
}

fn gzip_member(deflated: &[u8], contents: &[u8]) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(contents);
    let mut member = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];
    member.extend_from_slice(deflated);
    member.extend_from_slice(&crc.sum().to_le_bytes());
    member.extend_from_slice(&u32::try_from(contents.len()).unwrap().to_le_bytes());
    member
}

fn gzip_of_many_empty_members() -> Vec<u8> {
    let member = gzip_member(&[0x03, 0x00], b"");
    member.repeat(MEMBERS * 4)
}

fn gzip_of_empty_dynamic_blocks() -> Vec<u8> {
    gzip_member(
        &raw_deflate_of_empty_dynamic_blocks(EMPTY_DYNAMIC_BLOCKS),
        b"",
    )
}

fn pdf_stream_of_empty_dynamic_blocks() -> Vec<u8> {
    let stream = zlib_of_empty_dynamic_blocks(EMPTY_DYNAMIC_BLOCKS);
    let mut document = b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length ".to_vec();
    document.extend_from_slice(format!("{} >>\nstream\n", stream.len()).as_bytes());
    document.extend_from_slice(&stream);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document
}

fn pdf_of_many_objects(object: impl Fn(u32) -> String) -> Vec<u8> {
    let mut document = String::from("%PDF-1.5\n");
    for number in 10..10 + PDF_OBJECTS {
        document.push_str(&object(number));
    }
    document.push_str("trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    document.into_bytes()
}

fn one_byte_mszip_cabinet(frame: &[u8]) -> Vec<u8> {
    cabinet(&[
        Folder::of(Compression::Mszip, vec![File::new("blocks", b"A")])
            .with_packed_frames(vec![[b"CK".as_slice(), frame].concat()]),
    ])
    .unwrap()
}

fn cabinet_of_mszip_empty_fixed_blocks() -> Vec<u8> {
    let mut writer = BitWriter::raw();
    let codes = fixed_literal_codes();
    for _ in 0..MSZIP_FIXED_BLOCKS {
        writer.put(0, 1);
        writer.put(1, 2);
        writer.code(codes[256]);
    }
    writer.put(1, 1);
    writer.put(1, 2);
    writer.code(codes[usize::from(b'A')]);
    writer.code(codes[256]);
    one_byte_mszip_cabinet(&writer.bytes)
}

fn cabinet_of_mszip_empty_dynamic_blocks() -> Vec<u8> {
    let mut writer = BitWriter::raw();
    empty_dynamic_blocks(
        &mut writer,
        MSZIP_DYNAMIC_BLOCKS,
        false,
        &SHORTEST_CODE_LENGTH_CODES,
        HeaderLengths::EachCoded,
    );
    let codes = fixed_literal_codes();
    writer.put(1, 1);
    writer.put(1, 2);
    writer.code(codes[usize::from(b'A')]);
    writer.code(codes[256]);
    one_byte_mszip_cabinet(&writer.bytes)
}

fn cabinet_of_one_byte_lzx_blocks(blocks: LzxBlocks, count: usize) -> Vec<u8> {
    let settings = LzxSettings {
        window_bits: 15,
        blocks,
        translation_size: None,
    };
    let contents: Vec<u8> = (0..count)
        .map(|at| b'A' + u8::try_from(at % 26).unwrap())
        .collect();
    let frame = lzx_frame_in_blocks_of(&contents, settings, 1).unwrap();
    cabinet(&[Folder::of(
        Compression::Lzx(settings),
        vec![File::new("blocks", &contents)],
    )
    .with_packed_frames(vec![frame])])
    .unwrap()
}

fn cabinet_of_quantum_literals() -> Vec<u8> {
    let compression = Compression::quantum(*QUANTUM_WINDOW_BITS.start(), QuantumMatches::None);
    cabinet(&[Folder::of(
        compression,
        vec![File::new("literals", &scattered_bytes(QUANTUM_LITERALS))],
    )])
    .unwrap()
}

fn rar5_of_empty_blocks_with_tables() -> Vec<u8> {
    let mut blocks: Vec<Block> = (0..RAR_BLOCKS)
        .map(|_| {
            Block::of(Vec::new())
                .with_lengths_written(LengthsWritten::WithRuns)
                .not_last()
        })
        .collect();
    blocks
        .push(Block::of(vec![Token::Literal(b'A')]).with_lengths_written(LengthsWritten::WithRuns));
    rar_archive(
        Format::Rar5,
        &[RarEntry::file("blocks", b"A").packed_as(compressed_blocks(&blocks))],
    )
}

fn one_byte_lzma2_chunks(chunks: usize) -> Vec<u8> {
    let options = LzmaOptions::with_preset(0);
    let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, false).unwrap();
    let properties = writer.props();
    writer.write_all(b"A").unwrap();
    let packed = writer.finish().unwrap();
    let mut chunk = vec![LZMA2_CHUNK_RESETTING_EVERYTHING, 0, 0];
    chunk.extend_from_slice(&u16::try_from(packed.len() - 1).unwrap().to_be_bytes());
    chunk.push(properties);
    chunk.extend_from_slice(&packed);
    let mut stream = chunk.repeat(chunks);
    stream.push(END_OF_LZMA2);
    stream
}

fn page_with_a_script_repeating(repeated: &str) -> Vec<u8> {
    let script = repeated.bytes().cycle().take(BODY_BYTES);
    b"<html><script>"
        .iter()
        .copied()
        .chain(script)
        .chain(*b"</script></html>")
        .collect()
}

fn seven_zip_of_one_byte_folders(method: Method) -> Vec<u8> {
    let folders = vec![SevenZipFolder::of(method); SEVEN_ZIP_FOLDERS];
    let entries = (0..SEVEN_ZIP_FOLDERS)
        .map(|folder| SevenZipEntry::file(&format!("{folder:04}"), b"A", folder))
        .collect();
    seven_zip_archive(&Archive::new(&folders, entries))
        .unwrap()
        .bytes
}

fn scattered_bytes(count: usize) -> Vec<u8> {
    (0..count)
        .map(|at| u8::try_from(at.wrapping_mul(2_654_435_761) >> 13 & 0xff).unwrap())
        .collect()
}

fn rar15_of_literals() -> Vec<u8> {
    let contents = scattered_bytes(RAR15_LITERALS);
    let packed = rar15_compression::Writer::new().entry(&rar15_compression::literals(&contents));
    rar_archive(
        Format::Rar4,
        &[RarEntry::file("literals", &contents)
            .packed_as(packed)
            .of_rar4_version(RAR15_VERSION)],
    )
}

fn rar20_of_empty_blocks(empty: &rar20_compression::Block) -> Vec<u8> {
    let mut stream = rar20_compression::Stream::new();
    for _ in 0..RAR_BLOCKS {
        stream.block(empty);
    }
    stream.block(&rar20_compression::Block::Lz(vec![
        rar20_compression::Token::Literal(b'A'),
    ]));
    rar_archive(
        Format::Rar4,
        &[RarEntry::file("blocks", b"A")
            .packed_as(stream.take_bytes())
            .of_rar4_version(RAR20_VERSION)],
    )
}

fn rar3_of_empty_blocks_with_tables() -> Vec<u8> {
    let mut stream = rar3_compression::Stream::new();
    for _ in 0..RAR_BLOCKS {
        stream.block(&rar3_compression::Block::of(Vec::new()).followed_by_new_tables());
    }
    stream.block(&rar3_compression::Block::of(vec![
        rar3_compression::Token::Literal(b'A'),
    ]));
    rar_archive(
        Format::Rar4,
        &[RarEntry::file("blocks", b"A")
            .packed_as(stream.take_bytes())
            .of_rar4_version(RAR3_VERSION)],
    )
}
