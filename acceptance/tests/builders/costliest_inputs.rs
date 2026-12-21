#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;

use acceptance::bzip2_files::bzip2_file_in_blocks_of;
use acceptance::cabinet::{Compression, File, Folder, cabinet};
use acceptance::lzx_compression::{LzxBlocks, LzxSettings, lzx_frame_in_blocks_of};
use acceptance::seven_zip_archive::{
    Archive, Branches, Entry as SevenZipEntry, Folder as SevenZipFolder, Method, PPMD_MEMORY,
    seven_zip_archive,
};
use acceptance::xz_files::{Check, lzma2_block, stored_block, xz_stream};
use acceptance::zip_archive::{Member, zip_archive};
use lzma_rust2::{LzmaOptions, LzmaWriter};

use crate::lzma_symbols::{LARGEST_LZMA2_CHUNK, Lzma2Chunks, LzmaSymbols, lcg};
use crate::rar_archive::{Entry as RarEntry, Format, rar_archive};
use crate::rar5_compression::{Block, LengthsWritten, Token, compressed_blocks};
use crate::{rar3_compression, rar15_compression, rar20_compression};

pub struct Generator {
    pub format: &'static str,
    pub input: &'static str,
    pub event_sites: &'static [(&'static str, &'static str)],
    pub settings: &'static [&'static str],
    pub build: fn() -> Vec<u8>,
}

pub const LOOSER_BOUNDS_IN_TENTHS: [(&str, &str, u64); 0] = [];

#[must_use]
pub fn looser_bound_in_tenths_of(generator: &Generator) -> Option<u64> {
    LOOSER_BOUNDS_IN_TENTHS
        .iter()
        .find(|(format, input, _)| *format == generator.format && *input == generator.input)
        .map(|(_, _, tenths)| *tenths)
}

const CODEC_INPUT: &str = "crates/formats/src/codec_input.rs";
const PREFIX_CODES: &str = "crates/formats/src/prefix_codes.rs";
const ZIP_MEMBERS: &str = "crates/formats/src/zip/members.rs";
const PDF_DOCUMENT: &str = "crates/formats/src/pdf/document.rs";
const CABINET_LZX: &str = "crates/formats/src/cabinet/lzx.rs";
const CABINET_LZX_CODES: &str = "crates/formats/src/cabinet/lzx_codes.rs";
const RAR20_TABLES: &str = "crates/formats/src/rar/rar20_tables.rs";
const RAR3_TABLES: &str = "crates/formats/src/rar/rar3_tables.rs";
const RAR3_DECODER: &str = "crates/formats/src/rar/rar3_decoder.rs";
const RAR5_DECODER: &str = "crates/formats/src/rar/rar5_decoder.rs";
const RAR_CODES: &str = "crates/formats/src/rar/rar_codes.rs";
const BZIP2_STREAM: &str = "crates/formats/src/bzip2_stream.rs";
const SCAN_CORE: &str = "crates/scan/src/scan.rs";
const EVERY_DEFLATE_DECODER_EVENT: &[(&str, &str)] = &[
    (CODEC_INPUT, "DeflateBlock"),
    (CODEC_INPUT, "DeflateLookupTables"),
];
const EVERY_INFLATER_EVENT: &[(&str, &str)] = &[
    (CODEC_INPUT, "CompressedMember"),
    (CODEC_INPUT, "InflatedBlock"),
];

pub const FILE_TYPES: &str = "\
0:0:435753:SWF (zlib compressed):CL_TYPE_ANY:CL_TYPE_SWF:71
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ
0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
0:0:5a5753:SWF (LZMA compressed):CL_TYPE_ANY:CL_TYPE_SWF:81
";

const BODY_BYTES: usize = 256 * 1024;
const MEMBERS: usize = 2000;
const DISCARDED_LITERALS: usize = 4 * 1024 * 1024;
const DISCARDED_MATCHED_BYTES: usize = 16 * 1024 * 1024;
const SCAN_SIZE_USED_UP: &[&str] = &["--limits.scan-size=1MiB"];
const SCAN_SIZE_BEYOND_THE_ARCHIVE: &[&str] = &["--limits.scan-size=3MiB"];
const LONGEST_MATCH_SYMBOL: usize = 285;
const LONGEST_DEFLATE_MATCH: usize = 258;
const LONGEST_DEFLATE64_MATCH: usize = 65_538;
const DEFLATE64_LONGEST_MATCH_EXTRA: u32 = 0xffff;
const EMPTY_DYNAMIC_BLOCKS: usize = 1500;
const MSZIP_DYNAMIC_BLOCKS: usize = 350;
const MSZIP_FIXED_BLOCKS: usize = 30_000;
const DEFLATE64_FIXED_BLOCKS: usize = 200_000;
const LZX_VERBATIM_BLOCKS: usize = 300;
const LZX_UNCOMPRESSED_BLOCKS: usize = 1500;
const RAR_BLOCKS: usize = 1000;
const RAR15_LITERALS: usize = 64 * 1024;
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
const LZMA_SCANNED_BYTES: usize = 1024 * 1024;
const LZMA_DISCARDED_BYTES: usize = 4 * 1024 * 1024;
const RANDOM_DISCARDED_BYTES: usize = 2 * 1024 * 1024;
const PPMD_DISCARDED_BYTES: usize = 768 * 1024;
const STORED_DISCARDED_BYTES: usize = 2 * 1024 * 1024;
const SEVEN_ZIP_EMPTY_FILES: usize = 20_000;
const SEVEN_ZIP_LONG_NAME_CHARACTERS: usize = 512 * 1024;
const SEVEN_ZIP_FILES_IN_A_FOLDER: usize = 2000;
const PPMD_SCANNED_BYTES: usize = 256 * 1024;
const LEAST_PPMD_MEMORY: u32 = 1 << 11;
const LZMA2_PACKED_IN_A_CHUNK: usize = 60 * 1024;
const LZMA2_UNPACKED_IN_A_CHUNK: usize = LARGEST_LZMA2_CHUNK - 1024;
const XZ_DICTIONARY_PROPERTY: u8 = 16;
const LONGEST_LZMA_MATCH: usize = 273;
const X86_CALL: u8 = 0xe8;
const FLASH_HEADER_BYTES: usize = 8;
const FLASH_LZMA_DICTIONARY: u32 = 1 << 20;
const END_OF_LZMA2: u8 = 0x00;

pub const GENERATORS: &[Generator] = &[
    Generator {
        format: "Flash",
        settings: &[],
        input: "15-bit literal codes",
        event_sites: &[
            (CODEC_INPUT, "DeflateBlock"),
            (CODEC_INPUT, "DeflateLookupTables"),
        ],
        build: long_literal_codes,
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "1-bit literal codes",
        event_sites: &[
            (CODEC_INPUT, "DeflateBlock"),
            (CODEC_INPUT, "DeflateLookupTables"),
        ],
        build: one_bit_literal_codes,
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "text at best compression",
        event_sites: &[],
        build: text_at_best_compression,
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "one stored stream",
        event_sites: &[(CODEC_INPUT, "DeflateBlock")],
        build: one_stored_stream,
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "one-byte stored blocks",
        event_sites: &[(CODEC_INPUT, "DeflateBlock")],
        build: one_byte_stored_blocks,
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "empty fixed blocks",
        event_sites: &[(CODEC_INPUT, "DeflateBlock")],
        build: || flash_of_fixed_blocks(false),
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "fixed blocks of one literal",
        event_sites: &[(CODEC_INPUT, "DeflateBlock")],
        build: || flash_of_fixed_blocks(true),
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "empty dynamic blocks with the longest code-length codes",
        event_sites: EVERY_DEFLATE_DECODER_EVENT,
        build: || {
            flash_of_empty_dynamic_blocks(&LONGEST_CODE_LENGTH_CODES, HeaderLengths::EachCoded)
        },
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "empty dynamic blocks with the shortest code-length codes",
        event_sites: EVERY_DEFLATE_DECODER_EVENT,
        build: || {
            flash_of_empty_dynamic_blocks(&SHORTEST_CODE_LENGTH_CODES, HeaderLengths::EachCoded)
        },
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "empty dynamic blocks with lengths in runs",
        event_sites: EVERY_DEFLATE_DECODER_EVENT,
        build: || flash_of_empty_dynamic_blocks(&RUN_CODE_LENGTH_CODES, HeaderLengths::InRuns),
    },
    Generator {
        format: "ZIP",
        settings: &[],
        input: "many empty Deflate members",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "InflatedBlock"),
            (CODEC_INPUT, "CompressedMember"),
            (SCAN_CORE, "ContentOutput"),
        ],
        build: || {
            many_zip_members(|name| Member::coded(name, DEFLATE_METHOD, 0, &[0x03, 0x00], b""))
        },
    },
    Generator {
        format: "ZIP",
        settings: &[],
        input: "many empty stored members",
        event_sites: &[(SCAN_CORE, "ContentOutput")],
        build: || many_zip_members(|name| Member::stored(name, b"")),
    },
    Generator {
        format: "ZIP",
        settings: &[],
        input: "many one-byte stored members",
        event_sites: &[(SCAN_CORE, "ContentOutput")],
        build: || many_zip_members(|name| Member::stored(name, b"x")),
    },
    Generator {
        format: "ZIP",
        settings: &[],
        input: "a Deflate member of empty dynamic blocks",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "InflatedBlock"),
            (CODEC_INPUT, "CompressedMember"),
        ],
        build: zip_deflate_member_of_empty_dynamic_blocks,
    },
    Generator {
        format: "ZIP",
        settings: &[],
        input: "a Deflate64 member of empty fixed blocks",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "DeflateBlock"),
        ],
        build: zip_deflate64_member_of_empty_fixed_blocks,
    },
    Generator {
        format: "ZIP",
        settings: &[],
        input: "a Deflate64 member of empty dynamic blocks",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "DeflateBlock"),
            (PREFIX_CODES, "CanonicalCodeTable"),
        ],
        build: zip_deflate64_member_of_empty_dynamic_blocks,
    },
    Generator {
        format: "ZIP",
        settings: SCAN_SIZE_USED_UP,
        input: "a Deflate member of 1-bit literal codes, decoded past the scan size and discarded",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "CompressedMember"),
            (CODEC_INPUT, "InflatedBlock"),
        ],
        build: || discarded_zip_member(DEFLATE_METHOD, &one_bit_literal_stream()),
    },
    Generator {
        format: "ZIP",
        settings: SCAN_SIZE_USED_UP,
        input: "a Deflate member of the longest matches, decoded past the scan size and discarded",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "CompressedMember"),
            (CODEC_INPUT, "InflatedBlock"),
        ],
        build: || {
            discarded_zip_member(
                DEFLATE_METHOD,
                &longest_matches_stream(LongestMatch::Deflate),
            )
        },
    },
    Generator {
        format: "ZIP",
        settings: SCAN_SIZE_USED_UP,
        input: "a Deflate64 member of 1-bit literal codes, decoded past the scan size and discarded",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "DeflateBlock"),
            (PREFIX_CODES, "CanonicalCodeTable"),
        ],
        build: || discarded_zip_member(DEFLATE64_METHOD, &one_bit_literal_stream()),
    },
    Generator {
        format: "ZIP",
        settings: SCAN_SIZE_USED_UP,
        input: "a Deflate64 member of the longest matches, decoded past the scan size and discarded",
        event_sites: &[
            (ZIP_MEMBERS, "CompressedMember"),
            (CODEC_INPUT, "DeflateBlock"),
            (PREFIX_CODES, "CanonicalCodeTable"),
        ],
        build: || {
            discarded_zip_member(
                DEFLATE64_METHOD,
                &longest_matches_stream(LongestMatch::Deflate64),
            )
        },
    },
    Generator {
        format: "gzip",
        settings: &[],
        input: "many empty members",
        event_sites: EVERY_INFLATER_EVENT,
        build: gzip_of_many_empty_members,
    },
    Generator {
        format: "gzip",
        settings: &[],
        input: "a member of empty dynamic blocks",
        event_sites: EVERY_INFLATER_EVENT,
        build: gzip_of_empty_dynamic_blocks,
    },
    Generator {
        format: "PDF",
        settings: &[],
        input: "a FlateDecode stream of empty dynamic blocks",
        event_sites: EVERY_INFLATER_EVENT,
        build: pdf_stream_of_empty_dynamic_blocks,
    },
    Generator {
        format: "PDF",
        settings: &[],
        input: "many objects with no dictionary",
        event_sites: &[(PDF_DOCUMENT, "DocumentWalk")],
        build: || pdf_of_many_objects(|number| format!("{number} 0 obj\n1\nendobj\n")),
    },
    Generator {
        format: "PDF",
        settings: &[],
        input: "many objects with a one-byte stream after a dictionary of 40 names",
        event_sites: &[(PDF_DOCUMENT, "DocumentWalk")],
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
    Generator {
        format: "cabinet",
        settings: &[],
        input: "MSZIP empty fixed blocks",
        event_sites: &[(CODEC_INPUT, "DeflateBlock")],
        build: cabinet_of_mszip_empty_fixed_blocks,
    },
    Generator {
        format: "cabinet",
        settings: &[],
        input: "MSZIP empty dynamic blocks",
        event_sites: &[
            (CODEC_INPUT, "DeflateBlock"),
            (PREFIX_CODES, "CanonicalCodeTable"),
        ],
        build: cabinet_of_mszip_empty_dynamic_blocks,
    },
    Generator {
        format: "cabinet",
        settings: &[],
        input: "LZX one-byte verbatim blocks",
        event_sites: &[
            (CABINET_LZX, "LzxBlock"),
            (CABINET_LZX_CODES, "CodeLookupTable"),
        ],
        build: || cabinet_of_one_byte_lzx_blocks(LzxBlocks::Verbatim, LZX_VERBATIM_BLOCKS),
    },
    Generator {
        format: "cabinet",
        settings: &[],
        input: "LZX one-byte uncompressed blocks",
        event_sites: &[(CABINET_LZX, "LzxBlock")],
        build: || cabinet_of_one_byte_lzx_blocks(LzxBlocks::Uncompressed, LZX_UNCOMPRESSED_BLOCKS),
    },
    Generator {
        format: "RAR",
        settings: &[],
        input: "RAR 1.5 literals",
        event_sites: &[(RAR3_DECODER, "Rar15Step")],
        build: rar15_of_literals,
    },
    Generator {
        format: "RAR",
        settings: &[],
        input: "RAR 2.0 empty blocks, each with its tables",
        event_sites: &[(RAR20_TABLES, "RarBlock"), (RAR_CODES, "PrefixCache")],
        build: || rar20_of_empty_blocks(&rar20_compression::Block::Lz(Vec::new())),
    },
    Generator {
        format: "RAR",
        settings: &[],
        input: "RAR 2.0 empty four-channel audio blocks, each with its tables",
        event_sites: &[(RAR20_TABLES, "RarBlock"), (RAR_CODES, "PrefixCache")],
        build: || {
            rar20_of_empty_blocks(&rar20_compression::Block::Audio {
                channels: RAR20_AUDIO_CHANNELS,
                bytes: Vec::new(),
            })
        },
    },
    Generator {
        format: "RAR",
        settings: &[],
        input: "RAR 3.x empty blocks, each with its tables",
        event_sites: &[(RAR3_TABLES, "RarBlock"), (RAR_CODES, "PrefixCache")],
        build: rar3_of_empty_blocks_with_tables,
    },
    Generator {
        format: "RAR",
        settings: &[],
        input: "RAR5 empty blocks, each with its tables",
        event_sites: &[(RAR5_DECODER, "RarBlock"), (RAR_CODES, "PrefixCache")],
        build: rar5_of_empty_blocks_with_tables,
    },
    Generator {
        format: "bzip2",
        settings: &[],
        input: "one-byte blocks",
        event_sites: &[
            (BZIP2_STREAM, "Bzip2Block"),
            (PREFIX_CODES, "CanonicalCodeTable"),
        ],
        build: || {
            let contents: Vec<u8> = (0..BZIP2_BLOCKS)
                .map(|at| b'A' + u8::try_from(at % 26).unwrap())
                .collect();
            bzip2_file_in_blocks_of(&contents, 1)
        },
    },
    Generator {
        format: "xz",
        settings: &[],
        input: "empty blocks",
        event_sites: &[(CODEC_INPUT, "XzBlock")],
        build: || {
            let blocks: Vec<_> = (0..XZ_BLOCKS)
                .map(|_| stored_block(&[], Check::None))
                .collect();
            xz_stream(&blocks, Check::None)
        },
    },
    Generator {
        format: "xz",
        settings: &[],
        input: "one-byte LZMA2 chunks, each resetting its model",
        event_sites: &[(CODEC_INPUT, "XzBlock"), (CODEC_INPUT, "Lzma2Chunk")],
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
    Generator {
        format: "7z",
        settings: &[],
        input: "one-byte LZMA2 folders",
        event_sites: &[
            (CODEC_INPUT, "Lzma2Decoder"),
            (CODEC_INPUT, "Lzma2Chunk"),
            (SCAN_CORE, "ContentOutput"),
        ],
        build: || seven_zip_of_one_byte_folders(Method::Lzma2),
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "one-byte LZMA folders of the most literal coders",
        event_sites: &[(CODEC_INPUT, "LzmaModel"), (SCAN_CORE, "ContentOutput")],
        build: || seven_zip_of_one_byte_folders(Method::LzmaOfTheMostLiteralCoders),
    },
    Generator {
        format: "xz",
        settings: &[],
        input: "LZMA2 literals of random bytes",
        event_sites: &[],
        build: || xz_of_lzma2_symbols(LZMA_SCANNED_BYTES, random_literal),
    },
    Generator {
        format: "xz",
        settings: &[],
        input: "LZMA2 one-byte repeats",
        event_sites: &[],
        build: || xz_of_lzma2_symbols(LZMA_SCANNED_BYTES, one_byte_repeat),
    },
    Generator {
        format: "xz",
        settings: &[],
        input: "LZMA2 literals each after a one-byte repeat",
        event_sites: &[],
        build: || xz_of_lzma2_symbols(LZMA_SCANNED_BYTES, literal_after_a_repeat),
    },
    Generator {
        format: "xz",
        settings: &[],
        input: "LZMA2 two-byte matches at far distances",
        event_sites: &[],
        build: || xz_of_lzma2_symbols(LZMA_SCANNED_BYTES, far_two_byte_match),
    },
    Generator {
        format: "xz",
        settings: &[],
        input: "LZMA2 longest repeats",
        event_sites: &[],
        build: || xz_of_lzma2_symbols(LZMA_SCANNED_BYTES, longest_repeat),
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_USED_UP,
        input: "LZMA2 one-byte repeats, decoded past the scan size and discarded",
        event_sites: &[],
        build: || seven_zip_of_a_skipped_lzma2_member(LZMA_DISCARDED_BYTES, one_byte_repeat),
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_BEYOND_THE_ARCHIVE,
        input: "LZMA2 literals of random bytes, decoded past the scan size and discarded",
        event_sites: &[],
        build: || seven_zip_of_a_skipped_lzma2_member(RANDOM_DISCARDED_BYTES, random_literal),
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_USED_UP,
        input: "LZMA2 longest repeats, decoded past the scan size and discarded",
        event_sites: &[],
        build: || seven_zip_of_a_skipped_lzma2_member(LZMA_DISCARDED_BYTES, longest_repeat),
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "one-byte PPMd folders",
        event_sites: &[(CODEC_INPUT, "PpmdModel"), (SCAN_CORE, "ContentOutput")],
        build: || {
            seven_zip_of_one_byte_folders(Method::Ppmd {
                memory: PPMD_MEMORY,
            })
        },
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "a PPMd folder of random bytes",
        event_sites: &[],
        build: || {
            seven_zip_of_one_folder(
                Method::Ppmd {
                    memory: PPMD_MEMORY,
                },
                &lcg(PPMD_SCANNED_BYTES, 1),
            )
        },
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "a PPMd folder of random bytes in the least model memory",
        event_sites: &[],
        build: || {
            seven_zip_of_one_folder(
                Method::Ppmd {
                    memory: LEAST_PPMD_MEMORY,
                },
                &lcg(PPMD_SCANNED_BYTES, 2),
            )
        },
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "a PPMd folder of one repeated byte",
        event_sites: &[],
        build: || {
            seven_zip_of_one_folder(
                Method::Ppmd {
                    memory: PPMD_MEMORY,
                },
                &vec![b'A'; LZMA_SCANNED_BYTES],
            )
        },
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_USED_UP,
        input: "a PPMd folder of random bytes, decoded past the scan size and discarded",
        event_sites: &[],
        build: || {
            seven_zip_of_a_skipped_member(
                SevenZipFolder::of(Method::Ppmd {
                    memory: PPMD_MEMORY,
                }),
                &lcg(PPMD_DISCARDED_BYTES, 3),
            )
        },
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_USED_UP,
        input: "a PPMd folder of one repeated byte, decoded past the scan size and discarded",
        event_sites: &[],
        build: || {
            seven_zip_of_a_skipped_member(
                SevenZipFolder::of(Method::Ppmd {
                    memory: PPMD_MEMORY,
                }),
                &vec![b'A'; LZMA_DISCARDED_BYTES],
            )
        },
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "a BCJ2 folder of call opcodes",
        event_sites: &[],
        build: || {
            seven_zip_of_one_folder_with(
                SevenZipFolder::with_branches(Method::Lzma2, Branches::X86InFourStreams),
                &vec![X86_CALL; LZMA_SCANNED_BYTES],
            )
        },
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_USED_UP,
        input: "a BCJ2 folder of call opcodes, decoded past the scan size and discarded",
        event_sites: &[],
        build: || {
            seven_zip_of_a_skipped_member(
                SevenZipFolder::with_branches(Method::Lzma2, Branches::X86InFourStreams),
                &vec![X86_CALL; LZMA_DISCARDED_BYTES],
            )
        },
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_BEYOND_THE_ARCHIVE,
        input: "a BCJ2 folder of stored call opcodes, decoded past the scan size and discarded",
        event_sites: &[],
        build: || {
            seven_zip_of_a_skipped_member(
                SevenZipFolder::with_branches(Method::Copy, Branches::X86InFourStreams),
                &vec![X86_CALL; STORED_DISCARDED_BYTES],
            )
        },
    },
    Generator {
        format: "7z",
        settings: SCAN_SIZE_USED_UP,
        input: "an x86-filtered LZMA2 folder of call opcodes, decoded past the scan size and discarded",
        event_sites: &[],
        build: || {
            seven_zip_of_a_skipped_member(
                SevenZipFolder::with_branches(Method::Lzma2, Branches::X86),
                &vec![X86_CALL; LZMA_DISCARDED_BYTES],
            )
        },
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "a header of many empty files",
        event_sites: &[],
        build: || seven_zip_of_empty_files(SEVEN_ZIP_EMPTY_FILES),
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "a header of one file with a long name",
        event_sites: &[],
        build: || {
            let name = "n".repeat(SEVEN_ZIP_LONG_NAME_CHARACTERS);
            seven_zip_archive(&Archive::new(
                &[SevenZipFolder::of(Method::Copy)],
                vec![SevenZipEntry::file(&name, b"A", 0)],
            ))
            .unwrap()
            .bytes
        },
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "an encoded header of many empty files",
        event_sites: &[],
        build: || seven_zip_of_empty_files_under_an_encoded_header(SEVEN_ZIP_EMPTY_FILES),
    },
    Generator {
        format: "7z",
        settings: &[],
        input: "one folder of many one-byte files",
        event_sites: &[(SCAN_CORE, "ContentOutput")],
        build: || seven_zip_of_one_byte_files_in_one_folder(SEVEN_ZIP_FILES_IN_A_FOLDER),
    },
    Generator {
        format: "Flash",
        settings: &[],
        input: "LZMA one-byte repeats",
        event_sites: &[],
        build: || flash_of_lzma_symbols(one_byte_repeat),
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

#[derive(Clone, Copy)]
enum LongestMatch {
    Deflate,
    Deflate64,
}

struct DeflatedContent {
    stream: Vec<u8>,
    contents: Vec<u8>,
}

fn one_bit_literal_stream() -> DeflatedContent {
    let mut literal_lengths = vec![0u8; 257];
    literal_lengths[usize::from(b'A')] = 1;
    literal_lengths[256] = 1;
    let mut code_length_lengths = [0u8; 19];
    code_length_lengths[..16].fill(4);
    let codes = canonical(&literal_lengths);
    let mut writer = BitWriter::raw();
    dynamic_header(
        &mut writer,
        true,
        &literal_lengths,
        &[1],
        &code_length_lengths,
        HeaderLengths::EachCoded,
    );
    for _ in 0..DISCARDED_LITERALS {
        writer.code(codes[usize::from(b'A')]);
    }
    writer.code(codes[256]);
    DeflatedContent {
        stream: writer.bytes,
        contents: vec![b'A'; DISCARDED_LITERALS],
    }
}

fn longest_matches_stream(kind: LongestMatch) -> DeflatedContent {
    let codes = fixed_literal_codes();
    let longest = match kind {
        LongestMatch::Deflate => LONGEST_DEFLATE_MATCH,
        LongestMatch::Deflate64 => LONGEST_DEFLATE64_MATCH,
    };
    let mut writer = BitWriter::raw();
    writer.put(1, 1);
    writer.put(1, 2);
    writer.code(codes[usize::from(b'A')]);
    let mut contents = vec![b'A'];
    while contents.len() + longest <= DISCARDED_MATCHED_BYTES {
        writer.code(codes[LONGEST_MATCH_SYMBOL]);
        if let LongestMatch::Deflate64 = kind {
            writer.put(DEFLATE64_LONGEST_MATCH_EXTRA, 16);
        }
        writer.put(0, 5);
        contents.resize(contents.len() + longest, b'A');
    }
    writer.code(codes[256]);
    DeflatedContent {
        stream: writer.bytes,
        contents,
    }
}

fn discarded_zip_member(method: u16, deflated: &DeflatedContent) -> Vec<u8> {
    zip_archive(&[Member::coded(
        "discarded",
        method,
        0,
        &deflated.stream,
        &deflated.contents,
    )])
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

fn seven_zip_of_one_byte_folders(method: Method) -> Vec<u8> {
    let folders = vec![SevenZipFolder::of(method); SEVEN_ZIP_FOLDERS];
    let entries = (0..SEVEN_ZIP_FOLDERS)
        .map(|folder| SevenZipEntry::file(&format!("{folder:04}"), b"A", folder))
        .collect();
    seven_zip_archive(&Archive::new(&folders, entries))
        .unwrap()
        .bytes
}

fn rar15_of_literals() -> Vec<u8> {
    let contents: Vec<u8> = (0..RAR15_LITERALS)
        .map(|at| u8::try_from(at.wrapping_mul(2_654_435_761) >> 13 & 0xff).unwrap())
        .collect();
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

fn scattered_byte(at: usize) -> u8 {
    u8::try_from(at.wrapping_mul(2_654_435_761) >> 13 & 0xff).unwrap()
}

fn random_literal(symbols: &mut LzmaSymbols, at: usize) {
    symbols.literal(scattered_byte(at));
}

fn one_byte_repeat(symbols: &mut LzmaSymbols, _: usize) {
    symbols.copied_short_rep();
}

fn literal_after_a_repeat(symbols: &mut LzmaSymbols, at: usize) {
    if symbols.after_a_match() {
        symbols.literal(scattered_byte(at));
    } else {
        symbols.copied_short_rep();
    }
}

fn far_two_byte_match(symbols: &mut LzmaSymbols, at: usize) {
    let held = symbols.decoded().len();
    let distance = at.wrapping_mul(2_654_435_761) % held;
    symbols.copied_match(distance, 2);
}

fn longest_repeat(symbols: &mut LzmaSymbols, _: usize) {
    symbols.copied_repeat(0, LONGEST_LZMA_MATCH);
}

fn lzma2_symbols(output_bytes: usize, next: fn(&mut LzmaSymbols, usize)) -> (Vec<u8>, Vec<u8>) {
    let mut chunks = Lzma2Chunks::new();
    chunks.stored(b"AB");
    let mut at = 0;
    while chunks.symbols.decoded().len() < output_bytes {
        next(&mut chunks.symbols, at);
        at += 1;
        if chunks.symbols.packed_so_far() >= LZMA2_PACKED_IN_A_CHUNK
            || chunks.unpacked_in_the_chunk() >= LZMA2_UNPACKED_IN_A_CHUNK
        {
            chunks.end_the_chunk();
        }
    }
    chunks.finish()
}

fn xz_of_lzma2_symbols(output_bytes: usize, next: fn(&mut LzmaSymbols, usize)) -> Vec<u8> {
    let (stream, contents) = lzma2_symbols(output_bytes, next);
    let block = lzma2_block(stream, &contents, Check::None, XZ_DICTIONARY_PROPERTY, &[]);
    xz_stream(&[block], Check::None)
}

fn skipped_then_kept(contents: &[u8]) -> Vec<SevenZipEntry> {
    let (skipped, kept) = contents.split_at(contents.len() - 1);
    vec![
        SevenZipEntry::file("skipped", skipped, 0),
        SevenZipEntry::file("kept", kept, 0),
    ]
}

fn seven_zip_of_a_skipped_lzma2_member(
    output_bytes: usize,
    next: fn(&mut LzmaSymbols, usize),
) -> Vec<u8> {
    let (stream, contents) = lzma2_symbols(output_bytes, next);
    seven_zip_archive(
        &Archive::new(
            &[SevenZipFolder::of(Method::Lzma2)],
            skipped_then_kept(&contents),
        )
        .with_main_stream(0, stream),
    )
    .unwrap()
    .bytes
}

fn seven_zip_of_a_skipped_member(folder: SevenZipFolder, contents: &[u8]) -> Vec<u8> {
    seven_zip_archive(&Archive::new(&[folder], skipped_then_kept(contents)))
        .unwrap()
        .bytes
}

fn seven_zip_of_one_folder_with(folder: SevenZipFolder, contents: &[u8]) -> Vec<u8> {
    seven_zip_archive(&Archive::new(
        &[folder],
        vec![SevenZipEntry::file("content", contents, 0)],
    ))
    .unwrap()
    .bytes
}

fn seven_zip_of_one_folder(method: Method, contents: &[u8]) -> Vec<u8> {
    seven_zip_of_one_folder_with(SevenZipFolder::of(method), contents)
}

fn flash_of_lzma_symbols(next: fn(&mut LzmaSymbols, usize)) -> Vec<u8> {
    let mut symbols = LzmaSymbols::new();
    symbols.literals(b"AB");
    let mut at = 0;
    while symbols.decoded().len() < LZMA_SCANNED_BYTES {
        next(&mut symbols, at);
        at += 1;
    }
    let declared = u32::try_from(FLASH_HEADER_BYTES + symbols.decoded().len()).unwrap();
    let properties = symbols.properties();
    let stream = symbols.finish();
    let mut file = b"ZWS\x0a".to_vec();
    file.extend_from_slice(&declared.to_le_bytes());
    file.extend_from_slice(&u32::try_from(stream.len()).unwrap().to_le_bytes());
    file.push(properties);
    file.extend_from_slice(&FLASH_LZMA_DICTIONARY.to_le_bytes());
    file.extend_from_slice(&stream);
    file
}

fn empty_files(count: usize) -> Archive {
    let entries = (0..count)
        .map(|file| SevenZipEntry::empty_file(&format!("{file:05}")))
        .chain([SevenZipEntry::file("last", b"A", 0)])
        .collect();
    Archive::new(&[SevenZipFolder::of(Method::Copy)], entries)
}

fn seven_zip_of_empty_files(count: usize) -> Vec<u8> {
    seven_zip_archive(&empty_files(count)).unwrap().bytes
}

fn seven_zip_of_empty_files_under_an_encoded_header(count: usize) -> Vec<u8> {
    seven_zip_archive(&empty_files(count).with_an_encoded_header(Method::Lzma2))
        .unwrap()
        .bytes
}

fn seven_zip_of_one_byte_files_in_one_folder(count: usize) -> Vec<u8> {
    let entries = (0..count)
        .map(|file| SevenZipEntry::file(&format!("{file:05}"), &[scattered_byte(file)], 0))
        .collect();
    seven_zip_archive(&Archive::new(&[SevenZipFolder::of(Method::Lzma2)], entries))
        .unwrap()
        .bytes
}
