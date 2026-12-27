#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/coded_streams.rs"]
#[allow(dead_code)]
mod coded_streams;
#[path = "../../../acceptance/src/hangul_document.rs"]
#[allow(dead_code)]
mod hangul_document;
#[path = "../../../acceptance/src/install_shield.rs"]
#[allow(dead_code)]
mod install_shield;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
mod prefix_code_lengths;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/seven_zip_archive.rs"]
#[allow(dead_code)]
mod seven_zip_archive;
#[path = "../../../acceptance/src/zip_archive.rs"]
#[allow(dead_code)]
mod zip_archive;

use std::io::Write as _;

use debar_formats::{
    BZIP2_FILES, FLASH_FILES, FormatModule, GZIP_FILES, INSTALL_SHIELD_PACKAGES,
    NULLSOFT_INSTALLERS, OLE2_DOCUMENTS, PDF_DOCUMENTS, SEVEN_ZIP_ARCHIVES, ZIP_ARCHIVES,
};
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use ole2_document::{Node, ole2_document};
use scans_by_one_module::objects_found_in_compressed_streams_by;
use zip_archive::{Member, zip_archive};

const WINDOW: usize = 32 * 1024;
const LONGEST_COPY: usize = 258;
const EVERY_KIND_OF_LEVEL: &[u32] = &[0, 1, 6, 9];
const USUAL_LEVEL: &[u32] = &[6];
const GZIP_TRAILER_BYTES: usize = 8;
const ZLIB_CHECKSUM_BYTES: usize = 4;
const BZIP2_METHOD: u16 = 12;
const DEFLATE64_METHOD: u16 = 9;
const BYTES_BEFORE_A_FLASH_BODY: usize = 8;

const HEADER_BLOCK_OF_AN_INSTALLER: &[u8] = b"the header block, the header block, the header block";

struct Carrier {
    name: &'static str,
    module: &'static dyn FormatModule,
    levels: &'static [u32],
    packed: fn(&[u8], Compression) -> Vec<u8>,
    scanned_as: fn(&[u8]) -> Vec<u8>,
}

fn raw(contents: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), level);
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn zlib(contents: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), level);
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn gzip(contents: &[u8], level: Compression) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), level);
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn without_the_last(bytes: usize, mut stream: Vec<u8>) -> Vec<u8> {
    stream.truncate(stream.len() - bytes);
    stream
}

fn zip_of(method: u16, data: &[u8], contents: &[u8]) -> Vec<u8> {
    zip_archive(&[Member::coded("a", method, 0, data, contents)])
}

fn behind_its_size(contents: &[u8], stream: &[u8]) -> Vec<u8> {
    let size = u32::try_from(contents.len()).unwrap().to_le_bytes();
    ole2_document(&[Node::stream("Packed", &[&size, stream].concat())])
}

fn pdf_with_a_stream_of(flate: &[u8]) -> Vec<u8> {
    let object = format!(
        "%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
        flate.len()
    );
    [
        object.as_bytes(),
        flate,
        b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n",
    ]
    .concat()
}

fn header_of_an_unpacked_flash_file(body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + BYTES_BEFORE_A_FLASH_BODY).unwrap();
    [&b"FWS\x0a"[..], &length.to_le_bytes()].concat()
}

fn flash(body: &[u8], stream: &[u8]) -> Vec<u8> {
    let mut file = header_of_an_unpacked_flash_file(body);
    file[0] = b'C';
    [file, stream.to_vec()].concat()
}

const WHOLE_STREAMS: [Carrier; 13] = [
    Carrier {
        name: "a deflated member of a ZIP archive",
        module: &ZIP_ARCHIVES,
        levels: EVERY_KIND_OF_LEVEL,
        packed: |contents, level| zip_of(8, &raw(contents, level), contents),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a deflate64 member of a ZIP archive",
        module: &ZIP_ARCHIVES,
        levels: USUAL_LEVEL,
        packed: |contents, _| {
            zip_of(
                DEFLATE64_METHOD,
                &coded_streams::deflate64_fixed(contents),
                contents,
            )
        },
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a bzip2 member of a ZIP archive",
        module: &ZIP_ARCHIVES,
        levels: USUAL_LEVEL,
        packed: |contents, _| zip_of(BZIP2_METHOD, &bzip2_files::bzip2_file(contents), contents),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a gzip file",
        module: &GZIP_FILES,
        levels: EVERY_KIND_OF_LEVEL,
        packed: gzip,
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a bzip2 file",
        module: &BZIP2_FILES,
        levels: USUAL_LEVEL,
        packed: |contents, _| bzip2_files::bzip2_file(contents),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a stream of an OLE2 document behind its size",
        module: &OLE2_DOCUMENTS,
        levels: USUAL_LEVEL,
        packed: |contents, level| behind_its_size(contents, &zlib(contents, level)),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a stream of a PDF document",
        module: &PDF_DOCUMENTS,
        levels: EVERY_KIND_OF_LEVEL,
        packed: |contents, level| pdf_with_a_stream_of(&zlib(contents, level)),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a Flash file",
        module: &FLASH_FILES,
        levels: USUAL_LEVEL,
        packed: |contents, level| flash(contents, &zlib(contents, level)),
        scanned_as: |contents| {
            [
                header_of_an_unpacked_flash_file(contents),
                contents.to_vec(),
            ]
            .concat()
        },
    },
    Carrier {
        name: "an encoded file of an InstallShield installer",
        module: &INSTALL_SHIELD_PACKAGES,
        levels: USUAL_LEVEL,
        packed: |contents, level| {
            install_shield::encoded_package(&[install_shield::EncodedFile::of_the_stream(
                "a.bin",
                zlib(contents, level),
            )])
        },
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a deflated file of an NSIS installer",
        module: &NULLSOFT_INSTALLERS,
        levels: USUAL_LEVEL,
        packed: |contents, _| nsis(contents, nullsoft_installers::Method::Deflate),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a bzip2 file of an NSIS installer",
        module: &NULLSOFT_INSTALLERS,
        levels: USUAL_LEVEL,
        packed: |contents, _| nsis(contents, nullsoft_installers::Method::Bzip2),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "an LZMA file of a 7z archive",
        module: &SEVEN_ZIP_ARCHIVES,
        levels: USUAL_LEVEL,
        packed: |contents, _| seven_zip(contents, seven_zip_archive::Method::Lzma),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "an LZMA2 file of a 7z archive",
        module: &SEVEN_ZIP_ARCHIVES,
        levels: USUAL_LEVEL,
        packed: |contents, _| seven_zip(contents, seven_zip_archive::Method::Lzma2),
        scanned_as: <[u8]>::to_vec,
    },
];

const STREAMS_LACKING_ONLY_THEIR_CHECKSUM: [Carrier; 3] = [
    Carrier {
        name: "a gzip file",
        module: &GZIP_FILES,
        levels: EVERY_KIND_OF_LEVEL,
        packed: |contents, level| without_the_last(GZIP_TRAILER_BYTES, gzip(contents, level)),
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a stream of an OLE2 document behind its size",
        module: &OLE2_DOCUMENTS,
        levels: USUAL_LEVEL,
        packed: |contents, level| {
            let stream = without_the_last(ZLIB_CHECKSUM_BYTES, zlib(contents, level));
            behind_its_size(contents, &stream)
        },
        scanned_as: <[u8]>::to_vec,
    },
    Carrier {
        name: "a stream of a PDF document",
        module: &PDF_DOCUMENTS,
        levels: EVERY_KIND_OF_LEVEL,
        packed: |contents, level| {
            pdf_with_a_stream_of(&without_the_last(
                ZLIB_CHECKSUM_BYTES,
                zlib(contents, level),
            ))
        },
        scanned_as: <[u8]>::to_vec,
    },
];

fn nsis(contents: &[u8], method: nullsoft_installers::Method) -> Vec<u8> {
    nullsoft_installers::installer(&[HEADER_BLOCK_OF_AN_INSTALLER, contents], method).unwrap()
}

fn seven_zip(contents: &[u8], method: seven_zip_archive::Method) -> Vec<u8> {
    use seven_zip_archive::{Archive, Entry, Folder, seven_zip_archive};
    let entries = vec![Entry::file("a", contents, 0)];
    seven_zip_archive(&Archive::new(&[Folder::of(method)], entries))
        .unwrap()
        .bytes
}

fn blanks(length: usize) -> Vec<u8> {
    vec![b' '; length]
}

fn rows(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|row| format!("{},name,0,0,0\r\n", row % 10).into_bytes())
        .take(length)
        .collect()
}

fn noise(length: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state.to_le_bytes()[1]
    })
    .take(length)
    .collect()
}

fn contents_ending_around_a_window() -> Vec<Vec<u8>> {
    let past_the_last_copy = LONGEST_COPY + 1;
    let ends = [
        WINDOW - 1,
        WINDOW,
        WINDOW + 1,
        WINDOW + 2,
        WINDOW + 100,
        WINDOW + LONGEST_COPY,
        WINDOW + past_the_last_copy,
        3 * WINDOW + 18,
        8193,
        LONGEST_COPY,
        past_the_last_copy,
    ];
    ends.into_iter()
        .flat_map(|length| [blanks(length), rows(length)])
        .chain([noise(WINDOW), noise(WINDOW + 1)])
        .collect()
}

struct Lost {
    streams: usize,
    each: Vec<String>,
}

fn lost(carriers: &[Carrier]) -> Lost {
    let mut each = Vec::new();
    let mut streams = 0;
    for carrier in carriers {
        for contents in contents_ending_around_a_window() {
            for level in carrier.levels {
                let file = (carrier.packed)(&contents, Compression::new(*level));
                let objects = objects_found_in_compressed_streams_by(carrier.module, &file);
                streams += 1;
                if !objects.contains(&(carrier.scanned_as)(&contents)) {
                    let scanned: Vec<usize> = objects.iter().map(Vec::len).collect();
                    each.push(format!(
                        "{}, level {level}, {} bytes starting {:?}, scanned as {scanned:?} bytes",
                        carrier.name,
                        contents.len(),
                        contents.first()
                    ));
                }
            }
        }
    }
    Lost { streams, each }
}

fn assert_none_lost(carriers: &[Carrier]) {
    let Lost { streams, each } = lost(carriers);
    assert!(
        each.is_empty(),
        "{} of {streams} lost:\n{}",
        each.len(),
        each.join("\n")
    );
}

#[test]
fn a_whole_stream_is_scanned_to_its_last_byte_wherever_it_ends() {
    assert_none_lost(&WHOLE_STREAMS);
}

#[test]
fn a_stream_lacking_only_its_checksum_is_scanned_to_its_last_byte_wherever_it_ends() {
    assert_none_lost(&STREAMS_LACKING_ONLY_THEIR_CHECKSUM);
}
