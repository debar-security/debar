#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;
#[path = "builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;

#[path = "builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;
#[path = "builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;

#[path = "builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
mod distribution;
#[path = "builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;
#[path = "builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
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
#[path = "builders/rar_of_each_version.rs"]
#[allow(dead_code)]
mod rar_of_each_version;

use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, TRAILER_BYTES, adc_run, apple_disk_image,
};
use acceptance::bzip2_files::bzip2_file;
use acceptance::cabinet::{Compression, File, Folder as CabinetFolder, cabinet_listing};
use acceptance::hangul_document::{
    BYTES_BEFORE_THE_CIPHERED, COMPRESSED, document_information, header, raw_deflate,
};
use acceptance::hangul3_document::{
    HEADERS_END_AT, Hangul3Document, OLE2_BLOCK, SIGNATURE as HANGUL_3_SIGNATURE, block, body,
    drawing, paragraph, picture,
};
use acceptance::help_file::{CONTENT, HelpFile};
use acceptance::lzx_compression::LzxBlocks;
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::onenote_file::{section_on_disk, section_saved_online};
use acceptance::quantum_compression::QuantumMatches;
use acceptance::seven_zip_archive::{
    Archive as SevenZipArchive, Entry, Folder, Method, crc32, seven_zip_archive,
};
use acceptance::szdd_file::{self, NO_LETTER, literals, szdd_file};
use acceptance::tar_archive;
use acceptance::tnef_file::{
    BODY, EMBEDDED_MESSAGE, OBJECT_VALUE, SIGNATURE, TEXT_VALUE, attachment_properties, data,
    message_properties, message_text, packed_rich_text, property, property_list,
    rich_text_property, title, tnef_file, version,
};
use acceptance::xar_archive::{
    Members, Method as XarMethod, archive_around, table_of_contents, zlib as zlib_stream,
};
use acceptance::xml_document::{Language, base64_lines, file_types, stored_deflate};
use acceptance::xz_files::{Check, compressed_xz_file};
use acceptance::zip_archive::{Member as ZipMember, zip_archive};
use acceptance::{compile, lowercase_hex, scratch_directory, write_file};
use autoit_script::{
    BEFORE_THE_SCRIPT, EQUALS, Member, PLAIN_SCRIPT, TOKENISED_SCRIPT, Version, autoit_archive,
    quoted, script, variable,
};
use cpio_archive::{Variant, cpio_archive};
use debar::{EffectiveSettings, FileResult, GivenSettings, Image, Scanner};
use distribution::distributed;
use iso_9660_image::{Contents, FIRST_DESCRIPTOR_AT, iso_9660_image};
use lha_archive::Entry as LhaEntry;
use rar_archive::Format;
use rar_of_each_version::PackedBy;
use rar14_archive::{Archive14, Entry14};
use udf_image::{DELETED, UdfFile, UdfNode, Volume, udf_image};

const MARKERS: [&[u8]; 5] = [
    b"FIRSTMARK",
    b"SECONDMARK",
    b"THIRDMARK",
    b"FOURTHMARK",
    b"FIFTHMARK",
];
const FILE_TYPES: &str = "\
0:0:d0cf11e0a1b11ae1:OLE2:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:45474741:EGG:CL_TYPE_ANY:CL_TYPE_EGG
0:0:414c5a01:ALZ:CL_TYPE_ANY:CL_TYPE_ALZ
0:0:e4525c7b8cd8a74daeb15378d02996d3:OneNote:CL_TYPE_ANY:CL_TYPE_ONENOTE
0:0:49545346:MS CHM:CL_TYPE_ANY:CL_TYPE_MSCHM
1:*:014344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
1:0,32768:004245413031:UDF:CL_TYPE_ANY:CL_TYPE_UDF
0:0:78617221:XAR:CL_TYPE_ANY:CL_TYPE_XAR
0:0:425a68:BZip2:CL_TYPE_ANY:CL_TYPE_BZ
0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ
0:0:535a4444:compress.exed:CL_TYPE_ANY:CL_TYPE_MSSZDD
1:*:a3484bbe986c4aa9994c530a86d6487d41553321454130(35|36):AutoIt:CL_TYPE_ANY:CL_TYPE_AUTOIT
0:2:2d6c68:LHA:CL_TYPE_ANY:CL_TYPE_LHA_LZH
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
0:0:52617221:RAR:CL_TYPE_ANY:CL_TYPE_RAR
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
0:257:7573746172:TAR-POSIX:CL_TYPE_ANY:CL_TYPE_POSIX_TAR
0:0:c771:CPIO-OLD-LE:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
0:0:71c7:CPIO-OLD-BE:CL_TYPE_ANY:CL_TYPE_CPIO_OLD
0:0:303730373037:CPIO-ODC:CL_TYPE_ANY:CL_TYPE_CPIO_ODC
0:0:303730373031:CPIO-NEWC:CL_TYPE_ANY:CL_TYPE_CPIO_NEWC
0:0:303730373032:CPIO-CRC:CL_TYPE_ANY:CL_TYPE_CPIO_CRC
1:EOF-512:6b6f6c79:DMG:CL_TYPE_ANY:CL_TYPE_DMG
0:0:789f3e22:TNEF:CL_TYPE_ANY:CL_TYPE_TNEF
0:0:48575020446f63756d656e742046696c652056332e3030201a0102030405:HWP3:CL_TYPE_ANY:CL_TYPE_HWP3
0:0:60ea:ARJ:CL_TYPE_ANY:CL_TYPE_ARJ
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
";
const HELP_FILE_MAGIC_BYTES: usize = 4;
const HELP_FILE_CHUNK_BYTES: usize = 512;
const SZDD_MARK_BYTES: usize = 8;
const BYTES_OF_EIGHT_LITERALS: usize = 9;
const ONE_FLAG_BYTE_IN: usize = 8;
const AUTOIT_MARK_BYTES: usize = 24;
const SEVEN_ZIP_MAGIC_BYTES: usize = 6;
const SEVEN_ZIP_START_HEADER_BYTES: usize = 32;
const DMG_MAGIC_BYTES: usize = 4;
const OLE2_MAGIC_BYTES: usize = 8;
const XAR_MAGIC_BYTES: usize = 4;
const LZMA_HEADER_BYTES: usize = 13;
const EMBEDDED_FILE_BYTES: usize = 100;
const ZIP_MAGIC_BYTES: usize = 4;
const SECTION_MARK_BYTES: usize = 16;
const DISK_IMAGE_MARK_BYTES: usize = 6;
const BYTES_CHANGED_BESIDE_WHAT_IS_STORED: usize = 8;
const UDF_SECTOR_BYTES: usize = 512;
const LARGE_STREAM_BYTES: usize = 5_000;
const EGG_MAGIC_BYTES: usize = 4;
const ALZ_MAGIC_BYTES: usize = 4;
const LHA_MARK: Range<usize> = 2..7;
const KEY_SEED: u32 = 0x1234_567d;
const ARJ_MARK_BYTES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkersLie {
    AtTheStartOfAPart,
    AnywhereInAnObject,
}

struct Planted {
    name: String,
    markers: usize,
    file: Vec<u8>,
    structure: Vec<Range<usize>>,
    fields_at_every_value: Vec<Range<usize>>,
    where_bytes_come_and_go: Vec<Range<usize>>,
    resealed: fn(&mut [u8]),
}

fn text_starting_with(marker: &[u8], length: usize) -> Vec<u8> {
    let mut text = marker.to_vec();
    let mut line = 0u32;
    while text.len() < length {
        text.extend_from_slice(format!(" line {line} of a part").as_bytes());
        line += 1;
    }
    text.truncate(length);
    text
}

fn numbers_after(marker: &[u8], length: usize) -> Vec<u8> {
    let mut number = 1u32;
    let mut numbers = marker.to_vec();
    while numbers.len() < length {
        number = number.wrapping_mul(0x9e37_79b1).rotate_left(7);
        numbers.extend_from_slice(format!("{number} ").as_bytes());
    }
    numbers
}

fn compressed_stream(text: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(
        u32::try_from(text.len()).unwrap().to_le_bytes().to_vec(),
        flate2::Compression::default(),
    );
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn planted_ole2_document() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let file = ole2_document(&[
        Node::stream("One", &text_starting_with(first, 200)),
        Node::storage(
            "Inner",
            vec![
                Node::stream("Two", &text_starting_with(second, LARGE_STREAM_BYTES)),
                Node::stream("Three", &text_starting_with(third, 700)),
            ],
        ),
        Node::stream("Four", &text_starting_with(fourth, LARGE_STREAM_BYTES)),
        Node::stream(
            "Compressed",
            &compressed_stream(&text_starting_with(fifth, LARGE_STREAM_BYTES)),
        ),
    ]);
    let first_stream_at = file
        .windows(first.len())
        .position(|window| window == first)
        .unwrap();
    Planted {
        name: "ole2".to_owned(),
        markers: MARKERS.len(),
        file,
        structure: std::iter::once(OLE2_MAGIC_BYTES..first_stream_at).collect(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_7z_archive() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let written = seven_zip_archive(&SevenZipArchive::new(
        &[
            Folder::of(Method::Lzma2),
            Folder::of(Method::Copy),
            Folder::of(Method::Lzma),
        ],
        vec![
            Entry::file("one", &text_starting_with(first, 200), 0),
            Entry::file("two", &text_starting_with(second, 900), 0),
            Entry::file("three", &text_starting_with(third, 70), 1),
            Entry::file("four", &text_starting_with(fourth, 300), 1),
            Entry::file("five", &text_starting_with(fifth, 400), 2),
        ],
    ))
    .unwrap();
    Planted {
        name: "7z".to_owned(),
        markers: MARKERS.len(),
        structure: vec![
            SEVEN_ZIP_MAGIC_BYTES..SEVEN_ZIP_START_HEADER_BYTES,
            written.header,
        ],
        file: written.bytes,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: a_7z_archives_header_resealed,
    }
}

fn a_7z_archives_header_resealed(file: &mut [u8]) {
    let field = |file: &[u8], at: usize| {
        usize::try_from(u64::from_le_bytes(file[at..at + 8].try_into().unwrap())).ok()
    };
    let header = field(file, 12)
        .and_then(|offset| offset.checked_add(SEVEN_ZIP_START_HEADER_BYTES))
        .zip(field(file, 20))
        .and_then(|(start, length)| Some(start..start.checked_add(length)?));
    if let Some(header) = header.and_then(|header| file.get(header)) {
        let check = crc32(header).to_le_bytes();
        file[28..32].copy_from_slice(&check);
    }
    let check = crc32(&file[12..32]).to_le_bytes();
    file[8..12].copy_from_slice(&check);
}

fn planted_autoit_script(version: Version) -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let packed =
        |kind, marker, length| Member::packed(version, kind, &text_starting_with(marker, length));
    let script = match version {
        Version::Ea05 => packed(PLAIN_SCRIPT, third, 600),
        Version::Ea06 => Member::packed(
            version,
            TOKENISED_SCRIPT,
            &script(&[vec![
                variable("LINE"),
                EQUALS,
                quoted(&String::from_utf8(text_starting_with(third, 300)).unwrap()),
            ]]),
        ),
    };
    let written = autoit_archive(
        version,
        &[
            packed("FILE", first, 200),
            Member::stored("FILE", &text_starting_with(second, 60)),
            Member::stored(BEFORE_THE_SCRIPT, b"no command line"),
            script,
            Member::stored("FILE", &text_starting_with(fourth, 300)),
            packed("FILE", fifth, 900),
        ],
    );
    let headers = written
        .members
        .iter()
        .zip(&written.data)
        .map(|(member, data)| member.start..data.start);
    let bytes_of_file = match version {
        Version::Ea05 => 4,
        Version::Ea06 => 8,
    };
    let fields = [0, 4]
        .into_iter()
        .flat_map(|index| {
            let (starts_at, data_at) = (written.members[index].start, written.data[index].start);
            let name_length_at = starts_at + 8 + bytes_of_file;
            [
                starts_at..starts_at + 8,
                name_length_at..name_length_at + 4,
                data_at - 29..data_at - 20,
            ]
        })
        .collect();
    Planted {
        name: match version {
            Version::Ea05 => "autoit-ea05".to_owned(),
            Version::Ea06 => "autoit-ea06".to_owned(),
        },
        markers: MARKERS.len(),
        structure: std::iter::once(AUTOIT_MARK_BYTES..written.members[0].start)
            .chain(headers)
            .chain(written.data.clone())
            .collect(),
        fields_at_every_value: fields,
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
        file: written.bytes,
    }
}

fn planted_section(name: &'static str, file: Vec<u8>, embedded: &Range<usize>) -> Planted {
    Planted {
        name: name.to_owned(),
        markers: MARKERS.len(),
        structure: vec![SECTION_MARK_BYTES..embedded.start, embedded.end..file.len()],
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_help_file(in_the_unlisted_stretch: &[u8]) -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let mut help = HelpFile::of(&[
        ("/one.htm", &text_starting_with(first, 200)),
        ("/two.htm", &text_starting_with(second, 70_000)),
    ])
    .with_unlisted_compressed(&text_starting_with(in_the_unlisted_stretch, 900))
    .with_compressed("/three.htm", &text_starting_with(third, 400))
    .with_compressed("/four.htm", &text_starting_with(fourth, 300))
    .with_stored("/#five", &text_starting_with(fifth, 60));
    help.chunk_bytes = HELP_FILE_CHUNK_BYTES;
    let written = help.written().unwrap();
    let structure = std::iter::once(HELP_FILE_MAGIC_BYTES..written.structure.end)
        .chain(
            written
                .system_files
                .into_iter()
                .filter(|(name, _)| *name != CONTENT)
                .map(|(_, at)| at),
        )
        .collect();
    Planted {
        name: "help-file".to_owned(),
        markers: MARKERS.len(),
        file: written.bytes,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_iso_9660_image() -> Planted {
    let [first, second, third, fourth, fifth] =
        MARKERS.map(|marker| text_starting_with(marker, 100));
    let file = iso_9660_image(&Contents {
        primary: vec![
            iso_9660_image::Node::file("ONE.TXT;1", &first),
            iso_9660_image::Node::directory(
                "INNER",
                vec![iso_9660_image::Node::file("TWO.TXT;1", &second)],
            ),
            iso_9660_image::Node::file("THREE.TXT;1", &third),
        ],
        joliet: vec![iso_9660_image::Node::file("only here.txt", &fourth)],
        boot_image: Some(fifth),
        ..Contents::default()
    });
    Planted {
        name: "iso-9660".to_owned(),
        markers: MARKERS.len(),
        structure: structure_before(&first, &file),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_udf_image() -> Planted {
    let [first, second, third, fourth, fifth] =
        MARKERS.map(|marker| text_starting_with(marker, 100));
    let file = udf_image(
        Volume {
            sector_bytes: UDF_SECTOR_BYTES,
            reserve_sequence: false,
            ..Volume::default()
        },
        &[
            UdfNode::file("one", &first),
            UdfNode::directory("inner", vec![UdfNode::file("two", &second)]),
            UdfNode::file("three", &third),
            UdfNode::File(UdfFile {
                characteristics: DELETED,
                ..UdfFile::new("four", &fourth)
            }),
            UdfNode::file("five", &fifth),
        ],
    );
    Planted {
        name: "udf".to_owned(),
        markers: MARKERS.len(),
        structure: structure_before(&first, &file),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn structure_before(first_file: &[u8], image: &[u8]) -> Vec<Range<usize>> {
    let first_file_at = image
        .windows(first_file.len())
        .position(|window| window == first_file)
        .unwrap();
    let near_something_stored = |at: usize| {
        image[at.saturating_sub(BYTES_CHANGED_BESIDE_WHAT_IS_STORED)
            ..image.len().min(at + BYTES_CHANGED_BESIDE_WHAT_IS_STORED)]
            .iter()
            .any(|byte| *byte != 0)
    };
    let mark = FIRST_DESCRIPTOR_AT..FIRST_DESCRIPTOR_AT + DISK_IMAGE_MARK_BYTES;
    (FIRST_DESCRIPTOR_AT..first_file_at)
        .filter(|at| !mark.contains(at) && near_something_stored(*at))
        .map(|at| at..at + 1)
        .collect()
}

fn planted_xml_document(name: &'static str, language: Language, parts: [&str; 5]) -> Planted {
    let texts = MARKERS.map(|marker| text_starting_with(marker, EMBEDDED_FILE_BYTES));
    let mut file = Vec::new();
    let mut structure = Vec::new();
    let body = parts
        .iter()
        .zip(&texts)
        .map(|(part, text)| {
            part.replace("CODED", &base64_lines(text))
                .replace("PACKED", &base64_lines(&stored_deflate(text)))
                .replace("PLAIN", std::str::from_utf8(text).unwrap())
        })
        .collect::<String>();
    let document = language.document(&body);
    let mark_ends_at = document
        .windows(language.mark().len())
        .position(|window| window == language.mark().as_bytes())
        .unwrap()
        + language.mark().len();
    file.extend_from_slice(&document);
    let mut from = mark_ends_at;
    for (part, text) in parts.iter().zip(&texts) {
        let coded = [
            base64_lines(text),
            base64_lines(&stored_deflate(text)),
            std::str::from_utf8(text).unwrap().to_owned(),
        ]
        .into_iter()
        .zip(["CODED", "PACKED", "PLAIN"])
        .find_map(|(coded, stands_for)| part.contains(stands_for).then_some(coded))
        .unwrap();
        let at = from
            + file[from..]
                .windows(coded.len())
                .position(|window| window == coded.as_bytes())
                .unwrap();
        structure.push(from..at);
        from = at + coded.len();
    }
    structure.push(from..file.len());
    Planted {
        name: name.to_owned(),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_word_document() -> Planted {
    let picture = "<w:pict><w:binData w:name=\"wordml://1.jpg\">CODED</w:binData></w:pict>";
    planted_xml_document(
        "word-2003-xml",
        Language::Word,
        [
            picture,
            "<w:styles><w:binData>CODED</w:binData></w:styles>",
            "<w:p a=\"1\"><w:t>words &amp; more</w:t></w:p><w:binData>CODED</w:binData>",
            "<!-- a comment --><w:binData>CODED</w:binData>",
            picture,
        ],
    )
}

fn planted_hwpml_document() -> Planted {
    planted_xml_document(
        "hwpml",
        Language::Hangul,
        [
            "<BINDATA Encoding=\"Base64\">CODED</BINDATA>",
            "<BINDATA Compress=\"true\" Encoding=\"Base64\">PACKED</BINDATA>",
            "<BODY><BINDATA Encoding=\"Base64\">CODED</BINDATA></BODY>",
            "<SCRIPTHEADER>PLAIN</SCRIPTHEADER>",
            "<BINDATA Encoding=\"Base64\" Compress=\"true\">PACKED</BINDATA>",
        ],
    )
}

fn planted_package() -> Planted {
    let chunk = "<pdf><document><chunk>CODED</chunk></document></pdf>";
    planted_xml_document(
        "xdp",
        Language::Package,
        [
            chunk,
            chunk,
            "<document><chunk>CODED</chunk></document>",
            chunk,
            chunk,
        ],
    )
}

fn planted_xar_archive() -> Planted {
    let texts = MARKERS.map(|marker| text_starting_with(marker, LARGE_STREAM_BYTES));
    let members: Vec<(XarMethod, &[u8])> = XarMethod::ALL
        .into_iter()
        .zip(texts.iter().map(Vec::as_slice))
        .collect();
    let members = Members::holding(&members).unwrap();
    let file = members.archive().unwrap();
    let heap_at = file.len() - members.heap.len();
    let packed = |method: XarMethod, text: &[u8]| method.packed(text).unwrap().len();
    let stored_ends_at = heap_at + LARGE_STREAM_BYTES;
    let lzma_at = stored_ends_at + packed(XarMethod::Zlib, &texts[1]);
    let lzma_ends_at = lzma_at + packed(XarMethod::LzmaAlone, &texts[2]);
    Planted {
        name: "xar".to_owned(),
        markers: MARKERS.len(),
        structure: vec![
            XAR_MAGIC_BYTES..heap_at,
            stored_ends_at..lzma_at + LZMA_HEADER_BYTES,
            lzma_ends_at..file.len(),
        ],
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_szdd_file(name: &'static str, letter: u8) -> Planted {
    let contents = planted_ole2_document().file;
    let file = szdd_file(
        letter,
        u32::try_from(contents.len()).unwrap(),
        &szdd_file::data_of(&literals(&contents)),
    );
    let flags =
        (szdd_file::HEADER_BYTES..file.len()).step_by(BYTES_OF_EIGHT_LITERALS * ONE_FLAG_BYTE_IN);
    Planted {
        name: name.to_owned(),
        markers: MARKERS.len(),
        structure: std::iter::once(SZDD_MARK_BYTES..szdd_file::HEADER_BYTES)
            .chain(flags.map(|at| at..at + 1))
            .collect(),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_lha_archives(level: u8, joined: &[usize]) -> Planted {
    const COMMENT: u8 = 0x3f;
    let [first, second, third, fourth, fifth] = MARKERS;
    let stored = LhaEntry::stored("one", &text_starting_with(second, 300)).at_level(level);
    let entries = [
        if level == 0 {
            stored.with_bytes_beside_the_name(first)
        } else {
            stored.extended_by(COMMENT, first)
        },
        LhaEntry::compressed("two", "-lh5-", &text_starting_with(third, 900)).at_level(level),
        LhaEntry::compressed("three", "-lh1-", &text_starting_with(fourth, 500)).at_level(level),
        LhaEntry::compressed("four", "-lhx-", &text_starting_with(fifth, 700)).at_level(level),
    ]
    .map(LhaEntry::with_a_checked_header);
    let mut file = Vec::new();
    let mut structure = Vec::new();
    let mut left = &entries[..];
    for files in joined {
        let (these, more) = left.split_at(*files);
        for entry in these {
            structure.push(file.len()..file.len() + entry.header_length());
            file.extend_from_slice(&entry.bytes());
        }
        structure.push(file.len()..file.len() + 1);
        file.push(0);
        left = more;
    }
    assert!(left.is_empty());
    let comment_at = file
        .windows(first.len())
        .position(|window| window == first)
        .unwrap();
    let behind_the_comment = comment_at + first.len()..structure[0].end;
    structure[0] = LHA_MARK.end..comment_at;
    structure.push(behind_the_comment);
    let where_bytes_come_and_go = structure.clone();
    structure.push(0..LHA_MARK.start);
    let archives = joined.len();
    Planted {
        name: format!("lha-level-{level}-in-{archives}"),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go,
        resealed: lha_headers_resealed,
    }
}

fn planted_lha_archives_behind_an_end_mark() -> Vec<Planted> {
    const ON_AN_AMIGA: u8 = b'A';
    const ON_UNIX: u8 = b'U';
    const COMMENT: u8 = 0x3f;
    const FIRST_FILE: &str = "first";
    let [marker, ..] = MARKERS;
    let text = text_starting_with(marker, 300);
    let file = |name: &str| LhaEntry::compressed(name, "-lh5-", &text);
    let ends_in_zeros = [&text[..], &[0; 40]].concat();
    let commented = "name\0and a comment";
    let stating_two_bytes_less = {
        let mut bytes = file("name").at_level(2).extended_by(COMMENT, b"").bytes();
        bytes[0] -= 2;
        bytes
    };
    let before = LhaEntry::stored(FIRST_FILE, &text_starting_with(b"nothing", 100)).bytes();
    [
        (
            "an Amiga comment, level 0",
            file(commented).made_on(ON_AN_AMIGA).bytes(),
            &b"\0"[..],
        ),
        (
            "an Amiga comment, level 1",
            file(commented).made_on(ON_AN_AMIGA).at_level(1).bytes(),
            b"\0",
        ),
        (
            "data that ends in zeros",
            LhaEntry::packed_as("name", "-lz4-", &ends_in_zeros, ends_in_zeros.clone())
                .at_level(2)
                .bytes(),
            b"\0",
        ),
        (
            "text behind its end",
            file("name").at_level(3).bytes(),
            b"\0a line of text\r\n",
        ),
        (
            "no name",
            file("")
                .made_on(ON_UNIX)
                .with_bytes_beside_the_name(&[7; 11])
                .bytes(),
            b"\0",
        ),
        ("a size of two bytes less", stating_two_bytes_less, b"\0"),
    ]
    .into_iter()
    .map(|(name, second, behind)| {
        let archive_at = before.len() + 1;
        let mark = archive_at + LHA_MARK.start - 1..archive_at + LHA_MARK.end;
        let file = [&before[..], b"\0", &second, behind].concat();
        Planted {
            name: format!("lha-behind-{name}"),
            markers: 1,
            file,
            structure: vec![mark.clone()],
            fields_at_every_value: Vec::new(),
            where_bytes_come_and_go: vec![mark],
            resealed: lha_headers_resealed,
        }
    })
    .collect()
}

fn lha_headers_resealed(file: &mut [u8]) {
    for at in 0..file.len().saturating_sub(40) {
        if file[at + 2..at + 4] == *b"-l" && file[at + 6] == b'-' {
            lha_archive::reseal(&mut file[at..]);
        }
    }
}

fn planted_egg_archive() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let mut file = egg_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(EGG_MAGIC_BYTES..file.len()).collect();
    for (entry, comment) in [
        (
            egg_archive::Entry::stored("one", &text_starting_with(first, 300)),
            b"".as_slice(),
        ),
        (
            egg_archive::Entry::deflated("two", &text_starting_with(second, 900)).commented(third),
            third,
        ),
        (
            egg_archive::Entry::deflated("four", &text_starting_with(fourth, 500)),
            b"",
        ),
    ] {
        let header = entry.header();
        structure.extend(around_the_comment(file.len(), header.len(), comment));
        file.extend_from_slice(&header);
        file.extend_from_slice(&entry.blocks_bytes());
    }
    let ending = [egg_archive::comment(fifth), egg_archive::END_MARK.to_vec()].concat();
    structure.extend(around_the_comment(file.len(), ending.len(), fifth));
    file.extend_from_slice(&ending);
    Planted {
        name: "egg".to_owned(),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn around_the_comment(at: usize, length: usize, comment: &[u8]) -> [Range<usize>; 2] {
    let end = at + length;
    let after = end - egg_archive::END_MARK.len();
    [at..after - comment.len(), after..end]
}

fn planted_solid_egg_archive() -> Planted {
    let texts: Vec<Vec<u8>> = MARKERS
        .iter()
        .map(|marker| text_starting_with(marker, 400))
        .collect();
    let files: Vec<(&str, &[u8])> = texts.iter().map(|text| ("file", text.as_slice())).collect();
    let run = egg_archive::Block::deflated(&texts.concat());
    let file = egg_archive::solid_egg_archive(&files, std::slice::from_ref(&run));
    let data_at = file.len() - egg_archive::END_MARK.len() - run.packed_size();
    let structure = [
        EGG_MAGIC_BYTES..data_at,
        file.len() - egg_archive::END_MARK.len()..file.len(),
    ];
    Planted {
        name: "solid-egg".to_owned(),
        markers: MARKERS.len(),
        file,
        structure: structure.into(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_section_kept_on_disk() -> Planted {
    let section = section_on_disk(&[&planted_ole2_document().file]);
    planted_section("onenote-on-disk", section.bytes, &section.file_data[0])
}

fn planted_section_saved_online() -> Planted {
    let embedded = planted_ole2_document().file;
    let file = section_saved_online(&[&embedded]);
    let at = file
        .windows(embedded.len())
        .position(|window| window == embedded)
        .unwrap();
    planted_section("onenote-saved-online", file, &(at..at + embedded.len()))
}

fn planted_disk_image() -> Planted {
    const SECTORS: usize = 3;
    let [first, second, third, fourth, fifth] =
        MARKERS.map(|marker| text_starting_with(marker, SECTORS * SECTOR));
    let holding = |name, holding, packed| {
        Partition::named(name)
            .followed_by(holding, SECTORS, packed)
            .followed_by(Holding::Ignored, 1, Vec::new())
            .terminated()
    };
    let written = apple_disk_image(&DiskImage::of(vec![
        holding("stored", Holding::Stored, first),
        holding("zlib", Holding::Zlib, zlib(&second)),
        holding("adc", Holding::Adc, adc_run(&third)),
        holding("bzip2", Holding::Bzip2, bzip2_file(&fourth)),
        holding(
            "lzma",
            Holding::Lzma,
            compressed_xz_file(&fifth, Check::Crc32).unwrap(),
        ),
    ]));
    let end = written.bytes.len();
    Planted {
        name: "dmg".to_owned(),
        markers: MARKERS.len(),
        structure: vec![
            written.property_list.clone(),
            end - TRAILER_BYTES + DMG_MAGIC_BYTES..end,
        ],
        file: written.bytes,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn planted_tnef_file() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let texts = [
        text_starting_with(first, 200),
        text_starting_with(second, 90),
        text_starting_with(third, 61),
        text_starting_with(fifth, 80),
    ];
    let [attached, body, value, inside] = &texts;
    let embedded = tnef_file(&[version(), title(b"inner"), data(inside)]);
    let object = [EMBEDDED_MESSAGE.as_slice(), &embedded].concat();
    let file = tnef_file(&[
        version(),
        message_text(BODY, body),
        message_properties(&property_list(&[
            property(TEXT_VALUE, 0x1000, &[value]),
            rich_text_property(&packed_rich_text(&text_starting_with(fourth, 300))),
        ])),
        title(b"a.txt"),
        data(attached),
        attachment_properties(&property_list(&[property(
            OBJECT_VALUE,
            0x3701,
            &[&object],
        )])),
    ]);
    let mut texts_at: Vec<Range<usize>> = texts
        .iter()
        .map(|text| {
            let at = file
                .windows(text.len())
                .position(|window| window == text)
                .unwrap();
            at..at + text.len()
        })
        .collect();
    texts_at.sort_by_key(|range| range.start);
    let ends = texts_at.iter().map(|range| range.start).chain([file.len()]);
    let starts = std::iter::once(SIGNATURE.len()).chain(texts_at.iter().map(|range| range.end));
    Planted {
        name: "tnef".to_owned(),
        markers: MARKERS.len(),
        structure: starts.zip(ends).map(|(start, end)| start..end).collect(),
        file,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_alz_archive() -> Planted {
    let mut file = alz_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(ALZ_MAGIC_BYTES..file.len()).collect();
    for (marker, is_stored) in MARKERS.iter().zip([true, false, false, true, false]) {
        let contents = text_starting_with(marker, 500);
        let entry = if is_stored {
            alz_archive::Entry::stored("file", &contents)
        } else {
            alz_archive::Entry::deflated("file", &contents)
        };
        structure.push(file.len()..file.len() + entry.header().len());
        file.extend_from_slice(&entry.bytes());
    }
    let ending = alz_archive::ending();
    structure.push(file.len()..file.len() + ending.len());
    file.extend_from_slice(&ending);
    Planted {
        name: "alz".to_owned(),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn position_of(wanted: &[u8], file: &[u8]) -> usize {
    file.windows(wanted.len())
        .position(|window| window == wanted)
        .unwrap()
}

fn planted_hangul_document() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let small = |marker: &[u8]| raw_deflate(&text_starting_with(marker, 400));
    let large = |marker: &[u8]| raw_deflate(&numbers_after(marker, 3 * LARGE_STREAM_BYTES));
    let information = raw_deflate(&document_information(&[0x1a]));
    let view = distributed(&large(fourth), KEY_SEED);
    let file = ole2_document(&[
        Node::stream("FileHeader", &header(COMPRESSED)),
        Node::stream("DocInfo", &information),
        Node::storage(
            "BodyText",
            vec![
                Node::stream("Section0", &large(first)),
                Node::stream("Section1", &small(second)),
            ],
        ),
        Node::storage(
            "DocHistory",
            vec![Node::stream("VersionLog0", &small(third))],
        ),
        Node::storage("ViewText", vec![Node::stream("Section0", &view)]),
        Node::storage(
            "BinData",
            vec![Node::stream("BIN001A.txt", &text_starting_with(fifth, 300))],
        ),
    ]);
    let section_at = position_of(&large(first), &file);
    let view_at = position_of(&view, &file);
    let small_streams_at = position_of(&header(COMPRESSED), &file);
    let small_streams_end = position_of(&small(second), &file);
    assert!(small_streams_at < small_streams_end);
    Planted {
        name: "hangul".to_owned(),
        structure: vec![
            OLE2_MAGIC_BYTES..section_at.min(small_streams_at),
            small_streams_at..small_streams_end,
            view_at..view_at + BYTES_BEFORE_THE_CIPHERED,
        ],
        file,
        markers: MARKERS.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_hangul_3_document() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let starting_with = |marker: &[u8]| text_starting_with(marker, 300);
    let ole2 = ole2_document(&[Node::stream("Contents", &starting_with(second))]);
    let document = Hangul3Document {
        first_block: starting_with(fourth),
        behind_the_body: starting_with(fifth),
        ..Hangul3Document::compressed(body(
            &[
                paragraph(drawing(&starting_with(first))),
                paragraph(b"m o r e "),
            ],
            &[picture(&starting_with(third)), block(OLE2_BLOCK, &ole2)],
        ))
    };
    Planted {
        name: "hangul-3".to_owned(),
        file: document.file(),
        structure: std::iter::once(HANGUL_3_SIGNATURE.len()..HEADERS_END_AT).collect(),
        markers: MARKERS.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_arj_archive() -> Planted {
    let [first, second, third, fourth, fifth] = MARKERS;
    let main_header = arj_archive::main_header(first);
    let mut structure: Vec<Range<usize>> =
        std::iter::once(ARJ_MARK_BYTES..main_header.len()).collect();
    let mut file = main_header;
    for entry in [
        arj_archive::Entry::stored("two", &text_starting_with(second, 300)),
        arj_archive::Entry::compressed("three", 1, &text_starting_with(third, 900)),
        arj_archive::Entry::compressed("four", 4, &text_starting_with(fourth, 500))
            .extended_by(b"an extended header"),
        arj_archive::Entry::compressed("five", 3, &text_starting_with(fifth, 200)),
    ] {
        structure.push(file.len()..file.len() + entry.header_length());
        file.extend_from_slice(&entry.bytes());
    }
    structure.push(file.len()..file.len() + arj_archive::END_MARK.len());
    file.extend_from_slice(&arj_archive::END_MARK);
    Planted {
        name: "arj".to_owned(),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

const RAR4_MARKER_BYTES: usize = 7;
const RAR5_MARKER_BYTES: usize = 8;
const RAR_SIGNATURE_BYTES: usize = 4;

fn texts_starting_with_each_marker() -> Vec<Vec<u8>> {
    MARKERS
        .iter()
        .zip([200, 900, 70, 300, 400])
        .map(|(marker, length)| text_starting_with(marker, length))
        .collect()
}

fn planted_rar_archive(packed_by: PackedBy) -> Planted {
    let texts = texts_starting_with_each_marker();
    let texts: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
    let archive = packed_by.archive(&texts);
    let file = archive.bytes();
    let (first_block, resealed): (usize, fn(&mut [u8])) = match packed_by.format() {
        Format::Rar4 => (RAR4_MARKER_BYTES, rar4_headers_resealed),
        Format::Rar5 => (RAR5_MARKER_BYTES, rar5_headers_resealed),
    };
    let block_of = match packed_by.format() {
        Format::Rar4 => rar4_block,
        Format::Rar5 => rar5_block,
    };
    let mut structure = std::iter::once(RAR_SIGNATURE_BYTES..first_block).collect::<Vec<_>>();
    let mut at = first_block;
    while let Some((header, next)) = block_of(&file, at) {
        structure.push(header);
        at = next;
    }
    assert_eq!(at, file.len());
    Planted {
        name: format!("{packed_by:?}"),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed,
    }
}

fn planted_rar14_archive() -> Planted {
    const PREFIX: &[u8] = b"Rar!\0\0\0";
    const MAIN_HEADER: usize = 7;
    const FILE_HEADER: usize = 21;
    const NAME: &str = "one";
    let mut structure =
        std::iter::once(PREFIX.len()..PREFIX.len() + MAIN_HEADER).collect::<Vec<_>>();
    let mut at = PREFIX.len() + MAIN_HEADER;
    let mut entries = Vec::new();
    for (number, contents) in texts_starting_with_each_marker().iter().enumerate() {
        let packed = if number % 2 == 0 {
            contents.clone()
        } else {
            rar15_compression::Writer::new().entry(&rar15_compression::literals(contents))
        };
        let header = at..at + FILE_HEADER + NAME.len();
        at = header.end + packed.len();
        structure.push(header);
        let entry = Entry14::stored(NAME, contents);
        entries.push(if number % 2 == 0 {
            entry
        } else {
            entry.packed_as(packed)
        });
    }
    let file = Archive14::new(&entries).behind(PREFIX).bytes();
    assert_eq!(at, file.len());
    Planted {
        name: "rar14".to_owned(),
        markers: MARKERS.len(),
        file,
        structure,
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn rar4_block(file: &[u8], at: usize) -> Option<(Range<usize>, usize)> {
    const DATA_FOLLOWS: u16 = 0x8000;
    let base = file.get(at..at + 7)?;
    let size = usize::from(u16::from_le_bytes([base[5], base[6]]));
    if size < base.len() {
        return None;
    }
    let data = if u16::from_le_bytes([base[3], base[4]]) & DATA_FOLLOWS == 0 {
        0
    } else {
        let field = file.get(at + 7..at + 11)?;
        usize::try_from(u32::from_le_bytes(field.try_into().unwrap())).unwrap()
    };
    let header = at..at + size;
    file.get(header.clone())?;
    let next = header.end + data;
    Some((header, next))
}

fn vint(file: &[u8], at: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    for shift in (0..56).step_by(7) {
        let byte = *file.get(*at)?;
        *at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn rar5_block(file: &[u8], start: usize) -> Option<(Range<usize>, usize)> {
    const HAS_EXTRA: usize = 1;
    const HAS_DATA: usize = 2;
    let mut at = start + 4;
    let size = vint(file, &mut at)?;
    let end = at + size;
    let _kind = vint(file, &mut at)?;
    let flags = vint(file, &mut at)?;
    if flags & HAS_EXTRA != 0 {
        vint(file, &mut at)?;
    }
    let data = if flags & HAS_DATA == 0 {
        0
    } else {
        vint(file, &mut at)?
    };
    file.get(start..end)?;
    Some((start..end, end + data))
}

fn rar4_headers_resealed(file: &mut [u8]) {
    let mut at = RAR4_MARKER_BYTES;
    while let Some((header, next)) = rar4_block(file, at) {
        let check = crc32(&file[header.start + 2..header.end]).to_le_bytes();
        file[header.start..header.start + 2].copy_from_slice(&check[..2]);
        at = next;
    }
}

fn rar5_headers_resealed(file: &mut [u8]) {
    let mut at = RAR5_MARKER_BYTES;
    while let Some((header, next)) = rar5_block(file, at) {
        let check = crc32(&file[header.start + 4..header.end]).to_le_bytes();
        file[header.start..header.start + 4].copy_from_slice(&check);
        at = next;
    }
}

fn planted_tar_archive() -> Planted {
    const MAGIC: Range<usize> = 257..262;
    const HEADER: usize = 512;
    let mut structure = Vec::new();
    let mut at = 0;
    let entries: Vec<tar_archive::Entry> = texts_starting_with_each_marker()
        .iter()
        .map(|contents| tar_archive::Entry::file("one", contents))
        .collect();
    for entry in &entries {
        structure.push(at..at + HEADER);
        at += entry.record().len();
    }
    structure[0] = 0..MAGIC.start;
    structure.push(MAGIC.end..HEADER);
    Planted {
        name: "tar".to_owned(),
        file: tar_archive::tar_archive(&entries),
        structure,
        markers: MARKERS.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_cabinet(name: &str, compression: Compression) -> Planted {
    const SIGNATURE: usize = 8;
    const BLOCK_HEADER: usize = 8;
    let files: Vec<File> = texts_starting_with_each_marker()
        .iter()
        .map(|contents| File::new("one", contents))
        .collect();
    let (first, second) = files.split_at(3);
    let folders = [first, second].map(|files| CabinetFolder::of(compression, files.to_vec()));
    let listing = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1)];
    let built = cabinet_listing(&folders, &listing).unwrap();
    let blocks = built.layout.blocks_at.concat();
    let mut structure = std::iter::once(SIGNATURE..blocks[0]).collect::<Vec<_>>();
    structure.extend(blocks.iter().map(|block| *block..block + BLOCK_HEADER));
    Planted {
        markers: MARKERS.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        name: name.to_owned(),
        file: built.bytes,
        structure,
        resealed: |_| {},
    }
}

fn planted_cpio_archive(variant: Variant) -> Planted {
    let magic = match variant {
        Variant::OldBinaryLittleEndian | Variant::OldBinaryBigEndian => 2,
        Variant::Odc | Variant::Newc | Variant::Crc => 6,
    };
    let entries: Vec<cpio_archive::Entry> = texts_starting_with_each_marker()
        .iter()
        .map(|contents| cpio_archive::Entry::file("one", contents))
        .collect();
    let mut structure = Vec::new();
    let mut at = 0;
    for entry in &entries {
        let record = entry.record(variant).len();
        structure.push(at..at + variant.header_bytes() + "one".len());
        at += record;
    }
    structure[0].start = magic;
    let file = cpio_archive(variant, &entries);
    structure.push(at..file.len());
    Planted {
        name: format!("cpio-{variant:?}"),
        file,
        structure,
        markers: MARKERS.len(),
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn planted_zip_archive(inside: &[u8]) -> Planted {
    let members: Vec<ZipMember> = MARKERS
        .iter()
        .zip([200, 900, 70, 5_000, 400])
        .enumerate()
        .map(|(number, (marker, length))| {
            let text = text_starting_with(marker, length);
            let name = format!("{number}.txt");
            if number == 1 {
                ZipMember::stored(&name, &text)
            } else {
                ZipMember::deflated(&name, &text)
            }
        })
        .collect();
    let archive = zip_archive(&members);
    let start = inside.len();
    let starts_with = |mark: &'static [u8], length: usize| {
        archive
            .windows(mark.len())
            .enumerate()
            .filter(move |(_, window)| *window == mark)
            .map(move |(at, _)| start + at..start + at + length)
    };
    let mut structure: Vec<Range<usize>> = starts_with(b"PK\x03\x04", 35)
        .chain(starts_with(b"PK\x01\x02", 51))
        .chain(starts_with(b"PK\x05\x06", 22))
        .collect();
    if inside.is_empty() {
        structure[0].start = ZIP_MAGIC_BYTES;
    }
    Planted {
        name: if inside.is_empty() {
            "zip".to_owned()
        } else {
            "zip-in-a-file".to_owned()
        },
        markers: MARKERS.len(),
        resealed: |_| {},
        fields_at_every_value: Vec::new(),
        where_bytes_come_and_go: Vec::new(),
        structure,
        file: [inside, &archive, inside].concat(),
    }
}

fn small_egg_archive(name: &'static str, head: Vec<u8>) -> Planted {
    let mut file = head;
    let mut structure: Vec<Range<usize>> = std::iter::once(EGG_MAGIC_BYTES..file.len()).collect();
    for marker in MARKERS {
        for entry in [
            egg_archive::Entry::of("a", Vec::new()).packed_on_windows(true),
            egg_archive::Entry::stored("b", marker),
        ] {
            let packed = if entry.blocks_bytes().is_empty() {
                0
            } else {
                marker.len()
            };
            let bytes = entry.bytes();
            structure.push(file.len()..file.len() + bytes.len() - packed);
            file.extend_from_slice(&bytes);
        }
    }
    file.extend_from_slice(&egg_archive::END_MARK);
    Planted {
        name: name.to_owned(),
        markers: MARKERS.len(),
        file,
        structure: Vec::new(),
        fields_at_every_value: structure,
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn small_alz_archive() -> Planted {
    let mut file = alz_archive::head();
    let mut structure: Vec<Range<usize>> = std::iter::once(ALZ_MAGIC_BYTES..file.len()).collect();
    for marker in MARKERS {
        file.extend_from_slice(&alz_archive::Entry::directory("a").bytes());
        let entry = alz_archive::Entry::stored("b", marker);
        file.extend_from_slice(&entry.bytes());
        let header = entry.header().len() + alz_archive::Entry::directory("a").bytes().len();
        let end = file.len() - marker.len();
        structure.push(end - header..end);
    }
    file.extend_from_slice(&alz_archive::ending());
    Planted {
        name: "small-alz".to_owned(),
        markers: MARKERS.len(),
        file,
        structure: Vec::new(),
        fields_at_every_value: structure,
        where_bytes_come_and_go: Vec::new(),
        resealed: |_| {},
    }
}

fn scanner(directory: &Path, markers_lie: MarkersLie) -> (Image, Scanner) {
    let databases = directory.join(format!("{markers_lie:?}"));
    let offset = match markers_lie {
        MarkersLie::AtTheStartOfAPart => "0",
        MarkersLie::AnywhereInAnObject => "*",
    };
    std::fs::create_dir(&databases).unwrap();
    write_file(
        &databases.join("types.ftm"),
        (FILE_TYPES.to_owned() + &file_types()).as_bytes(),
    )
    .unwrap();
    let signatures: String = MARKERS
        .iter()
        .enumerate()
        .map(|(index, marker)| format!("Test.Marker{index}:0:{offset}:{}\n", lowercase_hex(marker)))
        .collect::<Vec<String>>()
        .concat();
    write_file(&databases.join("local.ndb"), signatures.as_bytes()).unwrap();
    let compiled = compile(&databases, directory, &format!("markers-{markers_lie:?}")).unwrap();
    let settings = EffectiveSettings::from_given(&GivenSettings {
        settings_file: None,
        environment: Vec::new(),
        command_line: vec![
            ("matching.every-match".to_owned(), "true".to_owned()),
            ("image.check-interval".to_owned(), "unbounded".to_owned()),
        ],
    })
    .unwrap();
    let image = Image::open(&compiled.image, &settings).unwrap();
    let scanner = Scanner::new(&image, settings).unwrap();
    (image, scanner)
}

#[derive(Debug, PartialEq, Eq)]
enum Seen {
    EveryMarker,
    SomethingNamed,
    Silent,
}

fn seen(scanner: &Scanner, file: &[u8], markers: usize) -> Seen {
    let (result, _) = scanner
        .per_scan_settings(&[])
        .unwrap()
        .scan_stream(&mut &file[..], PathBuf::from("planted"));
    if result.detections().len() == markers {
        return Seen::EveryMarker;
    }
    match result {
        FileResult::Scanned { not_scanned, .. } if not_scanned.is_empty() => Seen::Silent,
        FileResult::Scanned { .. } | FileResult::Failed { .. } => Seen::SomethingNamed,
        FileResult::Skipped { .. } => Seen::Silent,
    }
}

fn silent_losses(scanner: &Scanner, planted: &Planted) -> Vec<(&'static str, usize, u8)> {
    assert_eq!(
        seen(scanner, &planted.file, planted.markers),
        Seen::EveryMarker,
        "{}: untouched",
        planted.name
    );
    let mut silent = Vec::new();
    let mut judge = |how: &'static str, at: usize, byte: u8, damaged: &[u8]| {
        if seen(scanner, damaged, planted.markers) == Seen::Silent {
            silent.push((how, at, byte));
        }
    };
    let mut file = planted.file.clone();
    let a_few_values = planted
        .structure
        .iter()
        .cloned()
        .flatten()
        .map(|at| (at, vec![file[at] ^ 0x01, file[at] ^ 0x80, 0x00, 0xff]));
    let every_value = planted
        .fields_at_every_value
        .iter()
        .cloned()
        .flatten()
        .map(|at| (at, (0..=0xff).collect()));
    let changes: Vec<(usize, Vec<u8>)> = a_few_values.chain(every_value).collect();
    for (at, values) in changes {
        let whole = file[at];
        for changed in values {
            if changed == whole {
                continue;
            }
            file[at] = changed;
            judge("changed", at, changed, &file);
            let mut resealed = file.clone();
            (planted.resealed)(&mut resealed);
            if resealed != file {
                judge("changed and resealed", at, changed, &resealed);
            }
        }
        file[at] = whole;
    }
    for at in planted.where_bytes_come_and_go.iter().cloned().flatten() {
        let (before, from_here) = planted.file.split_at(at);
        for more in [b'x', 0xff] {
            judge("inserted", at, more, &[before, &[more], from_here].concat());
        }
        judge("deleted", at, 0, &[before, &from_here[1..]].concat());
        if let [one, two, behind @ ..] = from_here {
            judge(
                "changed with the next",
                at,
                0,
                &[before, &[one ^ 0x50, two ^ 0x50], behind].concat(),
            );
        }
    }
    silent
}

fn never_lose_a_part_silently(of: &str, every: &[Planted]) {
    never_lose_a_part_marked(MarkersLie::AnywhereInAnObject, of, every);
}

fn never_lose_a_part_marked(markers_lie: MarkersLie, of: &str, every: &[Planted]) {
    let directory = scratch_directory(&format!("{of}-accounted-for")).unwrap();
    let (_image, scanner) = scanner(&directory, markers_lie);
    for planted in every {
        let silent = silent_losses(&scanner, planted);
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}

#[test]
fn a_container_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![
        planted_ole2_document(),
        planted_egg_archive(),
        planted_solid_egg_archive(),
        planted_alz_archive(),
        planted_section_kept_on_disk(),
        planted_section_saved_online(),
        planted_7z_archive(),
        planted_arj_archive(),
        planted_tnef_file(),
        planted_iso_9660_image(),
        planted_udf_image(),
        planted_szdd_file("szdd", NO_LETTER),
        planted_szdd_file("szdd-keeping-a-letter", b'l'),
        planted_autoit_script(Version::Ea05),
        planted_autoit_script(Version::Ea06),
    ];
    for level in [0, 1, 2, 3] {
        every.push(planted_lha_archives(level, &[4]));
        every.push(planted_lha_archives(level, &[1, 3]));
    }
    every.extend(planted_lha_archives_behind_an_end_mark());
    never_lose_a_part_silently("containers", &every);
}

#[test]
fn a_help_file_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_marked(
        MarkersLie::AtTheStartOfAPart,
        "help-files",
        &[planted_help_file(b"what no entry lists")],
    );
}

#[test]
fn a_rar_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![planted_rar14_archive()];
    every.extend(PackedBy::ALL.map(planted_rar_archive));
    never_lose_a_part_silently("rar", &every);
}

#[test]
fn a_tar_or_cpio_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    let mut every = vec![planted_tar_archive()];
    every.extend(Variant::ALL.map(planted_cpio_archive));
    never_lose_a_part_marked(MarkersLie::AtTheStartOfAPart, "tar-and-cpio", &every);
}

#[test]
fn a_cabinet_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_marked(
        MarkersLie::AtTheStartOfAPart,
        "cabinets",
        &[
            planted_cabinet("cab-stored", Compression::Stored),
            planted_cabinet("cab-mszip", Compression::Mszip),
            planted_cabinet("cab-lzx", Compression::lzx(15, LzxBlocks::Verbatim)),
            planted_cabinet(
                "cab-quantum",
                Compression::quantum(15, QuantumMatches::WithinTheWindow),
            ),
        ],
    );
}

#[test]
fn a_zip_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently(
        "zip",
        &[
            planted_zip_archive(b""),
            planted_zip_archive(b"\x01\x02 bytes of a file that holds an archive \xff\x00"),
        ],
    );
}

#[test]
fn a_disk_image_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("disk-images", &[planted_disk_image()]);
}

#[test]
fn a_hangul_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("hangul", &[planted_hangul_document()]);
}

#[test]
fn a_hangul_3_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("hangul-3", &[planted_hangul_3_document()]);
}

#[test]
fn a_small_archive_with_a_byte_of_any_other_value_never_loses_a_file_silently() {
    let directory = scratch_directory("small-archives-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory, MarkersLie::AnywhereInAnObject);
    for planted in [
        small_egg_archive("small-egg", egg_archive::head()),
        small_egg_archive("small-solid-egg", egg_archive::head_of_a_solid_archive(&[])),
        small_alz_archive(),
    ] {
        let silent = silent_losses(&scanner, &planted);
        write_file(&directory.join(&planted.name), &planted.file).unwrap();
        assert_eq!(silent, [], "{}", planted.name);
    }
}

fn an_egg_of(head: Vec<u8>, marker: &[u8]) -> Vec<u8> {
    [
        head,
        egg_archive::Entry::stored("a", marker).bytes(),
        egg_archive::Entry::of("b", Vec::new()).bytes(),
        egg_archive::END_MARK.to_vec(),
    ]
    .concat()
}

fn a_plain_egg_of(marker: &[u8]) -> Vec<u8> {
    an_egg_of(egg_archive::head(), marker)
}

fn a_solid_egg_of(marker: &[u8]) -> Vec<u8> {
    an_egg_of(egg_archive::head_of_a_solid_archive(&[]), marker)
}

fn an_alz_of(marker: &[u8]) -> Vec<u8> {
    alz_archive::alz_archive(&[
        alz_archive::Entry::stored("a", marker),
        alz_archive::Entry::directory("b"),
    ])
}

#[test]
fn three_archives_behind_each_other_never_lose_a_file_silently() {
    let directory = scratch_directory("three-archives-accounted-for").unwrap();
    let (_image, scanner) = scanner(&directory, MarkersLie::AnywhereInAnObject);
    let kinds = [a_plain_egg_of, a_solid_egg_of, an_alz_of];
    let [first, second, third, ..] = MARKERS;
    for (one, two, three) in kinds.iter().flat_map(|one| {
        let others = kinds.iter().flat_map(|two| kinds.map(|three| (two, three)));
        others.map(move |(two, three)| (one, two, three))
    }) {
        let before = one(first);
        let marker_at = before
            .windows(first.len())
            .position(|bytes| bytes == first)
            .unwrap();
        let mut file = [before.clone(), two(second), three(third)].concat();
        let its_structure =
            (EGG_MAGIC_BYTES..marker_at).chain(marker_at + first.len()..before.len());
        for at in its_structure {
            let whole = file[at];
            for changed in 0..=u8::MAX {
                file[at] = changed;
                assert_ne!(
                    seen(&scanner, &file, 3),
                    Seen::Silent,
                    "byte {at} is {changed} in {}",
                    lowercase_hex(&file)
                );
            }
            file[at] = whole;
        }
    }
}

#[test]
fn a_word_2003_xml_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("word-2003-xml", &[planted_word_document()]);
}

#[test]
fn an_hwpml_document_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("hwpml", &[planted_hwpml_document()]);
}

#[test]
fn an_xdp_package_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("xdp", &[planted_package()]);
}

#[test]
fn a_xar_archive_damaged_in_one_byte_never_loses_a_part_silently() {
    never_lose_a_part_silently("xar", &[planted_xar_archive()]);
}

#[test]
fn a_xar_archive_whose_table_is_changed_in_one_byte_never_loses_a_part_silently() {
    let texts = MARKERS.map(|marker| text_starting_with(marker, EMBEDDED_FILE_BYTES));
    let members: Vec<(XarMethod, &[u8])> = XarMethod::ALL
        .into_iter()
        .zip(texts.iter().map(Vec::as_slice))
        .collect();
    let members = Members::holding(&members).unwrap();
    let table = table_of_contents(&members.files);
    let directory = scratch_directory("containers-accounted-for-xar-table").unwrap();
    let (_image, scanner) = scanner(&directory, MarkersLie::AnywhereInAnObject);
    let mut silent = Vec::new();
    for at in 0..table.len() {
        for changed in [table[at] ^ 0x01, table[at] ^ 0x80, 0x00, b'<', b'9'] {
            if changed == table[at] {
                continue;
            }
            let mut damaged = table.clone();
            damaged[at] = changed;
            let archive = archive_around(
                &zlib_stream(&damaged).unwrap(),
                damaged.len(),
                &members.heap,
            );
            if seen(&scanner, &archive, MARKERS.len()) == Seen::Silent {
                silent.push((at, changed));
            }
        }
    }
    assert_eq!(silent, []);
}
