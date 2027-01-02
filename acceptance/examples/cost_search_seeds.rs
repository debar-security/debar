#![forbid(unsafe_code)]
#![allow(
    dead_code,
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::indexing_slicing,
    clippy::panic
)]

#[path = "../tests/builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "../tests/builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;
#[path = "../tests/builders/aspack_packed.rs"]
mod aspack_packed;
#[path = "../tests/builders/bmps.rs"]
mod bmps;
#[path = "../tests/builders/cpio_archive.rs"]
mod cpio_archive;
#[path = "../tests/builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;
#[path = "../tests/builders/encrypted_pdf.rs"]
mod encrypted_pdf;
#[path = "../tests/builders/fsg_packed.rs"]
mod fsg_packed;
#[path = "../tests/builders/iso_9660_image.rs"]
mod iso_9660_image;
#[path = "../tests/builders/jpegs.rs"]
mod jpegs;
#[path = "../tests/builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;
#[path = "../tests/builders/lzma_symbols.rs"]
mod lzma_symbols;
#[path = "../tests/builders/mew_packed.rs"]
mod mew_packed;
#[path = "../tests/builders/nspack_packed.rs"]
mod nspack_packed;
#[path = "../tests/builders/pespin_packed.rs"]
mod pespin_packed;
#[path = "../tests/builders/petite_packed.rs"]
mod petite_packed;
#[path = "../tests/builders/pictures.rs"]
mod pictures;
#[path = "../tests/builders/rar14_archive.rs"]
mod rar14_archive;
#[path = "../tests/builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "../tests/builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../tests/builders/rar_archive.rs"]
mod rar_archive;
#[path = "../tests/builders/tiffs.rs"]
mod tiffs;
#[path = "../tests/builders/udf_image.rs"]
mod udf_image;
#[path = "../tests/builders/upack_packed.rs"]
mod upack_packed;
#[path = "../tests/builders/upx_packed.rs"]
mod upx_packed;
#[path = "../tests/builders/upx_packed_wide.rs"]
mod upx_packed_wide;
#[path = "../tests/builders/wwpack_packed.rs"]
mod wwpack_packed;
#[path = "../tests/builders/yc_packed.rs"]
mod yc_packed;

use std::path::PathBuf;

const USAGE: &str = "usage: cost_search_seeds DIRECTORY";

fn out(format: &str, name: &str, bytes: &[u8]) {
    let dir = PathBuf::from(std::env::args_os().nth(1).expect(USAGE)).join(format);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name), bytes).unwrap();
}

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, adc_run, apple_disk_image,
};
use acceptance::binhex::{BinHexFile, LineEnd};
use acceptance::cabinet::{
    Compression as CabCompression, File as CabFile, Folder as CabFolder, cabinet,
};
use acceptance::help_file::HelpFile;
use acceptance::hfs_plus_volume::{
    File as HfsPlusFile, HfsPlusVolume, Packed, Value, chunks_between_offsets,
    chunks_in_a_resource, hfs_plus_volume,
};
use acceptance::install_shield::{EncodedFile, encoded_package, records, setup_stream};
use acceptance::install_shield_cabinets::{
    CabinetFile, CabinetSet, Edition, Packed as InstallShieldPacked,
};
use acceptance::lzfse_stream::{BlockKind, bare_lzvn, lzfse_stream};
use acceptance::lzx_compression::{LzxBlocks, LzxSettings};
use acceptance::ole2_document::{Node, ole2_document};
use acceptance::quantum_compression::QuantumMatches;
use acceptance::seven_zip_archive::{
    Archive as SevenArchive, Entry as SevenEntry, Folder as SevenFolder, Method as SevenMethod,
    seven_zip_archive,
};
use acceptance::signed_executable::{Certificate, SignedData, signed_executable};
use acceptance::symbian::{
    Edition as PackageEdition, OldRecord, OldSymbianPackage, Packing, SymbianPackageOfFields,
};
use acceptance::tar_archive::{Entry as TarEntry, tar_archive};
use acceptance::tnef_file::{
    BODY, EMBEDDED_MESSAGE, OBJECT_VALUE, TEXT_VALUE, attachment_properties, data,
    message_properties, message_text, number_property, packed_rich_text, property, property_list,
    recipients, rendering, rich_text_property, title, tnef_file, version,
};
use acceptance::vba_project::{
    CacheNumbers, Module, compressed as vba_compressed, dir_stream, minimal_vba_project_stream,
    vba_project_stream_caching,
};
use acceptance::windows_executable::{WindowsExecutable, WindowsSection, program_with_resources};
use acceptance::word_6_document::{WordBasicMacro, WordVersion, word_document_with_macros};
use acceptance::xz_files::{Check, compressed_xz_file, xz_file};
use acceptance::zip_archive::{Member, zip_archive};

const TEXT: &[u8] = b"Quarterly notes\n\nThe team met on Monday to review the plan.\nAction items:\n  - update the schedule\n  - send the report to finance\n  - book the room for Friday\n";
const CSV: &[u8] = b"id,name,amount\n1,alpha,10.50\n2,beta,7.25\n3,gamma,0.99\n4,delta,120.00\n";
const C_SOURCE: &[u8] =
    b"#include <stdio.h>\n\nint main(void) {\n    printf(\"hello, world\\n\");\n    return 0;\n}\n";

fn hfs_plus_volumes() {
    let zlib = |contents: &[u8]| {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, contents).unwrap();
        encoder.finish().unwrap()
    };
    let (notes, records, source) = (TEXT.repeat(9), CSV.repeat(9), C_SOURCE.repeat(9));
    let lzfse = lzfse_stream(&source, &[BlockKind::PackedWeights], source.len());
    let compressed = |name, method, contents: &[u8], packed| {
        HfsPlusFile::compressed(name, method, contents.len(), packed)
    };
    let ordinary = vec![
        HfsPlusFile::holding("notes.txt", &notes).with_a_resource_fork(&records),
        HfsPlusFile::holding("main.c", &source)
            .with_an_attribute("com.apple.quarantine", Value::InTheRecord(b"0083".to_vec())),
    ];
    let every_method = vec![
        compressed("zlib", 3, &notes, Packed::InTheAttribute(zlib(&notes))),
        compressed(
            "zlib-in-chunks",
            4,
            &records,
            Packed::InTheResourceFork(chunks_in_a_resource(&[zlib(&records)])),
        ),
        compressed(
            "lzvn",
            7,
            &source,
            Packed::InTheAttribute(bare_lzvn(&source)),
        ),
        compressed(
            "lzfse-in-chunks",
            12,
            &source,
            Packed::InTheResourceFork(chunks_between_offsets(&[lzfse])),
        ),
    ];
    let in_pieces = vec![HfsPlusFile::holding("notes.txt", &notes.repeat(40)).in_pieces(12)];
    for (name, files) in [
        ("ordinary_files.dmg", ordinary),
        ("every_compression.dmg", every_method),
        ("a_file_in_pieces.dmg", in_pieces),
    ] {
        let volume = hfs_plus_volume(&HfsPlusVolume::of(files)).bytes;
        let partition = Partition::named("disk image (Apple_HFS : 1)")
            .followed_by(Holding::Stored, volume.len() / SECTOR, volume)
            .terminated();
        let image = apple_disk_image(&DiskImage::of(vec![partition]));
        out("hfs_plus_volume", name, &image.bytes);
    }
}

fn apple_disk_images() {
    let in_sectors = |text: &[u8]| {
        let mut contents = text.repeat(9);
        contents.resize(contents.len().next_multiple_of(SECTOR), 0);
        contents
    };
    let (notes, records, source) = (in_sectors(TEXT), in_sectors(CSV), in_sectors(C_SOURCE));
    let zlib = |contents: &[u8]| {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, contents).unwrap();
        encoder.finish().unwrap()
    };
    let sectors = |contents: &[u8]| contents.len() / SECTOR;
    let ordinary = Partition::named("whole disk (Apple_HFS : 0)")
        .followed_by(Holding::Zlib, sectors(&notes), zlib(&notes))
        .followed_by(Holding::Zeros, 8, Vec::new())
        .followed_by(Holding::Zlib, sectors(&records), zlib(&records))
        .followed_by(Holding::Ignored, 4, Vec::new())
        .followed_by(Holding::Stored, sectors(&source), source.clone())
        .terminated();
    let every_method = [
        (Holding::Adc, &notes, adc_run(&notes)),
        (
            Holding::Bzip2,
            &records,
            acceptance::bzip2_files::bzip2_file(&records),
        ),
        (
            Holding::Lzfse,
            &source,
            lzfse_stream(&source, &[BlockKind::PackedWeights], source.len()),
        ),
        (
            Holding::Lzma,
            &notes,
            compressed_xz_file(&notes, Check::Crc32).unwrap(),
        ),
    ]
    .into_iter()
    .map(|(holding, contents, packed)| {
        Partition::named("one method")
            .followed_by(holding, sectors(contents), packed)
            .terminated()
    })
    .collect();
    let mut with_a_licence = DiskImage::of(vec![ordinary.clone()]);
    with_a_licence.other_resources = vec![("TEXT".to_owned(), TEXT.to_vec())];
    for (name, image) in [
        ("one_partition.dmg", DiskImage::of(vec![ordinary])),
        ("every_method.dmg", DiskImage::of(every_method)),
        ("with_a_licence.dmg", with_a_licence),
    ] {
        out("apple_disk_image", name, &apple_disk_image(&image).bytes);
    }
}

fn disk_images() {
    use iso_9660_image::{Contents, Node, iso_9660_image};
    use udf_image::{PartitionKind, UdfNode, Volume, udf_image};
    out(
        "disk_image",
        "iso9660_two_trees_and_a_boot_image.iso",
        &iso_9660_image(&Contents {
            primary: vec![
                Node::file("README.TXT;1", TEXT),
                Node::directory("DATA", vec![Node::file("RECORDS.CSV;1", CSV)]),
            ],
            joliet: vec![
                Node::file("Read me first.txt", TEXT),
                Node::directory("data", vec![Node::file("records.csv", CSV)]),
                Node::file("main.c", C_SOURCE),
            ],
            boot_image: Some(vec![0x90; 2048]),
            ..Contents::default()
        }),
    );
    for (partition, named) in [
        (PartitionKind::Spared, "spared"),
        (PartitionKind::Virtual, "virtual"),
        (PartitionKind::Metadata, "metadata"),
    ] {
        out(
            "disk_image",
            &format!("udf_{named}_partition.udf"),
            &udf_image(
                Volume {
                    sector_bytes: 512,
                    partition,
                    extended_entries: true,
                    ..Volume::default()
                },
                &[
                    UdfNode::file("Read me first.txt", TEXT),
                    UdfNode::directory("data", vec![UdfNode::file("records.csv", CSV)]),
                ],
            ),
        );
    }
}

fn archives() {
    out(
        "zip",
        "mixed_members.zip",
        &zip_archive(&[
            Member::stored(
                "README.txt",
                b"A small archive with stored and deflated members.\n",
            ),
            Member::deflated("docs/notes.txt", TEXT),
            Member::stored("data/records.csv", CSV),
            Member::deflated("src/main.c", C_SOURCE),
            Member::stored("binary.dat", &(0u8..64).collect::<Vec<_>>()),
        ]),
    );
    out(
        "tar",
        "mixed_entries.tar",
        &tar_archive(&[
            TarEntry::of_type("docs/", b'5', b""),
            TarEntry::file("docs/notes.txt", TEXT),
            TarEntry::file("data.csv", CSV),
            TarEntry::file("src/main.c", C_SOURCE),
            TarEntry::of_type("latest.txt", b'2', b""),
        ]),
    );
    out(
        "xz",
        "lzma2_compressed_crc64.xz",
        &compressed_xz_file(TEXT, Check::Crc64).unwrap(),
    );
    out("xz", "stored_chunk_crc32.xz", &xz_file(TEXT, Check::Crc32));
    out(
        "bzip2",
        "builder_notes.txt.bz2",
        &acceptance::bzip2_files::bzip2_file(TEXT),
    );
    let folders = [
        SevenFolder::of(SevenMethod::Copy),
        SevenFolder::of(SevenMethod::Lzma),
        SevenFolder::of(SevenMethod::Lzma2),
    ];
    let seven = SevenArchive::new(
        &folders,
        vec![
            SevenEntry::directory("docs"),
            SevenEntry::file("docs/notes.txt", TEXT, 0),
            SevenEntry::file("data.csv", CSV, 1),
            SevenEntry::file("src/main.c", C_SOURCE, 2),
            SevenEntry::empty_file("empty.txt"),
        ],
    );
    out(
        "7z",
        "copy_lzma_lzma2.7z",
        &seven_zip_archive(&seven).unwrap().bytes,
    );
    let more = [
        SevenFolder::of(SevenMethod::Deflate),
        SevenFolder::of(SevenMethod::Ppmd {
            memory: acceptance::seven_zip_archive::PPMD_MEMORY,
        }),
    ];
    let seven2 = SevenArchive::new(
        &more,
        vec![
            SevenEntry::file("notes.txt", TEXT, 0),
            SevenEntry::file("data.csv", CSV, 1),
        ],
    );
    out(
        "7z",
        "deflate_ppmd.7z",
        &seven_zip_archive(&seven2).unwrap().bytes,
    );
    let files = |names: &[(&str, &[u8])]| {
        names
            .iter()
            .map(|(n, c)| CabFile::new(n, c))
            .collect::<Vec<_>>()
    };
    out(
        "cabinet",
        "stored_and_mszip.cab",
        &cabinet(&[
            CabFolder::of(
                CabCompression::Stored,
                files(&[("readme.txt", b"stored in a cabinet\n"), ("data.csv", CSV)]),
            ),
            CabFolder::of(
                CabCompression::Mszip,
                files(&[("notes.txt", TEXT), ("main.c", C_SOURCE)]),
            ),
        ])
        .unwrap(),
    );
    out(
        "cabinet",
        "lzx.cab",
        &cabinet(&[CabFolder::of(
            CabCompression::lzx(15, LzxBlocks::Verbatim),
            files(&[("notes.txt", TEXT), ("data.csv", CSV)]),
        )])
        .unwrap(),
    );
    out(
        "cabinet",
        "quantum.cab",
        &cabinet(&[CabFolder::of(
            CabCompression::quantum(10, QuantumMatches::WithinTheWindow),
            files(&[("notes.txt", TEXT), ("data.csv", CSV)]),
        )])
        .unwrap(),
    );
    use egg_archive::{Block, Entry as EggEntry, egg_archive, solid_egg_archive};
    out(
        "egg",
        "stored_deflated_and_bzip2.egg",
        &egg_archive(&[
            EggEntry::stored("notes.txt", TEXT).commented(b"kept as it is"),
            EggEntry::deflated("data.csv", CSV),
            EggEntry::of(
                "more.txt",
                vec![
                    Block::packed_as(2, TEXT, acceptance::bzip2_files::bzip2_file(TEXT)),
                    Block::stored(CSV),
                ],
            ),
        ]),
    );
    out(
        "egg",
        "solid.egg",
        &solid_egg_archive(
            &[("notes.txt", TEXT), ("data.csv", CSV)],
            &[Block::deflated(&[TEXT, CSV].concat())],
        ),
    );
    use alz_archive::{Entry as AlzEntry, alz_archive, blocks_as_alz_holds_them};
    let bzip2 = blocks_as_alz_holds_them(&acceptance::bzip2_files::bzip2_file(TEXT));
    out(
        "alz",
        "stored_bzip2_and_deflated.alz",
        &alz_archive(&[
            AlzEntry::directory("folder"),
            AlzEntry::stored("folder\\notes.txt", TEXT),
            AlzEntry::packed_as("more.txt", 1, TEXT, bzip2),
            AlzEntry::deflated("data.csv", CSV),
        ]),
    );
    apple_disk_images();
    use lha_archive::{Entry as LhaEntry, lha_archive};
    out(
        "lha",
        "stored_and_every_packed_method.lzh",
        &lha_archive(&[
            LhaEntry::stored("notes.txt", TEXT),
            LhaEntry::compressed("data1.csv", "-lh1-", CSV).at_level(1),
            LhaEntry::compressed("data2.csv", "-lh2-", CSV),
            LhaEntry::compressed("data3.csv", "-lh3-", CSV),
            LhaEntry::compressed("data4.csv", "-lh4-", CSV).at_level(2),
            LhaEntry::compressed("data5.csv", "-lh5-", CSV)
                .at_level(2)
                .extended_by(0x3f, b"kept as it is")
                .with_a_checked_header(),
            LhaEntry::compressed("data6.csv", "-lh6-", CSV).at_level(3),
            LhaEntry::compressed("data7.csv", "-lh7-", CSV).at_level(3),
            LhaEntry::compressed("datax.csv", "-lhx-", CSV),
            LhaEntry::by_lhark("datak.csv", CSV),
            LhaEntry::compressed("datas.csv", "-lzs-", CSV),
            LhaEntry::compressed("data5.lz", "-lz5-", CSV),
            LhaEntry::compressed("more1.txt", "-pm1-", TEXT),
            LhaEntry::compressed("more2.txt", "-pm2-", TEXT),
        ]),
    );
    use arj_archive::{Entry as ArjEntry, arj_archive};
    out(
        "arj",
        "stored_and_every_method.arj",
        &arj_archive(&[
            ArjEntry::stored("notes.txt", TEXT).commented(b"kept as it is"),
            ArjEntry::compressed("data.csv", 1, CSV),
            ArjEntry::compressed("more.txt", 2, TEXT),
            ArjEntry::compressed("more.csv", 3, CSV),
            ArjEntry::compressed("last.txt", 4, TEXT),
        ]),
    );
    use cpio_archive::{Entry as CpioEntry, Variant, cpio_archive};
    for (variant, name) in [
        (Variant::Newc, "newc.cpio"),
        (Variant::Odc, "odc.cpio"),
        (Variant::OldBinaryLittleEndian, "old_binary.cpio"),
    ] {
        out(
            "cpio",
            name,
            &cpio_archive(
                variant,
                &[
                    CpioEntry::directory("docs"),
                    CpioEntry::file("docs/notes.txt", TEXT),
                    CpioEntry::file("data.csv", CSV),
                    CpioEntry::trailer(),
                ],
            ),
        );
    }
    use rar_archive::{Entry as RarEntry, Format, rar_archive};
    out(
        "rar",
        "rar3_stored_and_compressed.rar",
        &rar_archive(
            Format::Rar4,
            &[
                RarEntry::directory("docs"),
                RarEntry::file("docs/readme.txt", b"stored in a RAR 3 archive\n"),
                RarEntry::file("notes.txt", TEXT).packed_as(rar3_compression::compressed(TEXT)),
            ],
        ),
    );
    out(
        "rar",
        "rar5_stored_and_compressed.rar",
        &rar_archive(
            Format::Rar5,
            &[
                RarEntry::directory("docs"),
                RarEntry::file("docs/readme.txt", b"stored in a RAR 5 archive\n"),
                RarEntry::file("notes.txt", TEXT).packed_as(rar5_compression::compressed(TEXT)),
            ],
        ),
    );
    out(
        "rar",
        "rar14_stored.rar",
        &rar14_archive::Archive14::new(&[
            rar14_archive::Entry14::stored("README.TXT", b"stored in a RAR 1.4 archive\n"),
            rar14_archive::Entry14::stored("NOTES.TXT", TEXT),
        ])
        .bytes(),
    );
}

fn help_files() {
    const FIRST_PAGE: &[u8] =
        b"<html><body><h1>Notes</h1><a href=\"next.htm\">next</a></body></html>\r\n";
    const NEXT_PAGE: &[u8] =
        b"<html><body><p>The second page of a small book.</p></body></html>\r\n";
    const CONTENTS: &[u8] =
        b"<ul><li><object type=\"text/sitemap\"><param name=\"Local\" value=\"notes.htm\"></object></ul>\r\n";
    let book = HelpFile::of(&[("/notes.htm", FIRST_PAGE), ("/next.htm", NEXT_PAGE)])
        .with_stored("/contents.hhc", CONTENTS);
    let of_many_pages = (0..12).fold(HelpFile::default(), |help, page| {
        help.with_compressed(
            &format!("/chapter/page{page:02}.htm"),
            format!("<html><body>page {page}</body></html>\r\n").as_bytes(),
        )
    });
    let aligned = book.clone().compressed_by(LzxSettings {
        window_bits: 15,
        blocks: LzxBlocks::Aligned,
        translation_size: Some(1 << 20),
    });
    for (name, help) in [
        ("two_pages.chm", book),
        ("aligned_blocks.chm", aligned),
        (
            "a_directory_with_an_index.chm",
            HelpFile {
                chunk_bytes: 512,
                ..of_many_pages
            },
        ),
    ] {
        out("help_file", name, &help.written().unwrap().bytes);
    }
}

fn word(value: u16) -> [u8; 2] {
    value.to_le_bytes()
}

fn biff(id: u16, data: &[u8]) -> Vec<u8> {
    let mut r = id.to_le_bytes().to_vec();
    r.extend(word(data.len() as u16));
    r.extend_from_slice(data);
    r
}

fn workbook_stream() -> Vec<u8> {
    let bof = |kind: u16| {
        biff(
            0x0809,
            &[
                word(0x0600).as_slice(),
                &word(kind),
                &word(0x0dbb),
                &word(0x07cc),
                &1u32.to_le_bytes(),
                &6u32.to_le_bytes(),
            ]
            .concat(),
        )
    };
    let strings = ["Region", "North", "South", "Total"];
    let mut sst = Vec::new();
    sst.extend(8u32.to_le_bytes());
    sst.extend((strings.len() as u32).to_le_bytes());
    for s in strings {
        sst.extend(word(s.len() as u16));
        sst.push(0);
        sst.extend(s.as_bytes());
    }
    let font = biff(
        0x0031,
        &[
            word(200).as_slice(),
            &word(0),
            &word(0x7fff),
            &word(400),
            &word(0),
            &[0, 0, 0, 0, 5, 0],
            b"Arial",
        ]
        .concat(),
    );
    let xf = biff(
        0x00e0,
        &[
            0, 0, 0, 0, 0xf5, 0xff, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0x20,
        ],
    );
    let globals = |sheet_at: u32| {
        let mut g = bof(0x0005);
        g.extend(biff(0x0042, &word(0x04b0)));
        g.extend(biff(0x0022, &word(0)));
        g.extend(font.clone());
        g.extend(xf.clone());
        g.extend(biff(0x00fc, &sst));
        let mut sheet = sheet_at.to_le_bytes().to_vec();
        sheet.extend([0, 0, 6, 0]);
        sheet.extend(b"Sheet1");
        g.extend(biff(0x0085, &sheet));
        g.extend(biff(0x000a, &[]));
        g
    };
    let size = globals(0).len() as u32;
    let mut book = globals(size);
    book.extend(bof(0x0010));
    book.extend(biff(0x0200, &[0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 3, 0, 0, 0]));
    for (row, col, index) in [(0u16, 0u16, 0u32), (0, 1, 1), (0, 2, 2), (0, 3, 3)] {
        book.extend(biff(
            0x00fd,
            &[
                word(row).as_slice(),
                &word(col),
                &word(15),
                &index.to_le_bytes(),
            ]
            .concat(),
        ));
    }
    for (row, col, value) in [(1u16, 1u16, 120.5f64), (1, 2, 98.25), (1, 3, 218.75)] {
        book.extend(biff(
            0x0203,
            &[
                word(row).as_slice(),
                &word(col),
                &word(15),
                &value.to_le_bytes(),
            ]
            .concat(),
        ));
    }
    book.extend(biff(0x000a, &[]));
    book
}

fn summary_information() -> Vec<u8> {
    let mut s = vec![0xfe, 0xff, 0, 0, 0x0a, 0, 2, 0];
    s.extend([0u8; 16]);
    s.extend(1u32.to_le_bytes());
    s.extend([
        0xe0, 0x85, 0x9f, 0xf2, 0xf9, 0x4f, 0x68, 0x10, 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3,
        0xd9,
    ]);
    s.extend(48u32.to_le_bytes());
    s.extend(24u32.to_le_bytes());
    s.extend(1u32.to_le_bytes());
    s.extend(2u32.to_le_bytes());
    s.extend(20u32.to_le_bytes());
    s.extend(0x1eu32.to_le_bytes());
    s.extend(9u32.to_le_bytes());
    s.extend(b"Seed doc\0\0\0\0");
    s
}

fn word_stream() -> (Vec<u8>, Vec<u8>) {
    let text = b"Hello from a small Word document.\rSecond paragraph.\r";
    let mut fib = vec![0u8; 0x200];
    fib[0..2].copy_from_slice(&0xa5ecu16.to_le_bytes());
    fib[2..4].copy_from_slice(&0x00c1u16.to_le_bytes());
    fib[0x0a..0x0c].copy_from_slice(&0x0200u16.to_le_bytes());
    fib[0x18..0x1c].copy_from_slice(&0x200u32.to_le_bytes());
    fib[0x1c..0x20].copy_from_slice(&(0x200 + text.len() as u32).to_le_bytes());
    let mut stream = fib;
    stream.extend_from_slice(text);
    (stream, vec![0u8; 0x40])
}

fn vba_storage(source: &[u8]) -> Node {
    let module = Module {
        name: "Module1".to_owned(),
        source: source.to_vec(),
    };
    Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &minimal_vba_project_stream()),
            Node::stream("dir", &vba_compressed(&dir_stream("VBAProject", &[module]))),
            Node::stream("Module1", &vba_compressed(source)),
        ],
    )
}

fn ole2() {
    let large: Vec<u8> = TEXT.iter().cycle().take(5000).copied().collect();
    out(
        "ole2",
        "plain_streams.ole",
        &ole2_document(&[
            Node::stream("\u{5}SummaryInformation", &summary_information()),
            Node::stream("Contents", &large),
            Node::storage(
                "Inner",
                vec![Node::stream("Deep", b"a small stream in a storage\n")],
            ),
            Node::stream("Tiny", b"tiny"),
        ]),
    );
    let (word_doc, table) = word_stream();
    let source = b"Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n    MsgBox \"Hello World\"\r\nEnd Sub\r\n";
    out(
        "ole2",
        "word_document.doc",
        &ole2_document(&[
            Node::stream("\u{5}SummaryInformation", &summary_information()),
            Node::stream("WordDocument", &word_doc),
            Node::stream("1Table", &table),
        ]),
    );
    out("ole2", "word_with_vba_project.doc", &ole2_document(&[
        Node::stream("\u{5}SummaryInformation", &summary_information()),
        Node::stream("WordDocument", &word_doc),
        Node::stream("1Table", &table),
        Node::storage("Macros", vec![
            vba_storage(source),
            Node::stream("PROJECT", b"ID=\"{00000000-0000-0000-0000-000000000000}\"\r\nModule=Module1\r\nName=\"VBAProject\"\r\n"),
        ]),
    ]));
    out(
        "ole2",
        "excel_workbook_biff8.xls",
        &ole2_document(&[
            Node::stream("\u{5}SummaryInformation", &summary_information()),
            Node::stream("Workbook", &workbook_stream()),
        ]),
    );
    out(
        "ole2",
        "excel_workbook_with_vba.xls",
        &ole2_document(&[
            Node::stream("Workbook", &workbook_stream()),
            vba_storage(source),
        ]),
    );
    out(
        "ole2",
        "project_with_a_performance_cache.doc",
        &project_with_a_performance_cache(source),
    );
    out(
        "ole2",
        "word_6_document_with_macros.doc",
        &word_6_document_with_macros(),
    );
}

fn project_with_a_performance_cache(source: &[u8]) -> Vec<u8> {
    let cache = vba_project_stream_caching(
        CacheNumbers::LittleEndian,
        &[("Module1", 0), ("Module2", 0)],
    );
    ole2_document(&[Node::storage(
        "VBA",
        vec![
            Node::stream("_VBA_PROJECT", &cache),
            Node::stream("Module1", &vba_compressed(source)),
            Node::stream("Module2", &vba_compressed(TEXT)),
        ],
    )])
}

fn word_6_document_with_macros() -> Vec<u8> {
    let macros = [(TEXT, 0x5a), (CSV, 0)].map(|(text, key)| WordBasicMacro {
        text: text.to_vec(),
        key,
    });
    let stream = word_document_with_macros(WordVersion::Six, &[0x05, 0, 0], &macros);
    ole2_document(&[Node::stream("WordDocument", &stream)])
}

fn rtf() {
    use acceptance::rtf_document::{embedding, hex, ole1_object, package};
    out(
        "rtf",
        "embedded_package.rtf",
        &embedding(&hex(&ole1_object(
            b"Package\0",
            &package("hello.txt", b"hello from a packaged file\n"),
        ))),
    );
}

fn onenote() {
    use acceptance::onenote_file::{section_on_disk, section_saved_online};
    let files = [TEXT, CSV, C_SOURCE];
    out("onenote", "on_a_disk.one", &section_on_disk(&files).bytes);
    out("onenote", "saved_online.one", &section_saved_online(&files));
}

fn xar_archives() {
    use acceptance::xar_archive::{Members, Method};
    let files = [
        (Method::Zlib, TEXT),
        (Method::LzmaAlone, CSV),
        (Method::Stored, TEXT),
        (Method::Bzip2, CSV),
    ];
    let members = Members::holding(&files).unwrap();
    out("xar", "archive.xar", &members.archive().unwrap());
}

fn nsis_installers() {
    use acceptance::nullsoft_installers::{Method, installer, solid_installer};
    let files = [TEXT, CSV, C_SOURCE, TEXT];
    let tiny: Vec<Vec<u8>> = (0..32)
        .map(|number| format!("file {number}").into_bytes())
        .collect();
    let tiny: Vec<&[u8]> = tiny.iter().map(Vec::as_slice).collect();
    let empty_among_them: [&[u8]; 6] = [TEXT, b"", CSV, b"", b"", C_SOURCE];
    for (name, method) in [
        ("stored", Method::Stored),
        ("deflated", Method::Deflate),
        ("stored_by_lengths", Method::DeflateStoredByLengthsAlone),
        ("bzip2", Method::Bzip2),
        ("lzma", Method::USUAL_LZMA),
        (
            "filtered_lzma",
            Method::LzmaBehindAFilterByte { is_filtered: true },
        ),
    ] {
        out(
            "nsis",
            &format!("{name}.nsis"),
            &installer(&files, method).unwrap(),
        );
        out(
            "nsis",
            &format!("solid_{name}.nsis"),
            &solid_installer(&files, method).unwrap(),
        );
    }
    out(
        "nsis",
        "empty_blocks.nsis",
        &installer(&empty_among_them, Method::Deflate).unwrap(),
    );
    out(
        "nsis",
        "solid_empty_blocks.nsis",
        &solid_installer(&empty_among_them, Method::USUAL_LZMA).unwrap(),
    );
    out(
        "nsis",
        "tiny_files.nsis",
        &installer(&tiny, Method::Deflate).unwrap(),
    );
    out(
        "nsis",
        "solid_tiny_files.nsis",
        &solid_installer(&tiny, Method::Bzip2).unwrap(),
    );
}

fn xml_documents() {
    use acceptance::xml_document::Language;
    for (name, language) in [
        ("word_2003.xml", Language::Word),
        ("hangul.hml", Language::Hangul),
        ("package.xdp", Language::Package),
    ] {
        let files = [b"%PDF-1.4 a small file\n".as_slice(), TEXT, CSV];
        out("xml_documents", name, &language.document_holding(&files));
    }
}

fn pdf_encrypted() {
    use encrypted_pdf::{Handler, Part, enciphered_for_a_crypt_filter, encrypted_pdf};
    let parts = [
        Part::Plain(b"<< /Type /Catalog /Pages 2 0 R >>"),
        Part::Plain(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        Part::Plain(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>"),
        Part::Stream {
            dictionary: "",
            data: b"BT /F1 12 Tf 20 100 Td (Hello) Tj ET",
        },
    ];
    out(
        "pdf",
        "encrypted_rc4_revision3.pdf",
        &encrypted_pdf(Handler::Rc4OfRevision3, b"", &parts),
    );
    out(
        "pdf",
        "encrypted_aes_revision6.pdf",
        &encrypted_pdf(Handler::AesOfRevision6, b"", &parts),
    );
    let method = Handler::AesOfRevision4;
    let content =
        enciphered_for_a_crypt_filter(method, method, 2, b"a file attached to a document");
    let attached = [
        format!(
            "<< /Type /EmbeddedFile /Filter /Crypt /DecodeParms <</Name/StdCF>> /Length {} >>\nstream\n",
            content.len()
        )
        .as_bytes(),
        &content,
        b"\nendstream",
    ]
    .concat();
    out(
        "pdf",
        "crypt_filter_of_a_stream.pdf",
        &encrypted_pdf(
            method,
            b"",
            &[Part::Plain(b"<< /Type /Catalog >>"), Part::Plain(&attached)],
        ),
    );
}

fn pictures() {
    let f = pictures::study_fixtures();
    out("pictures", "builder_rgb8.png", &f["png-rgb8-7x5.png"]);
    out(
        "pictures",
        "builder_small_frame.gif",
        &f["gif-small-frame-96x64.gif"],
    );
    let j = jpegs::jpeg_fixtures();
    out("pictures", "builder_420.jpg", &j["jpeg-420-96x64.jpg"]);
    out("pictures", "builder_grey.jpg", &j["jpeg-grey-96x64.jpg"]);
    let b = bmps::bmp_fixtures();
    out(
        "pictures",
        "builder_rgb24.bmp",
        &b["bmp-rgb24-odd-37x23.bmp"],
    );
    out("pictures", "builder_rle4.bmp", &b["bmp-rle4-odd-37x23.bmp"]);
    let t = tiffs::tiff_fixtures();
    out(
        "pictures",
        "builder_tiles.tif",
        &t["tiff-rgb8-tiles-16-cropped-37x23.tif"],
    );
}

fn packers() {
    use mew_packed::Mew;
    let fsg_payload = fsg_packed::marked_text();
    out(
        "packed_executable",
        "fsg_2_0.exe",
        &fsg_packed::Fsg20::of(fsg_packed::stream(&fsg_payload)).bytes(),
    );
    out(
        "packed_executable",
        "fsg_1_33.exe",
        &fsg_packed::Fsg133::of(std::slice::from_ref(&fsg_payload)).bytes(),
    );
    out(
        "packed_executable",
        "nspack.exe",
        &nspack_packed::Nspack::of(&nspack_packed::marked_text()).bytes(),
    );
    out(
        "packed_executable",
        "mew.exe",
        &Mew::of(&[(0x1000, mew_packed::marked_text().as_slice())]).bytes(),
    );
    let pick = |cases: Vec<(&'static str, Vec<u8>)>, name: &str| {
        cases.into_iter().find(|(n, _)| *n == name).unwrap().1
    };
    out(
        "packed_executable",
        "aspack.exe",
        &pick(aspack_packed::every_case(), "s-212"),
    );
    out(
        "packed_executable",
        "petite.exe",
        &pick(petite_packed::every_case(), "s-v21"),
    );
    out(
        "packed_executable",
        "wwpack32.exe",
        &pick(wwpack_packed::every_case(), "s-basic"),
    );
    out(
        "packed_executable",
        "yoda_crypter.exe",
        &pick(yc_packed::every_case(), "s-v1"),
    );
    let (three, calls) = upack_packed::ThreeSections::of(&upack_packed::marked_text(), 3);
    out(
        "packed_executable",
        "upack_three_sections.exe",
        &three.bytes(calls),
    );
    out(
        "packed_executable",
        "upack_two_sections.exe",
        &upack_packed::two_sections_11(&upack_packed::marked_text(), 3),
    );
    out(
        "packed_executable",
        "pespin.exe",
        &pespin_packed::Spin::of(vec![
            pespin_packed::SpinSection::of(&pespin_packed::marked_text()),
            pespin_packed::SpinSection::of(&pespin_packed::unmarked_text()),
        ])
        .bytes(),
    );
    use upx_packed::{Decompressor, NrvStream, UnpackedSection, UpxPacked, nrv_compressed};
    let data = b"program data section, ".repeat(20);
    let sections = [
        UnpackedSection {
            address: 0x1000,
            size_in_memory: 0x800,
            bytes: upack_packed::marked_text(),
        },
        UnpackedSection {
            address: 0x2000,
            size_in_memory: 0x600,
            bytes: data,
        },
    ];
    let plain = upx_packed::unpacked_program(&sections, 0x2000, 0x2200);
    for (name, stream) in [
        ("upx_nrv2b.exe", NrvStream::TwoB),
        ("upx_nrv2e.exe", NrvStream::TwoE),
    ] {
        out(
            "packed_executable",
            name,
            &UpxPacked {
                packed: nrv_compressed(stream, &plain),
                decompressor: Decompressor::Named(stream),
                room_in_memory: 0x3000,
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
            .bytes(),
        );
    }
}

fn executables_from_builders() {
    let exe = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![WindowsSection {
            virtual_address: 0x1000,
            virtual_size: 0x200,
            raw_pointer: 0x400,
            raw_size: 0x200,
        }],
        length: 0x600,
    };
    out("executable", "pe32_bare_one_section.exe", &exe.bytes());
    let cert = Certificate::named("Seed Signer", 7);
    out(
        "executable",
        "pe32_signed.exe",
        &signed_executable(&SignedData::embedding(&[&cert])),
    );
}

fn install_shield() {
    let program = program_with_resources(&[]);
    let texts: [(&str, &[u8]); 3] = [
        ("notes.txt", TEXT),
        ("data.csv", CSV),
        ("src/main.c", C_SOURCE),
    ];
    let encoded: Vec<EncodedFile> = texts
        .iter()
        .map(|(name, contents)| EncodedFile::holding(name, contents))
        .collect();
    out(
        "install_shield",
        "package.exe",
        &[program.as_slice(), &encoded_package(&encoded)].concat(),
    );
    out(
        "install_shield",
        "setup_stream.exe",
        &[program.as_slice(), &setup_stream(&texts)].concat(),
    );
    for (edition, version) in [(Edition::FilesPointedAt, 5), (Edition::FilesInRecords, 6)] {
        for (packed, how) in [
            (InstallShieldPacked::InChunks, "in_chunks"),
            (InstallShieldPacked::AsOneStream, "as_one_stream"),
            (InstallShieldPacked::NotAtAll, "stored"),
        ] {
            let files: Vec<CabinetFile> = texts
                .iter()
                .map(|(name, contents)| CabinetFile::holding(name, contents, packed))
                .collect();
            out(
                "install_shield",
                &format!("version_{version}_{how}.cab"),
                &CabinetSet::in_one_cabinet(edition, &files),
            );
            let set = CabinetSet::of(edition, &files, 150);
            out(
                "install_shield",
                &format!("version_{version}_{how}.exe"),
                &[program.as_slice(), &records(&set.named())].concat(),
            );
        }
    }
}

fn mail_attachments() {
    let embedded = tnef_file(&[version(), message_text(BODY, TEXT)]);
    let object = [EMBEDDED_MESSAGE.as_slice(), &embedded].concat();
    out(
        "mail",
        "message_with_properties_and_attachments.tnef",
        &tnef_file(&[
            version(),
            message_text(BODY, TEXT),
            recipients(&[property_list(&[property(TEXT_VALUE, 0x3001, &[b"A name"])])]),
            message_properties(&property_list(&[
                number_property(0x0e07, 1),
                property(TEXT_VALUE, 0x1000, &[TEXT]),
                rich_text_property(&packed_rich_text(b"{\\rtf1\\ansi\\pard hello, hello\\par}")),
            ])),
            rendering(),
            title(b"records.csv"),
            data(CSV),
            rendering(),
            attachment_properties(&property_list(&[property(
                OBJECT_VALUE,
                0x3701,
                &[&object],
            )])),
        ]),
    );
}

fn binhex() {
    let file = BinHexFile::holding(TEXT, CSV);
    out("binhex", "two_forks.hqx", &file.bytes());
    let mut carriage_returns = BinHexFile::holding(C_SOURCE, b"");
    carriage_returns.line_end = LineEnd::CarriageReturn;
    out("binhex", "data_fork_alone.hqx", &carriage_returns.bytes());
    let two_streams = [
        file.bytes(),
        BinHexFile::holding(CSV, TEXT).stream(),
        b"\n".to_vec(),
    ]
    .concat();
    out("binhex", "two_streams.hqx", &two_streams);
}

fn symbian() {
    let files: [&[u8]; 3] = [TEXT, CSV, C_SOURCE];
    out(
        "symbian",
        "packed.sis",
        &OldSymbianPackage::holding(&files).bytes(),
    );
    let mut stored = OldSymbianPackage::holding(&files);
    stored.packing = Packing::Stored;
    out("symbian", "stored.sis", &stored.bytes());
    let mut first = OldSymbianPackage::holding(&files);
    first.edition = PackageEdition::First;
    out("symbian", "first_version.sis", &first.bytes());
    let mut languages = OldSymbianPackage::holding(&[]);
    languages.languages = 2;
    languages.records = vec![OldRecord::FileForEachLanguage {
        contents: vec![TEXT.to_vec(), CSV.to_vec()],
    }];
    out("symbian", "two_languages.sis", &languages.bytes());
    let mut nested = OldSymbianPackage::holding(&[]);
    nested.records = vec![OldRecord::nested_package(
        &OldSymbianPackage::holding(&files).bytes(),
    )];
    out("symbian", "package_in_a_package.sis", &nested.bytes());
    let mut of_fields = SymbianPackageOfFields::holding(C_SOURCE, &[TEXT, CSV]);
    out("symbian", "packed.sisx", &of_fields.bytes());
    of_fields.packing = Packing::Stored;
    of_fields.units.push(vec![TEXT.to_vec()]);
    out("symbian", "stored_two_units.sisx", &of_fields.bytes());
}

fn main() {
    binhex();
    symbian();
    mail_attachments();
    install_shield();
    archives();
    help_files();
    disk_images();
    hfs_plus_volumes();
    ole2();
    rtf();
    onenote();
    xar_archives();
    nsis_installers();
    xml_documents();
    pdf_encrypted();
    pictures();
    packers();
    executables_from_builders();
}
