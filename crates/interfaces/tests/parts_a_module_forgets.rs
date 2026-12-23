#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/src/cabinet.rs"]
#[allow(dead_code)]
mod cabinet;
#[path = "../../../acceptance/tests/builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "../../../acceptance/src/lzx_compression.rs"]
#[allow(dead_code)]
mod lzx_compression;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/src/quantum_compression.rs"]
#[allow(dead_code)]
mod quantum_compression;
#[path = "../../../acceptance/tests/builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
#[path = "../../../acceptance/tests/builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;
#[path = "../../../acceptance/tests/builders/rar20_compression.rs"]
#[allow(dead_code)]
mod rar20_compression;
#[path = "../../../acceptance/tests/builders/rar3_compression.rs"]
mod rar3_compression;
#[path = "../../../acceptance/tests/builders/rar3_ppmd_encoding.rs"]
mod rar3_ppmd_encoding;
#[path = "../../../acceptance/tests/builders/rar5_compression.rs"]
mod rar5_compression;
#[path = "../../../acceptance/tests/builders/rar_archive.rs"]
#[allow(dead_code)]
mod rar_archive;
#[path = "../../../acceptance/tests/builders/rar_of_each_version.rs"]
#[allow(dead_code)]
mod rar_of_each_version;
#[path = "../../../acceptance/src/repeated_strings.rs"]
#[allow(dead_code)]
mod repeated_strings;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/seven_zip_archive.rs"]
#[allow(dead_code)]
mod seven_zip_archive;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;

use cpio_archive::{Variant, cpio_archive};
use debar_formats::{
    AccountsForItself, CABINET_ARCHIVES, CPIO_ARCHIVES, FormatModule, ModuleContext, ModuleError,
    ModuleOutput, OLE2_DOCUMENTS, Object, PartSource, RAR_ARCHIVES, SEVEN_ZIP_ARCHIVES, Stage,
    TAR_ARCHIVES,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use lzx_compression::LzxBlocks;
use ole2_document::{Node, ole2_document};
use quantum_compression::QuantumMatches;
use rar_of_each_version::PackedBy;
use rar14_archive::{Archive14, Comment14, Entry14};
use scans_by_one_module::scanned_by;
use seven_zip_archive::{Archive, Branches, Entry, Folder, Method, PPMD_MEMORY, seven_zip_archive};

struct Forgetting {
    by: &'static dyn FormatModule,
    the_part: Option<usize>,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    to_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        self.by.kinds()
    }

    fn stage(&self) -> Stage {
        self.by.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.by.accounts_for_itself()
    }

    fn kind_in_binary_data(&self, first_bytes: &[u8]) -> Option<ObjectKind> {
        self.by.kind_in_binary_data(first_bytes)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: self.by.open(object, context)?,
            to_the_part: self.the_part,
        }))
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            if !output.as_ref().is_some_and(ModuleOutput::hands_a_part_on) {
                return Ok(output);
            }
            match self.to_the_part {
                Some(0) => self.to_the_part = None,
                Some(parts) => {
                    self.to_the_part = Some(parts - 1);
                    return Ok(output);
                }
                None => return Ok(output),
            }
        }
    }
}

fn text(name: u32, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of stream {name}\n").into_bytes())
        .take(length)
        .collect()
}

fn each_part_forgotten_is_named(by: &'static dyn FormatModule, file: &[u8], parts: usize) {
    let scanned = |the_part| -> ScanReport { scanned_by(&Forgetting { by, the_part }, file, None) };
    let whole = scanned(None);
    assert_eq!(whole.verdict, Verdict::NothingFound, "{:?}", whole.limits);
    assert_eq!(whole.not_scanned, []);

    for the_part in 0..parts {
        let report = scanned(Some(the_part));
        assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{the_part}");
        assert_eq!(
            report
                .not_scanned
                .iter()
                .map(|left| left.cause)
                .collect::<Vec<_>>(),
            [NotScannedCause::NotAccountedFor],
            "{the_part}"
        );
    }
    let past_the_last = scanned(Some(parts));
    assert_eq!(past_the_last.verdict, Verdict::NothingFound);
}

#[test]
fn a_stream_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 6_000, 512, 4_096, 9_001, 64, 130];
    let streams: Vec<Node> = (0u32..)
        .zip(lengths)
        .map(|(name, length)| Node::stream(&format!("Stream{name}"), &text(name, length)))
        .collect();
    each_part_forgotten_is_named(&OLE2_DOCUMENTS, &ole2_document(&streams), lengths.len());
}

#[test]
fn a_file_of_a_7z_archive_a_module_forgets_is_named_whichever_it_is() {
    let methods = [
        Folder::of(Method::Copy),
        Folder::of(Method::Lzma),
        Folder::of(Method::LzmaEndingInAMarker),
        Folder::of(Method::Lzma2),
        Folder::of(Method::Ppmd {
            memory: PPMD_MEMORY,
        }),
        Folder::with_branches(Method::Lzma, Branches::X86),
        Folder::with_branches(Method::Lzma2, Branches::Arm),
        Folder::with_branches(Method::Lzma, Branches::X86InFourStreams),
    ];
    let lengths = [70, 6_000, 90_000];
    for method in methods {
        for encoded_header in [false, true] {
            let entries = (0u32..)
                .zip(lengths.iter().chain(&lengths[..1]))
                .map(|(number, length)| {
                    let folder = usize::from(number == 3);
                    Entry::file(&format!("file{number}"), &text(number, *length), folder)
                })
                .collect();
            let archive = Archive::new(&[method, method], entries);
            let archive = if encoded_header {
                archive.with_an_encoded_header(Method::Lzma)
            } else {
                archive
            };
            each_part_forgotten_is_named(
                &SEVEN_ZIP_ARCHIVES,
                &seven_zip_archive(&archive).unwrap().bytes,
                lengths.len() + 1,
            );
        }
    }
}

#[test]
fn a_file_or_comment_of_a_rar_archive_a_module_forgets_is_named_whichever_it_is() {
    let comment = text(9, 400);
    let files = [70, 6_000, 512, 9_001];
    let files: Vec<Vec<u8>> = (0u32..)
        .zip(files)
        .map(|(name, length)| text(name, length))
        .collect();
    let borrowed: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    for packed_by in PackedBy::ALL {
        let archive = packed_by.archive(&borrowed).with_comment(&comment);
        each_part_forgotten_is_named(&RAR_ARCHIVES, &archive.bytes(), files.len() + 1);
    }

    for solid in [false, true] {
        let mut writer = rar15_compression::Writer::new();
        let entries: Vec<Entry14> = files
            .iter()
            .map(|contents| {
                if !solid {
                    writer = rar15_compression::Writer::new();
                }
                Entry14::stored("file", contents)
                    .packed_as(writer.entry(&rar15_compression::literals(contents)))
            })
            .collect();
        let archive = Archive14::new(&entries)
            .behind(b"")
            .with_comment(Comment14::Stored(comment.clone()));
        let archive = if solid {
            archive.marked_as_solid()
        } else {
            archive
        };
        each_part_forgotten_is_named(&RAR_ARCHIVES, &archive.bytes(), files.len() + 1);
    }
}

#[test]
fn a_file_of_a_tar_or_what_follows_its_end_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 6_000, 512, 9_001];
    for standard in [true, false] {
        let entries: Vec<tar_archive::Entry> = (0u32..)
            .zip(lengths)
            .map(|(name, length)| {
                let entry = tar_archive::Entry::file(&format!("file{name}"), &text(name, length));
                if standard {
                    entry
                } else {
                    entry.without_magic()
                }
            })
            .collect();
        let mut archive = tar_archive::tar_archive(&entries);
        each_part_forgotten_is_named(&TAR_ARCHIVES, &archive, lengths.len());
        archive.extend(text(9, 700));
        each_part_forgotten_is_named(&TAR_ARCHIVES, &archive, lengths.len() + 1);
    }
}

#[test]
fn an_entry_of_a_cpio_or_what_follows_its_end_a_module_forgets_is_named_whichever_it_is() {
    const FIFO: u32 = 0o010_644;
    let lengths = [70, 6_000, 513, 9_001];
    for variant in Variant::ALL {
        let entries: Vec<cpio_archive::Entry> = (0u32..)
            .zip(lengths)
            .map(|(name, length)| {
                let entry = cpio_archive::Entry::file(&format!("file{name}"), &text(name, length));
                if name == 2 {
                    entry.with_mode(FIFO)
                } else {
                    entry
                }
            })
            .collect();
        let mut archive = cpio_archive(variant, &entries);
        each_part_forgotten_is_named(&CPIO_ARCHIVES, &archive, lengths.len());
        archive.resize(archive.len() + 512, 0);
        archive.extend(text(9, 700));
        each_part_forgotten_is_named(&CPIO_ARCHIVES, &archive, lengths.len() + 1);
    }
}

#[test]
fn a_file_of_a_cabinet_or_what_follows_it_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 40_000, 512, 9_001];
    for compression in [
        cabinet::Compression::Stored,
        cabinet::Compression::Mszip,
        cabinet::Compression::lzx(15, LzxBlocks::Verbatim),
        cabinet::Compression::quantum(15, QuantumMatches::WithinTheWindow),
    ] {
        let files: Vec<cabinet::File> = (0u32..)
            .zip(lengths)
            .map(|(name, length)| cabinet::File::new(&format!("file{name}"), &text(name, length)))
            .collect();
        let folders = [
            cabinet::Folder::of(compression, files.clone()),
            cabinet::Folder::of(compression, files),
        ];
        let mut archive = cabinet::cabinet(&folders).unwrap();
        let files = 2 * lengths.len();
        each_part_forgotten_is_named(&CABINET_ARCHIVES, &archive, files);
        archive.extend(text(9, 700));
        each_part_forgotten_is_named(&CABINET_ARCHIVES, &archive, files + 1);
    }
}
