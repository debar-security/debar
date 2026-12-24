#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/seven_zip_archive.rs"]
#[allow(dead_code)]
mod seven_zip_archive;
#[path = "../../../acceptance/src/szdd_file.rs"]
#[allow(dead_code)]
mod szdd_file;

use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput, OLE2_DOCUMENTS,
    Object, PartSource, SEVEN_ZIP_ARCHIVES, SZDD_FILES, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use ole2_document::{Node, ole2_document};
use scans_by_one_module::scanned_by;
use seven_zip_archive::{Archive, Branches, Entry, Folder, Method, PPMD_MEMORY, seven_zip_archive};
use szdd_file::{NO_LETTER, Token, compressed, data_of, szdd_file, tokens_with_copies};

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
fn a_reading_of_an_szdd_file_a_module_forgets_is_named_whichever_it_is() {
    let contents = text(0, 6_000);
    let read_alike = compressed(NO_LETTER, &contents);
    let for_debar_alone = compressed(b'l', &contents);
    let a_copy_of_spaces = szdd_file(
        NO_LETTER,
        6_005,
        &data_of(
            &[
                vec![Token::Copy {
                    back: 100,
                    length: 5,
                }],
                tokens_with_copies(&contents),
            ]
            .concat(),
        ),
    );
    for (file, readings) in [(read_alike, 1), (for_debar_alone, 1), (a_copy_of_spaces, 2)] {
        each_part_forgotten_is_named(&SZDD_FILES, &file, readings);
    }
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
