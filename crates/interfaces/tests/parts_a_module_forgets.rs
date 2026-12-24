#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/szdd_file.rs"]
#[allow(dead_code)]
mod szdd_file;

use debar_formats::{
    ARJ_ARCHIVES, AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput,
    OLE2_DOCUMENTS, Object, PartSource, SZDD_FILES, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use ole2_document::{Node, ole2_document};
use scans_by_one_module::scanned_by;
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
fn a_file_or_text_of_an_arj_archive_a_module_forgets_is_named_whichever_it_is() {
    let mut archive = arj_archive::main_header(&text(9, 300));
    for (name, method) in (0u32..).zip([0, 1, 2, 3, 4]) {
        let entry = arj_archive::Entry::compressed("file", method, &text(name, 30_000));
        archive.extend_from_slice(&entry.bytes());
    }
    let with_texts = arj_archive::Entry::stored("last", &text(5, 400))
        .commented(&text(6, 200))
        .extended_by(&text(7, 100));
    archive.extend_from_slice(&with_texts.bytes());
    archive.extend_from_slice(&arj_archive::END_MARK);
    each_part_forgotten_is_named(&ARJ_ARCHIVES, &archive, 9);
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
