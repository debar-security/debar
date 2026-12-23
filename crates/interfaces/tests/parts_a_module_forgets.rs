#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "../../../acceptance/tests/builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;

use debar_formats::{
    ALZ_ARCHIVES, AccountsForItself, EGG_ARCHIVES, FormatModule, ModuleContext, ModuleError,
    ModuleOutput, OLE2_DOCUMENTS, Object, PartSource, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use ole2_document::{Node, ole2_document};
use scans_by_one_module::scanned_by;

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
fn a_file_or_text_of_an_egg_archive_a_module_forgets_is_named_whichever_it_is() {
    let mut archive = egg_archive::head();
    for name in 0u32..4 {
        let contents = text(name, 30_000);
        let entry = if name.is_multiple_of(2) {
            egg_archive::Entry::stored("file", &contents)
        } else {
            egg_archive::Entry::deflated("file", &contents)
        };
        archive.extend_from_slice(&entry.bytes());
    }
    let with_a_comment = egg_archive::Entry::stored("last", &text(4, 400)).commented(&text(5, 200));
    archive.extend_from_slice(&with_a_comment.bytes());
    archive.extend_from_slice(&egg_archive::comment(&text(6, 300)));
    archive.extend_from_slice(&egg_archive::END_MARK);
    each_part_forgotten_is_named(&EGG_ARCHIVES, &archive, 7);
}

#[test]
fn a_file_of_a_solid_egg_archive_a_module_forgets_is_named_whichever_it_is() {
    let files = [text(0, 9_000), text(1, 70), text(2, 30_000)];
    let run = files.concat();
    let named: Vec<(&str, &[u8])> = files.iter().map(|file| ("file", file.as_slice())).collect();
    let blocks: Vec<egg_archive::Block> = run
        .chunks(10_000)
        .map(egg_archive::Block::deflated)
        .collect();
    let archive = egg_archive::solid_egg_archive(&named, &blocks);
    each_part_forgotten_is_named(&EGG_ARCHIVES, &archive, files.len());
}

#[test]
fn a_file_of_an_alz_archive_a_module_forgets_is_named_whichever_it_is() {
    let entries: Vec<alz_archive::Entry> = (0u32..6)
        .map(|name| {
            let contents = text(name, 20_000);
            if name.is_multiple_of(2) {
                alz_archive::Entry::stored("file", &contents)
            } else {
                alz_archive::Entry::deflated("file", &contents)
            }
        })
        .collect();
    let archive = alz_archive::alz_archive(&entries);
    each_part_forgotten_is_named(&ALZ_ARCHIVES, &archive, entries.len());
}
