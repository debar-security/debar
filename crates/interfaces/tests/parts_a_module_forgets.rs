#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;

use debar_formats::{
    AccountsForItself, FormatModule, LHA_ARCHIVES, ModuleContext, ModuleError, ModuleOutput,
    OLE2_DOCUMENTS, Object, PartSource, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use lha_archive::{Entry, lha_archive};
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
fn a_file_or_comment_of_an_lha_archive_a_module_forgets_is_named_whichever_it_is() {
    const COMMENT: u8 = 0x3f;
    let packed = [
        "-lh0-", "-lh1-", "-lh5-", "-lh7-", "-lzs-", "-lz5-", "-lh2-", "-lh3-", "-lhx-", "-pm1-",
        "-pm2-",
    ];
    for level in [0, 1, 2, 3] {
        let mut entries: Vec<Entry> = (0u32..)
            .zip(packed)
            .map(|(name, method)| {
                Entry::compressed("file", method, &text(name, 2_000)).at_level(level)
            })
            .collect();
        entries.push(Entry::by_lhark("file", &text(99, 3_000)));
        let comment = if level == 0 {
            Entry::directory("folder").with_bytes_beside_the_name(&text(98, 100))
        } else {
            Entry::directory("folder")
                .at_level(level)
                .extended_by(COMMENT, &text(98, 100))
        };
        entries.push(comment);
        each_part_forgotten_is_named(&LHA_ARCHIVES, &lha_archive(&entries), entries.len());
    }
}
