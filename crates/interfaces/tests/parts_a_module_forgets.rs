#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/ole2_scans.rs"]
#[allow(dead_code)]
mod ole2_scans;

use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput, OLE2_DOCUMENTS,
    Object, PartSource, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use ole2_document::{Node, directory_entry_offset, ole2_document_with_layout, sector_offset};
use ole2_scans::scanned_by;

const END_OF_CHAIN: u32 = 0xffff_fffe;

struct Forgetting {
    the_part: Option<usize>,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    to_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        OLE2_DOCUMENTS.kinds()
    }

    fn stage(&self) -> Stage {
        OLE2_DOCUMENTS.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        OLE2_DOCUMENTS.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: OLE2_DOCUMENTS.open(object, context)?,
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

fn scanned(document: &[u8], the_part: Option<usize>) -> ScanReport {
    scanned_by(&Forgetting { the_part }, document, None)
}

const START_AT: usize = 116;
const LENGTHS: [usize; 7] = [70, 6_000, 512, 4_096, 9_001, 64, 130];
const FIRST_LARGE_STREAM: usize = 2;

fn number_at(document: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(document[at..at + 4].try_into().unwrap())
}

fn document_and_one_whose_small_sector_stream_runs_on_into_a_large_stream() -> [Vec<u8>; 2] {
    let streams: Vec<Node> = (0u32..)
        .zip(LENGTHS)
        .map(|(name, length)| Node::stream(&format!("Stream{name}"), &text(name, length)))
        .collect();
    let (document, layout) = ole2_document_with_layout(&streams);
    let start_of = |entry| number_at(&document, directory_entry_offset(layout, entry) + START_AT);
    let next_of =
        |sector: u32| sector_offset(layout.first_fat_sector) + usize::try_from(sector).unwrap() * 4;
    let mut last = start_of(0);
    while number_at(&document, next_of(last)) != END_OF_CHAIN {
        last = number_at(&document, next_of(last));
    }
    let mut runs_on = document.clone();
    runs_on[next_of(last)..][..4].copy_from_slice(&start_of(FIRST_LARGE_STREAM).to_le_bytes());
    [document, runs_on]
}

#[test]
fn a_stream_a_module_forgets_is_named_whichever_it_is() {
    for document in document_and_one_whose_small_sector_stream_runs_on_into_a_large_stream() {
        let whole = scanned(&document, None);
        assert_eq!(whole.verdict, Verdict::NothingFound);
        assert_eq!(whole.not_scanned, []);

        for the_part in 0..LENGTHS.len() {
            let report = scanned(&document, Some(the_part));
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
    }
}
