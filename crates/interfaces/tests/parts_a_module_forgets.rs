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
    Accounts, AfterTheWindow, BytesInUse, FormatModule, ModuleContext, ModuleError, ModuleOutput,
    OLE2_DOCUMENTS, Object, ObjectWindow, PartSource, Stage,
};
use debar_image::ObjectKind;
use debar_platform::input::InputError;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use ole2_document::{Node, ole2_document};
use ole2_scans::scanned_by;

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

    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        OLE2_DOCUMENTS.bytes_in_use(object, accounts, each)
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            if !matches!(
                output,
                Some(ModuleOutput::Part(_) | ModuleOutput::Settling { .. })
            ) {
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

#[test]
fn a_stream_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 6_000, 512, 4_096, 9_001, 64, 130];
    let streams: Vec<Node> = (0u32..)
        .zip(lengths)
        .map(|(name, length)| Node::stream(&format!("Stream{name}"), &text(name, length)))
        .collect();
    let document = ole2_document(&streams);

    let whole = scanned(&document, None);
    assert_eq!(whole.verdict, Verdict::NothingFound);
    assert_eq!(whole.not_scanned, []);

    for the_part in 0..lengths.len() {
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
