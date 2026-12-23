#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/hangul3_document.rs"]
#[allow(dead_code)]
mod hangul3_document;
#[path = "../../../acceptance/src/hangul_document.rs"]
#[allow(dead_code)]
mod hangul_document;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/ole2_scans.rs"]
#[allow(dead_code)]
mod ole2_scans;

use debar_formats::{
    AccountsForItself, FormatModule, HANGUL_3_DOCUMENTS, ModuleContext, ModuleError, ModuleOutput,
    OLE2_DOCUMENTS, Object, PartSource, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use hangul_document::{COMPRESSED, document_information, header, raw_deflate};
use hangul3_document::{
    Hangul3Document, LINK_MACRO_BYTES, OLE2_BLOCK, PRESENTATION_BLOCK, PREVIEW_PICTURE_BLOCK,
    background_picture, block, body, checksum_and_length, drawing, links, paragraph, picture,
};
use ole2_document::{Node, ole2_document};
use ole2_scans::scanned_by;

const PARTS_OF_THE_HANGUL_DOCUMENT: usize = 8;
const PARTS_OF_THE_HANGUL_3_DOCUMENT: usize = 12;
const THE_HISTORY_AS_STORED: usize = 4;

struct Forgetting {
    module: &'static dyn FormatModule,
    the_part: Option<usize>,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    to_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        self.module.kinds()
    }

    fn stage(&self) -> Stage {
        self.module.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        self.module.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: self.module.open(object, context)?,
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

fn scanned(
    module: &'static dyn FormatModule,
    document: &[u8],
    the_part: Option<usize>,
) -> ScanReport {
    scanned_by(&Forgetting { module, the_part }, document, None)
}

#[test]
fn a_stream_a_module_forgets_is_named_whichever_it_is() {
    let lengths = [70, 6_000, 512, 4_096, 9_001, 64, 130];
    let streams: Vec<Node> = (0u32..)
        .zip(lengths)
        .map(|(name, length)| Node::stream(&format!("Stream{name}"), &text(name, length)))
        .collect();
    assert_eq!(
        silent_when_forgotten(&OLE2_DOCUMENTS, &ole2_document(&streams), lengths.len()),
        []
    );
}

#[test]
fn a_stream_of_a_hangul_document_a_module_forgets_is_named_whichever_it_is() {
    let compressed = |name: u32, length: usize| raw_deflate(&text(name, length));
    let document = ole2_document(&[
        Node::stream("FileHeader", &header(COMPRESSED)),
        Node::stream("DocInfo", &raw_deflate(&document_information(&[0x1a]))),
        Node::storage(
            "BodyText",
            vec![
                Node::stream("Section0", &compressed(1, 90_000)),
                Node::stream("Section1", &[compressed(2, 3_000), text(3, 70)].concat()),
            ],
        ),
        Node::storage(
            "DocHistory",
            vec![Node::stream("VersionLog0", &compressed(4, 9_000))],
        ),
        Node::storage(
            "BinData",
            vec![Node::stream("BIN001A.txt", &text(5, 5_000))],
        ),
    ]);

    assert_eq!(
        silent_when_forgotten(&OLE2_DOCUMENTS, &document, PARTS_OF_THE_HANGUL_DOCUMENT),
        [THE_HISTORY_AS_STORED]
    );
}

#[test]
fn a_part_of_a_hangul_3_document_a_module_forgets_is_named_whichever_it_is() {
    let link = text(2, LINK_MACRO_BYTES).try_into().unwrap();
    let whole = [
        body(
            &[paragraph(&drawing(&text(3, 90)))],
            &[
                picture(&text(4, 700)),
                block(OLE2_BLOCK, &text(1, 900)),
                links(&[link]),
                block(PRESENTATION_BLOCK, &text(5, 80)),
                background_picture(&text(6, 90)),
            ],
        ),
        text(7, 60),
    ]
    .concat();
    let document = Hangul3Document {
        first_block: text(8, 50),
        behind_the_body: [
            checksum_and_length(&whole),
            block(PREVIEW_PICTURE_BLOCK, &text(9, 300)),
        ]
        .concat(),
        ..Hangul3Document::compressed(whole)
    };

    let silent = silent_when_forgotten(
        &HANGUL_3_DOCUMENTS,
        &document.file(),
        PARTS_OF_THE_HANGUL_3_DOCUMENT,
    );

    assert_eq!(silent, []);
}

fn silent_when_forgotten(
    module: &'static dyn FormatModule,
    document: &[u8],
    parts: usize,
) -> Vec<usize> {
    let whole = scanned(module, document, None);
    assert_eq!(whole.verdict, Verdict::NothingFound);
    assert_eq!(whole.not_scanned, []);
    (0..parts)
        .filter(|the_part| {
            let report = scanned(module, document, Some(*the_part));
            let causes: Vec<_> = report.not_scanned.iter().map(|left| left.cause).collect();
            let named = report.verdict == Verdict::NotWhollyScanned
                && causes == [NotScannedCause::NotAccountedFor];
            assert!(
                named || report.verdict == Verdict::NothingFound,
                "{the_part}: {causes:?}"
            );
            !named
        })
        .collect()
}
