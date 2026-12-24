#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "../../../acceptance/src/onenote_file.rs"]
#[allow(dead_code)]
mod onenote_file;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/szdd_file.rs"]
#[allow(dead_code)]
mod szdd_file;

use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, ModuleOutput, OLE2_DOCUMENTS,
    ONENOTE_SECTIONS, Object, PartSource, SZDD_FILES, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use ole2_document::{Node, ole2_document};
use onenote_file::{
    attachment, author, id, image, outline, outline_element, page, section_of, section_on_disk_with,
};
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
fn a_file_in_a_section_kept_on_disk_that_a_module_forgets_is_named_whichever_it_is() {
    let files = [text(0, 70), text(1, 6_000), text(2, 513)];
    let deleted = text(3, 900);
    let section = section_on_disk_with(&[&files[0], &files[1], &files[2]], &[&deleted], &[]);
    each_part_forgotten_is_named(&ONENOTE_SECTIONS, &section.bytes, files.len() + 1);
}

#[test]
fn a_file_or_picture_in_a_section_saved_online_that_a_module_forgets_is_named_whichever_it_is() {
    let [first, second, third, picture] =
        [(0, 70), (1, 6_000), (2, 513), (3, 900)].map(|(name, length)| text(name, length));
    let mut objects = Vec::new();
    objects.extend(attachment(0x20_100, "first.bin", &first));
    objects.extend(attachment(0x20_102, "second.bin", &second));
    objects.extend(attachment(0x20_104, "third.bin", &third));
    objects.extend(image(0x20_106, &picture));
    let held = [0x20_100, 0x20_102, 0x20_104, 0x20_106].map(id).to_vec();
    objects.push(outline(0x20_010, vec![id(0x20_020)]));
    objects.push(outline_element(0x20_020, held, Vec::new()));
    objects.push(author(0x20_021));
    let section = section_of(vec![page(0, vec![id(0x20_010)], objects)]).bytes();
    each_part_forgotten_is_named(&ONENOTE_SECTIONS, &section, 4);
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
