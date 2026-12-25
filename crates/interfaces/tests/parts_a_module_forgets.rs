#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;
#[path = "../../../acceptance/src/install_shield.rs"]
#[allow(dead_code)]
mod install_shield;
#[path = "../../../acceptance/src/install_shield_cabinets.rs"]
#[allow(dead_code)]
mod install_shield_cabinets;
#[path = "../../../acceptance/tests/builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;
#[path = "../../../acceptance/src/ole2_document.rs"]
#[allow(dead_code)]
mod ole2_document;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/szdd_file.rs"]
#[allow(dead_code)]
mod szdd_file;

use autoit_script::{
    EQUALS, Member, TOKENISED_SCRIPT, Version, autoit_archive, quoted, script, variable,
};
use debar_formats::{
    AUTOIT_SCRIPTS, AccountsForItself, AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck,
    INSTALL_SHIELD_PACKAGES, LHA_ARCHIVES, ModuleContext, ModuleError, ModuleOutput,
    OLE2_DOCUMENTS, Object, PartSource, SZDD_FILES, Stage,
};
use debar_image::ObjectKind;
use debar_scan::{NotScannedCause, ScanReport, Verdict};
use install_shield::{EncodedFile, encoded_package};
use install_shield_cabinets::{CabinetFile, CabinetSet, Edition, Packed};
use lha_archive::{Entry, lha_archive};
use ole2_document::{Node, directory_entry_offset, ole2_document_with_layout, sector_offset};
use scans_by_one_module::scanned_by;
use szdd_file::{NO_LETTER, Token, compressed, data_of, szdd_file, tokens_with_copies};

const END_OF_CHAIN: u32 = 0xffff_fffe;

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

    fn header_check(
        &self,
        from: &Object<'_>,
        entry: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        self.by.header_check(from, entry)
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
    for document in document_and_one_whose_small_sector_stream_runs_on_into_a_large_stream() {
        each_part_forgotten_is_named(&OLE2_DOCUMENTS, &document, LENGTHS.len());
    }
}

#[test]
fn a_file_of_an_installshield_package_a_module_forgets_is_named_whichever_it_is() {
    let files: Vec<EncodedFile> = (0u32..)
        .zip([70, 6_000, 512])
        .map(|(name, length)| EncodedFile::holding(&format!("{name}.exe"), &text(name, length)))
        .collect();
    each_part_forgotten_is_named(
        &INSTALL_SHIELD_PACKAGES,
        &encoded_package(&files),
        files.len(),
    );
}

#[test]
fn a_file_of_an_installshield_cabinet_a_module_forgets_is_named_whichever_it_is() {
    for edition in [Edition::FilesPointedAt, Edition::FilesInRecords] {
        for packed in [Packed::InChunks, Packed::AsOneStream, Packed::NotAtAll] {
            let files: Vec<CabinetFile> = (0u32..)
                .zip([70, 30_000, 512])
                .map(|(name, length)| {
                    CabinetFile::holding(&format!("{name}.exe"), &text(name, length), packed)
                })
                .collect();
            let cabinet = CabinetSet::in_one_cabinet(edition, &files);
            let scanned = |the_part| {
                let by = &INSTALL_SHIELD_PACKAGES;
                scanned_by(&Forgetting { by, the_part }, &cabinet, None).verdict
            };
            assert_eq!(scanned(None), Verdict::NothingFound);
            for the_part in 0..files.len() {
                assert_eq!(
                    scanned(Some(the_part)),
                    Verdict::NotWhollyScanned,
                    "{edition:?}, {packed:?}: {the_part}"
                );
            }
        }
    }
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
fn a_member_of_an_autoit_script_a_module_forgets_is_named_whichever_it_is() {
    for version in Version::ALL {
        let mut members = vec![
            Member::stored("FILE", &text(0, 70)),
            Member::packed(version, "FILE", &text(1, 6_000)),
            Member::packed(version, ">AUTOIT SCRIPT<", &text(2, 900)),
            Member::stored("FILE", &text(3, 40_000)),
        ];
        let mut parts = members.len();
        if version == Version::Ea06 {
            for words in ["words in Latin letters", "слова не латинскими буквами"]
            {
                members.push(Member::packed(
                    version,
                    TOKENISED_SCRIPT,
                    &script(&[vec![variable("A"), EQUALS, quoted(words)]]),
                ));
            }
            parts += 3;
        }
        each_part_forgotten_is_named(
            &AUTOIT_SCRIPTS,
            &autoit_archive(version, &members).bytes,
            parts,
        );
    }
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
