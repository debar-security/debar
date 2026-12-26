#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/alz_archive.rs"]
#[allow(dead_code)]
mod alz_archive;
#[path = "../../../acceptance/tests/builders/arj_archive.rs"]
#[allow(dead_code)]
mod arj_archive;
#[path = "../../../acceptance/tests/builders/autoit_script.rs"]
#[allow(dead_code)]
mod autoit_script;
#[path = "../../../acceptance/src/cabinet.rs"]
#[allow(dead_code)]
mod cabinet;
#[path = "../../../acceptance/tests/builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "../../../acceptance/tests/builders/egg_archive.rs"]
#[allow(dead_code)]
mod egg_archive;
#[path = "../../../acceptance/src/excel_workbook.rs"]
#[allow(dead_code)]
mod excel_workbook;
#[path = "../../../acceptance/src/help_file.rs"]
#[allow(dead_code)]
mod help_file;
#[path = "../../../acceptance/tests/builders/lha_archive.rs"]
#[allow(dead_code)]
mod lha_archive;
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
#[path = "../../../acceptance/src/seven_zip_archive.rs"]
#[allow(dead_code)]
mod seven_zip_archive;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;
#[path = "../../../acceptance/src/tnef_file.rs"]
#[allow(dead_code)]
mod tnef_file;

use std::alloc::System;
use std::cell::Cell;
use std::fmt::Write as _;
use std::rc::Rc;
use std::sync::{Mutex, PoisonError};

use cabinet::{Compression, File, Folder as CabinetFolder, cabinet};
use cap::Cap;
use debar_formats::{
    ALZ_ARCHIVES, ARJ_ARCHIVES, AUTOIT_SCRIPTS, BoundedMemory, ByteStore, CABINET_ARCHIVES,
    CPIO_ARCHIVES, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    EGG_ARCHIVES, FormatModule, HELP_FILES, HTML_PAGES, LHA_ARCHIVES, Limit, ModuleContext,
    ModuleOutput, OLE2_DOCUMENTS, Object, PDF_DOCUMENTS, PartOutcome, ProducedBytesHeld,
    Production, RAR_ARCHIVES, RTF_DOCUMENTS, Reached, Room, SEVEN_ZIP_ARCHIVES, StoreError,
    StoreFault, TAR_ARCHIVES, TNEF_FILES,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use excel_workbook::{picture_record, workbook_with_pictures};
use help_file::HelpFile;
use lzx_compression::{LzxBlocks, LzxSettings};
use ole2_document::{Node, ole2_document};
use quantum_compression::QuantumMatches;
use rar_archive::{Entry as RarEntry, Format, rar_archive};
use rar_of_each_version::PackedBy;
use rar3_ppmd_encoding::{PpmdEncoder, PpmdHeader};
use seven_zip_archive::{Archive, Branches, Entry, Folder, Method, seven_zip_archive};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const HELD_OUTSIDE_EVERY_BOUND: usize = 8192;
const DECODER_MEMORY: u64 = 1 << 30;
const MOST_PARTS_LISTED: usize = 1 << 16;
const LARGE: usize = 3 << 20;

struct KeepingStore(Rc<Cell<usize>>);

struct Kept {
    bytes: Vec<u8>,
    held: Rc<Cell<usize>>,
}

const HELD_FOR_A_UNIT: usize = size_of::<Kept>() + 2 * size_of::<usize>();

impl ByteStore for KeepingStore {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept {
            bytes: Vec::new(),
            held: self.0.clone(),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        let bytes = self.bytes.into_boxed_slice().into_vec();
        self.held
            .set(self.held.get() + bytes.capacity() + HELD_FOR_A_UNIT);
        Rc::new(KeptUnit {
            bytes,
            held: self.held,
        })
    }
}

struct KeptUnit {
    bytes: Vec<u8>,
    held: Rc<Cell<usize>>,
}

impl Drop for KeptUnit {
    fn drop(&mut self) {
        self.held
            .set(self.held.get() - self.bytes.capacity() - HELD_FOR_A_UNIT);
    }
}

impl ObjectBytes for KeptUnit {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }
}

struct BetweenParts {
    most_uncharged: usize,
    most_charged_to_the_reading: u64,
    parts: Vec<u64>,
    limits: Vec<Limit>,
}

fn named(refusals: Vec<Reached>) -> impl Iterator<Item = Limit> {
    refusals.into_iter().filter_map(|reached| match reached {
        Reached::Alerting(limit)
        | Reached::Silently(limit)
        | Reached::InTheLinesAt { limit, .. }
        | Reached::CuttingShort(limit) => Some(limit),
        Reached::BeyondTheReference(_)
        | Reached::ByTheReferenceAlone(_)
        | Reached::DecliningTrust(_) => None,
    })
}

fn walked_within(
    module: &dyn FormatModule,
    kind: ObjectKind,
    file: &[u8],
    reading: Option<u64>,
) -> BetweenParts {
    let work = WorkMeter::unlimited();
    let kept = Rc::new(Cell::new(0));
    let store = KeepingStore(kept.clone());
    let decoders = DecoderHistoryHeld::default();
    let reading = BoundedMemory::bounded_by(reading);
    let held = ProducedBytesHeld::default();
    let context = |last_part: Option<PartOutcome>| {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: None,
                },
                room_to_produce: u64::MAX,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: DECODER_MEMORY,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: kind,
                text_normalised_in_pieces_of: None,
            },
            last_part,
            work.clone(),
            &held,
            &decoders,
            &reading,
        )
        .keeping_produced_bytes_in(&store)
    };
    let object = Object::held(file.to_vec(), work.clone());
    let mut limits = Vec::new();
    let mut most_uncharged = 0;
    let mut most_charged_to_the_reading = 0;
    let mut parts = Vec::with_capacity(MOST_PARTS_LISTED);
    let before = ALLOCATOR.allocated();
    let mut opening = context(None);
    let mut source = module.open(object, &mut opening).unwrap();
    let refused_opening: Vec<Limit> = named(opening.into_refusals()).collect();
    loop {
        let limits_held = limits.capacity() * size_of::<Limit>();
        let mut asked = context((!parts.is_empty()).then_some(PartOutcome::Scanned));
        let output = source.next(&mut asked);
        let refusals = asked.into_refusals();
        let live = ALLOCATOR.allocated() - refusals.capacity() * size_of::<Reached>();
        let charged = usize::try_from(reading.held() + decoders.bytes() + held.bytes()).unwrap();
        let counted = before + charged + kept.get() + limits_held;
        limits.extend(named(refusals));
        let Ok(Some(output)) = output else {
            break;
        };
        if let ModuleOutput::Part(part) = &output {
            parts.push(part.bytes.length());
            most_uncharged = most_uncharged.max(live.saturating_sub(counted));
            most_charged_to_the_reading = most_charged_to_the_reading.max(reading.held());
        }
    }
    limits.extend(refused_opening);
    BetweenParts {
        most_uncharged,
        most_charged_to_the_reading,
        parts,
        limits,
    }
}

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| {
            format!("line {line} of {}\n", line.wrapping_mul(2_654_435_761)).into_bytes()
        })
        .take(length)
        .collect()
}

fn calls(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| {
            let [first, second, ..] = line.wrapping_mul(2_654_435_761).to_le_bytes();
            [0xe8, first, second, 0, 0, 0x8b, first, 0x90]
        })
        .take(length)
        .collect()
}

fn stored_cabinet_of_blocks_of_one_byte(blocks: u16) -> Vec<u8> {
    let file = File::new("scattered", &vec![b'a'; usize::from(blocks)]);
    let mut folder = CabinetFolder::of(Compression::Stored, vec![file, File::new("last", b"last")]);
    let mut lengths = vec![1; usize::from(blocks)];
    lengths.push(4);
    folder.packed_block_lengths = Some(lengths);
    let mut file = cabinet(&[folder]).unwrap();
    let first_folder = 36;
    let mut block = u32::from_le_bytes(file[first_folder..first_folder + 4].try_into().unwrap())
        .try_into()
        .unwrap();
    while block < file.len() {
        let packed: [u8; 2] = file[block + 4..block + 6].try_into().unwrap();
        file[block..block + 4].fill(0);
        file[block + 6..block + 8].copy_from_slice(&packed);
        block += 8 + usize::from(u16::from_le_bytes(packed));
    }
    file
}

fn cabinet_of_two(compression: Compression) -> Vec<u8> {
    let files = vec![
        File::new("first", &text(200_000)),
        File::new("second", &text(100_000)),
        File::new("third", &text(1_000)),
    ];
    cabinet(&[CabinetFolder::of(compression, files)]).unwrap()
}

fn cabinet_of_records(records: u16) -> Vec<u8> {
    let folders = (0..records).map(|index| {
        CabinetFolder::of(
            Compression::Stored,
            vec![File::new("f", &index.to_le_bytes())],
        )
    });
    cabinet(&folders.collect::<Vec<_>>()).unwrap()
}

fn seven_zip_of_two(folder: Folder, contents: &[u8]) -> Vec<u8> {
    let (first, second) = contents.split_at(contents.len() / 2);
    let entries = vec![
        Entry::file("first", first, 0),
        Entry::file("second", second, 0),
    ];
    seven_zip_archive(&Archive::new(&[folder], entries))
        .unwrap()
        .bytes
}

fn rar3_filling_its_filter_list() -> Vec<u8> {
    use rar3_compression::{Block, FilterRecord, Token, compressed_blocks};
    let mut tokens: Vec<Token> = (0..8_000u32)
        .map(|number| {
            Token::Filter(FilterRecord::new_program(vec![0; 8], 0x3_0000, 1).numbered(number + 1))
        })
        .collect();
    tokens.push(Token::Literal(b'a'));
    let first = RarEntry::file("filters", b"a").packed_as(compressed_blocks(&[Block::of(tokens)]));
    let second = RarEntry::file("after", b"after")
        .packed_as(compressed_blocks(&[Block::of(rar3_compression::literals(
            b"after",
        ))]))
        .solid();
    rar_archive(Format::Rar4, &[first, second])
}

fn rar5_filling_its_filter_list() -> Vec<u8> {
    use rar5_compression::{Block, FilterKind, Token, compressed_blocks};
    let mut tokens = vec![
        Token::Filter {
            start: 0x3_0000,
            length: 16,
            kind: FilterKind::E8,
        };
        8_000
    ];
    tokens.push(Token::Literal(b'a'));
    let first = RarEntry::file("filters", b"a").packed_as(compressed_blocks(&[Block::of(tokens)]));
    let second = RarEntry::file("after", b"after")
        .packed_as(compressed_blocks(&[Block::of(rar5_compression::literals(
            b"after",
        ))]))
        .solid();
    rar_archive(Format::Rar5, &[first, second])
}

fn rar_of_every_method_of_the_fourth_format() -> Vec<u8> {
    use rar3_compression::{Block, FilterRecord, Token, compressed_blocks};
    let new_program =
        |number: u32| FilterRecord::new_program(vec![0; 8], 0x3_0000, 1).numbered(number + 1);
    let mut tokens: Vec<Token> = (0..8_190)
        .map(|number| Token::Filter(new_program(number)))
        .collect();
    tokens.push(Token::Literal(b'a'));
    let contents = text(10_000);
    let literals = contents
        .iter()
        .map(|byte| rar20_compression::Token::Literal(*byte))
        .collect();
    let mut rar20 = rar20_compression::Stream::new();
    rar20.block(&rar20_compression::Block::Lz(literals));
    rar_archive(
        Format::Rar4,
        &[
            RarEntry::file("filters", b"a").packed_as(compressed_blocks(&[Block::of(tokens)])),
            RarEntry::file("15", &contents)
                .packed_as(
                    rar15_compression::Writer::new().entry(&rar15_compression::literals(&contents)),
                )
                .of_rar4_version(15),
            RarEntry::file("20", &contents)
                .packed_as(rar20.take_bytes())
                .of_rar4_version(20),
            packed_by_ppmd(&contents),
            RarEntry::file("stored", b"stored"),
        ],
    )
}

fn packed_by_ppmd(contents: &[u8]) -> RarEntry {
    let mut encoder = PpmdEncoder::new();
    let mut symbols = encoder.text(contents);
    symbols.extend(encoder.end_of_file());
    RarEntry::file("ppmd", contents).packed_as(encoder.block(PpmdHeader::reset(6, 1), &symbols))
}

fn help_file_translating_calls() -> Vec<u8> {
    HelpFile::of(&[
        ("/a", &calls(100_000)),
        ("/b", &calls(90_000)),
        ("/c", b"c"),
    ])
    .compressed_by(LzxSettings {
        window_bits: 16,
        blocks: LzxBlocks::Verbatim,
        translation_size: Some(1 << 20),
    })
    .written()
    .unwrap()
    .bytes
}

struct Case {
    name: &'static str,
    module: &'static dyn FormatModule,
    kind: ObjectKind,
    file: Vec<u8>,
}

fn cabinets() -> Vec<Case> {
    [
        (
            "CAB of 20,000 folders and files",
            cabinet_of_records(20_000),
        ),
        (
            "CAB whose stored file lies in 60,000 blocks",
            stored_cabinet_of_blocks_of_one_byte(60_000),
        ),
        ("CAB of MSZIP", cabinet_of_two(Compression::Mszip)),
        (
            "CAB of LZX",
            cabinet_of_two(Compression::lzx(21, LzxBlocks::Aligned)),
        ),
        (
            "CAB of Quantum",
            cabinet_of_two(Compression::quantum(16, QuantumMatches::WithinTheWindow)),
        ),
    ]
    .into_iter()
    .map(|(name, file)| Case {
        name,
        module: &CABINET_ARCHIVES,
        kind: ObjectKind::MicrosoftCabinet,
        file,
    })
    .collect()
}

fn seven_zips() -> Vec<Case> {
    let x86 = |method| Folder::with_branches(method, Branches::X86);
    let four = |method| Folder::with_branches(method, Branches::X86InFourStreams);
    [
        ("7z of copied files", Folder::of(Method::Copy)),
        ("7z of LZMA", Folder::of(Method::Lzma)),
        (
            "7z of LZMA of the most literal coders",
            Folder::of(Method::LzmaOfTheMostLiteralCoders),
        ),
        ("7z of LZMA with x86 branches", x86(Method::Lzma)),
        ("7z of LZMA2", Folder::of(Method::Lzma2WithALargeDictionary)),
        (
            "7z of LZMA2 with x86 branches",
            x86(Method::Lzma2WithALargeDictionary),
        ),
        ("7z of PPMd", Folder::of(Method::Ppmd { memory: 1 << 20 })),
        (
            "7z of PPMd with x86 branches",
            x86(Method::Ppmd { memory: 1 << 20 }),
        ),
        ("7z of LZMA in four streams", four(Method::Lzma)),
        ("7z of LZMA2 in four streams", four(Method::Lzma2)),
        ("7z of copied four streams", four(Method::Copy)),
    ]
    .into_iter()
    .map(|(name, folder)| Case {
        name,
        module: &SEVEN_ZIP_ARCHIVES,
        kind: ObjectKind::SevenZip,
        file: seven_zip_of_two(folder, &calls(LARGE)),
    })
    .collect()
}

fn rars() -> Vec<Case> {
    let contents = text(30_000);
    let files = [&contents[..], &contents[..10_000], b"last"];
    let each_version = PackedBy::ALL.into_iter().map(|packed| {
        (
            match packed {
                PackedBy::Rar5Stored | PackedBy::Rar4Stored => "RAR of stored files",
                PackedBy::Rar5 | PackedBy::Rar5Solid => "RAR 5",
                PackedBy::Rar29 | PackedBy::Rar29Solid | PackedBy::Rar29Ppmd => "RAR 2.9",
                PackedBy::Rar20 | PackedBy::Rar20Solid => "RAR 2.0",
                PackedBy::Rar15 | PackedBy::Rar15Solid => "RAR 1.5",
            },
            packed.archive(&files).bytes(),
        )
    });
    each_version
        .chain([
            (
                "RAR 3 filling its filter list",
                rar3_filling_its_filter_list(),
            ),
            (
                "RAR 5 filling its filter list",
                rar5_filling_its_filter_list(),
            ),
            (
                "RAR of every method of the fourth format",
                rar_of_every_method_of_the_fourth_format(),
            ),
        ])
        .map(|(name, file)| Case {
            name,
            module: &RAR_ARCHIVES,
            kind: ObjectKind::Rar,
            file,
        })
        .collect()
}

fn help_files() -> Vec<Case> {
    [
        ("help file translating calls", help_file_translating_calls()),
        (
            "help file read by its intervals",
            HelpFile::of(&[("/a", &text(100_000)), ("/b", &text(90_000)), ("/c", b"c")])
                .written()
                .unwrap()
                .bytes,
        ),
    ]
    .into_iter()
    .map(|(name, file)| Case {
        name,
        module: &HELP_FILES,
        kind: ObjectKind::MicrosoftHelp,
        file,
    })
    .collect()
}

fn other_archives() -> Vec<Case> {
    let large = calls(300_000);
    let cases: [(&'static str, &'static dyn FormatModule, ObjectKind, Vec<u8>); 7] = [
        (
            "ALZ",
            &ALZ_ARCHIVES,
            ObjectKind::Alz,
            alz_archive::alz_archive(&[
                alz_archive::Entry::deflated("first", &large),
                alz_archive::Entry::deflated("second", &large),
            ]),
        ),
        (
            "ARJ",
            &ARJ_ARCHIVES,
            ObjectKind::Arj,
            arj_archive::arj_archive(&[
                arj_archive::Entry::compressed("first", 1, &large),
                arj_archive::Entry::compressed("second", 4, &large),
            ]),
        ),
        (
            "AutoIt script",
            &AUTOIT_SCRIPTS,
            ObjectKind::AutoIt,
            autoit_script::autoit_archive(
                autoit_script::Version::Ea06,
                &[
                    autoit_script::Member::packed(autoit_script::Version::Ea06, "first", &large),
                    autoit_script::Member::packed(autoit_script::Version::Ea06, "second", &large),
                ],
            )
            .bytes,
        ),
        (
            "cpio",
            &CPIO_ARCHIVES,
            ObjectKind::CpioNewc,
            cpio_archive::cpio_archive(
                cpio_archive::Variant::Newc,
                &[
                    cpio_archive::Entry::file("first", &large),
                    cpio_archive::Entry::file("second", &large),
                ],
            ),
        ),
        (
            "EGG",
            &EGG_ARCHIVES,
            ObjectKind::Egg,
            egg_archive::egg_archive(&[
                egg_archive::Entry::deflated("first", &large),
                egg_archive::Entry::deflated("second", &large),
            ]),
        ),
        (
            "LHA",
            &LHA_ARCHIVES,
            ObjectKind::Lha,
            lha_archive::lha_archive(&[
                lha_archive::Entry::compressed("first", "-lh7-", &large),
                lha_archive::Entry::compressed("second", "-lh5-", &large),
            ]),
        ),
        (
            "tar",
            &TAR_ARCHIVES,
            ObjectKind::PosixTar,
            tar_archive::tar_archive(&[
                tar_archive::Entry::file("first", &large),
                tar_archive::Entry::file("second", &large),
            ]),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, module, kind, file)| Case {
            name,
            module,
            kind,
            file,
        })
        .collect()
}

fn mail_attachment_archives() -> Vec<Case> {
    let large = calls(300_000);
    let cases: [(&'static str, &'static dyn FormatModule, ObjectKind, Vec<u8>); 2] = [
        (
            "TNEF of attachments",
            &TNEF_FILES,
            ObjectKind::Tnef,
            tnef_file::tnef_file(&[
                tnef_file::version(),
                tnef_file::rendering(),
                tnef_file::data(&large),
                tnef_file::rendering(),
                tnef_file::data(&large),
            ]),
        ),
        (
            "TNEF of packed text",
            &TNEF_FILES,
            ObjectKind::Tnef,
            tnef_file::tnef_file(&[
                tnef_file::version(),
                tnef_file::message_properties(&tnef_file::property_list(&[
                    tnef_file::rich_text_property(&tnef_file::packed_rich_text(&large)),
                ])),
                tnef_file::rendering(),
                tnef_file::data(&large),
            ]),
        ),
    ];
    cases
        .into_iter()
        .map(|(name, module, kind, file)| Case {
            name,
            module,
            kind,
            file,
        })
        .collect()
}

fn ole2_documents() -> Vec<Case> {
    let pictures = picture_record(b"x").repeat(60_000);
    let storages: Vec<Node> = (0..60)
        .map(|storage| {
            let streams = (0..60)
                .map(|stream| Node::stream(&format!("s{stream}"), b"s"))
                .collect();
            Node::storage(&format!("t{storage}"), streams)
        })
        .collect();
    [
        (
            "Excel workbook of 60,000 pictures",
            ole2_document(&[Node::stream("Workbook", &workbook_with_pictures(&pictures))]),
        ),
        (
            "OLE2 document of 60 storages of 60 streams",
            ole2_document(&storages),
        ),
        (
            "OLE2 document of large streams",
            ole2_document(&[
                Node::stream("first", &calls(LARGE)),
                Node::stream("second", &calls(LARGE)),
            ]),
        ),
    ]
    .into_iter()
    .map(|(name, file)| Case {
        name,
        module: &OLE2_DOCUMENTS,
        kind: ObjectKind::Ole2,
        file,
    })
    .collect()
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn object_begun(class: &[u8], native_length: usize) -> Vec<u8> {
    [
        &0x501u32.to_le_bytes()[..],
        &2u32.to_le_bytes(),
        &u32::try_from(class.len()).unwrap().to_le_bytes(),
        class,
        &[0; 8],
        &u32::try_from(native_length).unwrap().to_le_bytes(),
    ]
    .concat()
}

fn rtf_of_an_object_inside(outer_groups: usize, outer_data: &[u8]) -> Vec<u8> {
    let payload = b"a packaged file";
    let package = [
        b"\x02\x00file.txt\x00C:\\file.txt\x00\x00\x00\x03\x00\x00\x00\x00\x00C:\\temp\\file.txt\x00"
            .as_slice(),
        &u32::try_from(payload.len()).unwrap().to_le_bytes(),
        payload,
    ]
    .concat();
    let outer = [
        object_begun(b"Package\0", outer_data.len() + 4_000),
        outer_data.to_vec(),
    ]
    .concat();
    let inner = [object_begun(b"Package\0", package.len()), package].concat();
    let opened = format!("{}{{\\objdata ", hexadecimal(&outer)).repeat(outer_groups);
    let closed = "}".repeat(outer_groups);
    format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {opened}{}{closed}}}}}}}",
        hexadecimal(&inner)
    )
    .into_bytes()
}

fn rtf_documents() -> Vec<Case> {
    [
        (
            "RTF document of 1,000 groups each keeping a piece",
            rtf_of_an_object_inside(1_000, b"AAAA"),
        ),
        (
            "RTF document of 4 groups each keeping 200,000 bytes",
            rtf_of_an_object_inside(4, &calls(200_000)),
        ),
    ]
    .into_iter()
    .map(|(name, file)| Case {
        name,
        module: &RTF_DOCUMENTS,
        kind: ObjectKind::RichText,
        file,
    })
    .collect()
}

fn pdf_of_streams(streams: usize, contents: &[u8]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    for number in 1..=streams {
        pdf.extend(format!("{number} 0 obj\n<</Length {}>>\nstream\n", contents.len()).bytes());
        pdf.extend(contents);
        pdf.extend(b"\nendstream\nendobj\n");
    }
    pdf.extend(b"trailer\n<</Size 1>>\n%%EOF\n");
    pdf
}

fn pdf_documents() -> Vec<Case> {
    [
        ("PDF of 5,000 streams", pdf_of_streams(5_000, b"a stream")),
        ("PDF of large streams", pdf_of_streams(3, &text(LARGE))),
    ]
    .into_iter()
    .map(|(name, file)| Case {
        name,
        module: &PDF_DOCUMENTS,
        kind: ObjectKind::Pdf,
        file,
    })
    .collect()
}

fn page(start: &str, repeated: &str, times: usize, end: &str) -> Vec<u8> {
    format!("<html>{start}{}{end}</html>", repeated.repeat(times)).into_bytes()
}

fn web_pages() -> Vec<Case> {
    let base64 = "QUJD".repeat(50_000);
    [
        (
            "web page of 5,000 files in one tag",
            page("<a ", "src=\"data:,nothing\" ", 5_000, ">a page</a>"),
        ),
        (
            "web page of a large file and scripts",
            page(
                "",
                &format!("<script>var a = 1;</script><img src=\"data:image/png;base64,{base64}\">"),
                3,
                "",
            ),
        ),
        (
            "web page of an encoded script's 20,000 arguments",
            page(
                "<script language=jscript.encode ",
                "defer ",
                20_000,
                ">x</script><img src=\"data:,nothing\">",
            ),
        ),
        (
            "web page of a tag of 200,000 arguments",
            page("<a ", "b ", 200_000, ">x</a><img src=\"data:,nothing\">"),
        ),
        (
            "web page of 5,000 styles",
            page(
                "",
                "<style>a{background:url(data:image/png;base64,c3R5bGUgaW1hZ2Ugb25l)}</style> text ",
                5_000,
                "",
            ),
        ),
    ]
    .into_iter()
    .map(|(name, file)| Case {
        name,
        module: &HTML_PAGES,
        kind: ObjectKind::Html,
        file,
    })
    .collect()
}

fn hold_nothing_uncharged(cases: impl FnOnce() -> Vec<Case>) {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut over = Vec::new();
    for case in cases() {
        let measured = walked_within(case.module, case.kind, &case.file, None);
        println!(
            "{}: {} bytes uncharged, {} charged to the reading, {} parts, {:?}",
            case.name,
            measured.most_uncharged,
            measured.most_charged_to_the_reading,
            measured.parts.len(),
            measured.limits
        );
        assert!(!measured.parts.is_empty(), "{} hands nothing on", case.name);
        if measured.most_uncharged > HELD_OUTSIDE_EVERY_BOUND {
            over.push(format!("{}: {}", case.name, measured.most_uncharged));
        }
    }
    assert!(over.is_empty(), "held beside every bound: {over:#?}");
}

#[test]
fn a_cabinet_holds_nothing_between_its_files_that_no_bound_counts() {
    hold_nothing_uncharged(cabinets);
}

#[test]
fn a_7z_archive_holds_nothing_between_its_files_that_no_bound_counts() {
    hold_nothing_uncharged(seven_zips);
}

#[test]
fn a_rar_archive_holds_nothing_between_its_files_that_no_bound_counts() {
    hold_nothing_uncharged(rars);
}

#[test]
fn a_help_file_holds_nothing_between_its_pages_that_no_bound_counts() {
    hold_nothing_uncharged(help_files);
}

#[test]
fn no_other_archive_holds_anything_between_its_files_that_no_bound_counts() {
    hold_nothing_uncharged(other_archives);
    hold_nothing_uncharged(mail_attachment_archives);
}

#[test]
fn an_ole2_document_holds_nothing_between_its_parts_that_no_bound_counts() {
    hold_nothing_uncharged(ole2_documents);
}

#[test]
fn an_rtf_document_holds_nothing_between_its_objects_that_no_bound_counts() {
    hold_nothing_uncharged(rtf_documents);
}

#[test]
fn a_pdf_holds_nothing_between_its_objects_that_no_bound_counts() {
    hold_nothing_uncharged(pdf_documents);
}

#[test]
fn a_web_page_holds_nothing_between_its_parts_that_no_bound_counts() {
    hold_nothing_uncharged(web_pages);
}

struct Refusal {
    what: &'static str,
    module: &'static dyn FormatModule,
    kind: ObjectKind,
    file: Vec<u8>,
    room: u64,
    still_handed_on: Vec<u64>,
}

const AFTER: &[u8] = b"after the refused one";
const AFTER_LENGTH: u64 = 21;

fn refused_in_a_cabinet() -> Vec<Refusal> {
    let cabinet_folders = |compression| {
        let packed = CabinetFolder::of(
            compression,
            vec![
                File::new("first", &text(200_000)),
                File::new("second", &text(1_000)),
            ],
        );
        let stored = CabinetFolder::of(Compression::Stored, vec![File::new("after", AFTER)]);
        cabinet(&[packed, stored]).unwrap()
    };
    let cab = |what, file, room, still_handed_on| Refusal {
        what,
        module: &CABINET_ARCHIVES,
        kind: ObjectKind::MicrosoftCabinet,
        file,
        room,
        still_handed_on,
    };
    vec![
        cab(
            "a cabinet's list of files",
            cabinet_of_records(100),
            5_000,
            vec![2; 64],
        ),
        cab(
            "a folder of MSZIP",
            cabinet_folders(Compression::Mszip),
            40_000,
            vec![AFTER_LENGTH],
        ),
        cab(
            "a folder of LZX",
            cabinet_folders(Compression::lzx(21, LzxBlocks::Aligned)),
            40_000,
            vec![AFTER_LENGTH],
        ),
        cab(
            "a folder of Quantum",
            cabinet_folders(Compression::quantum(16, QuantumMatches::WithinTheWindow)),
            40_000,
            vec![AFTER_LENGTH],
        ),
        cab(
            "the pieces of a stored file",
            stored_cabinet_of_blocks_of_one_byte(1_000),
            8_192,
            vec![4],
        ),
    ]
}

fn refused_in_other_archives() -> Vec<Refusal> {
    let seven_zip = |method| {
        let entries = vec![
            Entry::file("first", &text(LARGE), 0),
            Entry::file("second", AFTER, 1),
        ];
        seven_zip_archive(&Archive::new(
            &[Folder::of(method), Folder::of(Method::Copy)],
            entries,
        ))
        .unwrap()
        .bytes
    };
    let rar = |format, packed| {
        rar_archive(
            format,
            &[
                RarEntry::file("first", b"the first").packed_as(packed),
                RarEntry::file("after", AFTER),
            ],
        )
    };
    vec![
        Refusal {
            what: "a folder of LZMA",
            module: &SEVEN_ZIP_ARCHIVES,
            kind: ObjectKind::SevenZip,
            file: seven_zip(Method::Lzma),
            room: 200_000,
            still_handed_on: vec![AFTER_LENGTH],
        },
        Refusal {
            what: "a file of RAR 2.9",
            module: &RAR_ARCHIVES,
            kind: ObjectKind::Rar,
            file: rar(Format::Rar4, rar3_compression::compressed(b"the first")),
            room: 20_000,
            still_handed_on: vec![AFTER_LENGTH],
        },
        Refusal {
            what: "a file of RAR 5",
            module: &RAR_ARCHIVES,
            kind: ObjectKind::Rar,
            file: rar(Format::Rar5, rar5_compression::compressed(b"the first")),
            room: 20_000,
            still_handed_on: vec![AFTER_LENGTH],
        },
        Refusal {
            what: "the pages of a help file that translate calls",
            module: &HELP_FILES,
            kind: ObjectKind::MicrosoftHelp,
            file: help_file_translating_calls(),
            room: 20_000,
            still_handed_on: vec![1],
        },
        Refusal {
            what: "the listing chunk of a help file",
            module: &HELP_FILES,
            kind: ObjectKind::MicrosoftHelp,
            file: help_file_translating_calls(),
            room: 1_000,
            still_handed_on: vec![],
        },
    ]
}

#[test]
fn what_finds_no_room_for_its_state_is_left_out_by_name_and_the_rest_is_handed_on() {
    let _alone = MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut refusals = refused_in_a_cabinet();
    refusals.extend(refused_in_other_archives());
    for refusal in refusals {
        let whole = walked_within(refusal.module, refusal.kind, &refusal.file, None);
        let within = walked_within(
            refusal.module,
            refusal.kind,
            &refusal.file,
            Some(refusal.room),
        );
        assert!(
            whole.limits.is_empty(),
            "{}: {:?}",
            refusal.what,
            whole.limits
        );
        assert!(whole.parts.len() > within.parts.len(), "{}", refusal.what);
        assert!(
            within.limits.contains(&Limit::RegeneratedReadingMemory),
            "{}: {:?}",
            refusal.what,
            within.limits
        );
        assert_eq!(within.parts, refusal.still_handed_on, "{}", refusal.what);
    }
}
