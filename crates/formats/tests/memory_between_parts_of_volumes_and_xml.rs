#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/hfs_plus_volume.rs"]
#[allow(dead_code)]
mod hfs_plus_volume;
#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "../../../acceptance/src/lzfse_stream.rs"]
#[allow(dead_code)]
mod lzfse_stream;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/tests/builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;
#[path = "../../../acceptance/src/xar_archive.rs"]
#[allow(dead_code)]
mod xar_archive;
#[path = "../../../acceptance/src/xml_document.rs"]
#[allow(dead_code)]
mod xml_document;
#[path = "../../../acceptance/src/xz_files.rs"]
#[allow(dead_code)]
mod xz_files;

use std::alloc::System;
use std::cell::Cell;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::rc::Rc;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, CharacterReferences, ContextOfTheObject,
    DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, EXCEL_XML_DOCUMENTS, FormatModule,
    HANGUL_XML_DOCUMENTS, HFS_PLUS_VOLUMES, ISO_9660_IMAGES, Limit, ModuleContext, ModuleOutput,
    Object, PartBytes, PartOutcome, ProducedBytesHeld, Production, Reached, Regenerable, Room,
    Settlement, StoreError, StoreFault, UDF_IMAGES, WORD_XML_DOCUMENTS, WorkBeyondTheReference,
    XAR_ARCHIVES, XML_DATA_PACKAGES, links_in,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use hfs_plus_volume::{
    File, HfsPlusVolume, Packed, Value, chunks_between_offsets, chunks_in_a_resource,
    hfs_plus_volume,
};
use iso_9660_image::{DIRECTORY, Fields, descriptor, record};
use lzfse_stream::{BlockKind, bare_lzvn, lzfse_stream};
use udf_image::{Form, UdfFile, UdfNode, Volume, udf_image};
use xml_document::{LANGUAGES, Language, base64};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);
static MEASURED_ALONE: Mutex<()> = Mutex::new(());

const HELD_OUTSIDE_EVERY_BOUND: usize = 4096;
const DEFAULT_READING: u64 = 40 * 1024 * 1024;
const LEVELS_NESTED: u64 = 17;
const NO_ROOM: Limit = Limit::RegeneratedReadingMemory;
const MOST_PARTS: usize = 50_000;
const MOST_LIMITS: usize = 64;
const SECTOR: usize = 2048;
const MARK_OF_A_DISC: Option<u64> = Some(32_768);
const LINKS_ARE_SOUGHT_IN: usize = 100 * 1024;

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

struct Beyond(WorkMeter);

impl WorkBeyondTheReference for Beyond {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PartSeen {
    length: usize,
    digest: u64,
}

impl PartSeen {
    fn of(bytes: &[u8]) -> Self {
        let mut hasher = DefaultHasher::new();
        bytes.hash(&mut hasher);
        Self {
            length: bytes.len(),
            digest: hasher.finish(),
        }
    }
}

type Module = (&'static dyn FormatModule, ObjectKind, Option<u64>);

struct Walked {
    most_uncharged: usize,
    most_charged_to_the_reading: u64,
    parts: Vec<PartSeen>,
    limits: Vec<Limit>,
    most_state_beyond_what_was_stated: usize,
}

impl Walked {
    fn named(&mut self, refusals: Vec<Reached>) {
        for refusal in refusals {
            let limit = match refusal {
                Reached::Alerting(limit)
                | Reached::Silently(limit)
                | Reached::CuttingShort(limit)
                | Reached::BeyondTheReference(limit)
                | Reached::ByTheReferenceAlone(limit)
                | Reached::DecliningTrust(limit) => limit,
            };
            if !self.limits.contains(&limit) {
                self.limits.push(limit);
            }
        }
    }

    fn holds_only_what_it_charges(&self, name: &str) {
        assert!(
            self.most_uncharged <= HELD_OUTSIDE_EVERY_BOUND,
            "{name}: {} bytes held between two parts are in no bound",
            self.most_uncharged,
        );
        assert_eq!(self.most_state_beyond_what_was_stated, 0, "{name}");
    }

    fn holds(&self, contents: &[u8]) -> bool {
        self.parts.contains(&PartSeen::of(contents))
    }
}

fn measured_alone() -> MutexGuard<'static, ()> {
    MEASURED_ALONE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn opened_alone(kind: ObjectKind) -> ContextOfTheObject {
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
        largest_decoder_history: 1 << 30,
        found_inside_another: false,
        facts_wanted: false,
        records_wanted: false,
        current_kind: kind,
        text_normalised_in_pieces_of: None,
    }
}

fn state_beyond_what_is_stated(part: &dyn Regenerable) -> usize {
    let unread = ALLOCATOR.allocated();
    let half = part.length() / 2;
    let mut some = [0u8; 16];
    let wanted = usize::try_from(part.length() - half)
        .unwrap()
        .min(some.len());
    part.read_at(half, &mut some[..wanted]).unwrap();
    let state = ALLOCATOR.allocated().saturating_sub(unread);
    state.saturating_sub(usize::try_from(part.most_reading_state_bytes()).unwrap())
}

fn walked_within((module, kind, mark): Module, file: Vec<u8>, most: Option<u64>) -> Walked {
    let work = WorkMeter::unlimited();
    let beyond = Beyond(WorkMeter::unlimited());
    let kept = Rc::new(Cell::new(0));
    let store = KeepingStore(kept.clone());
    let decoders = DecoderHistoryHeld::default();
    let reading = BoundedMemory::bounded_by(most);
    let extra = BoundedMemory::bounded_by(most);
    let held = ProducedBytesHeld::default();
    let context = |last_part: Option<PartOutcome>| {
        ModuleContext::new(
            opened_alone(kind),
            last_part,
            work.clone(),
            &held,
            &decoders,
            &reading,
        )
        .keeping_produced_bytes_in(&store)
        .keeping_bytes_beyond_the_reference_in(&store)
        .reading_beyond_the_reference_within(extra.clone())
        .metering_work_beyond_the_reference_by(&beyond)
    };
    let stored = file.clone();
    let mut object = Object::held(file, work.clone());
    object.note_the_mark_it_was_recognised_by(mark);
    let mut walked = Walked {
        most_uncharged: 0,
        most_charged_to_the_reading: 0,
        parts: Vec::with_capacity(MOST_PARTS),
        limits: Vec::with_capacity(MOST_LIMITS),
        most_state_beyond_what_was_stated: 0,
    };
    let before = ALLOCATOR.allocated();
    let mut opening = context(None);
    let mut source = module.open(object, &mut opening).unwrap();
    walked.named(opening.into_refusals());
    loop {
        let last_part = (!walked.parts.is_empty()).then_some(PartOutcome::Scanned);
        let mut asked = context(last_part);
        let output = source.next(&mut asked).unwrap();
        walked.named(asked.into_refusals());
        let charged = reading.held() + decoders.bytes() + held.bytes() + extra.held();
        let accounted = before + usize::try_from(charged).unwrap() + kept.get();
        let live = ALLOCATOR.allocated();
        let part = match output {
            None => break,
            Some(
                ModuleOutput::Part(part)
                | ModuleOutput::Settling {
                    settlement: Settlement::Part(part),
                    ..
                },
            ) => part,
            Some(_) => continue,
        };
        walked.most_uncharged = walked.most_uncharged.max(live.saturating_sub(accounted));
        walked.most_charged_to_the_reading = walked.most_charged_to_the_reading.max(reading.held());
        walked.parts.push(match part.bytes {
            PartBytes::Window { offset, length } => {
                let start = usize::try_from(offset).unwrap();
                let end = start + usize::try_from(length).unwrap();
                PartSeen::of(&stored[start..end])
            }
            PartBytes::Produced(bytes) => PartSeen::of(&bytes),
            PartBytes::HeldElsewhere {
                bytes,
                offset,
                length,
            } => seen_in(&*bytes, offset, length),
            PartBytes::Regenerable(part) => {
                walked.most_state_beyond_what_was_stated = walked
                    .most_state_beyond_what_was_stated
                    .max(state_beyond_what_is_stated(&*part));
                seen_in(&*part, 0, part.length())
            }
            PartBytes::Kept(kept)
            | PartBytes::Decoded { kept, .. }
            | PartBytes::KeptCopy { kept, .. } => seen_in(&*kept, 0, kept.length()),
        });
    }
    walked
}

fn seen_in(bytes: &(impl ObjectBytes + ?Sized), offset: u64, length: u64) -> PartSeen {
    let mut whole = vec![0u8; usize::try_from(length).unwrap()];
    bytes.read_at(offset, &mut whole).unwrap();
    PartSeen::of(&whole)
}

fn text(name: usize, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| {
            format!(
                "{name} line {line} of {}\n",
                line.wrapping_mul(2_654_435_761)
            )
            .into_bytes()
        })
        .take(length)
        .collect()
}

fn xml_module(language: Language) -> Module {
    match language {
        Language::Word => (&WORD_XML_DOCUMENTS, ObjectKind::XmlWord, None),
        Language::Excel => (&EXCEL_XML_DOCUMENTS, ObjectKind::XmlSpreadsheet, None),
        Language::Hangul => (&HANGUL_XML_DOCUMENTS, ObjectKind::XmlHangul, None),
        Language::Package => (&XML_DATA_PACKAGES, ObjectKind::XmlDataPackage, None),
    }
}

const XAR: Module = (&XAR_ARCHIVES, ObjectKind::Xar, None);
const HFS_PLUS: Module = (&HFS_PLUS_VOLUMES, ObjectKind::HfsPlusPartition, None);
const ISO_9660: Module = (&ISO_9660_IMAGES, ObjectKind::Iso9660, MARK_OF_A_DISC);
const UDF: Module = (&UDF_IMAGES, ObjectKind::Udf, MARK_OF_A_DISC);

fn attributes(count: usize) -> String {
    let each: Vec<String> = (0..count)
        .map(|nth| format!(" a{nth}=\"v{nth}\""))
        .collect();
    each.concat()
}

fn levels(count: usize, within: &str) -> String {
    let opened: Vec<String> = (0..count).map(|nth| format!("<e{nth}>")).collect();
    let closed: Vec<String> = (0..count).rev().map(|nth| format!("</e{nth}>")).collect();
    format!("{}{within}{}", opened.concat(), closed.concat())
}

fn a_word_document_of_a_tag_with(short_attributes: usize) -> Vec<u8> {
    let contents = base64(&text(1, 6000));
    let tag = format!(
        "<q gfxdata=\"{contents}\"{}/>",
        " gfxdata=\"QUJD\"".repeat(short_attributes)
    );
    Language::Word.document(&format!("{tag}{}", Language::Word.holding(&text(2, 3000))))
}

fn an_archive_of(members: usize, before_the_files: &str) -> Vec<u8> {
    let contents = text(1, 9000);
    let mut archive = xar_archive::Members::default();
    for nth in 0..members {
        let method = xar_archive::Method::ALL[nth % xar_archive::Method::ALL.len()];
        archive.add(method, &contents[nth..nth + 900]).unwrap();
    }
    archive.files = format!("{before_the_files}{}", archive.files);
    archive.archive().unwrap()
}

fn a_volume_of_files_compressed_in_each_way(contents: &[u8]) -> Vec<u8> {
    let in_chunks = |packed: fn(&[u8]) -> Vec<u8>| -> Vec<Vec<u8>> {
        contents.chunks(65_536).map(packed).collect()
    };
    let zlib = in_chunks(|chunk| xar_archive::zlib(chunk).unwrap());
    let lzvn = in_chunks(bare_lzvn);
    let lzfse = in_chunks(|chunk| lzfse_stream(chunk, &[BlockKind::PackedWeights], 30_000));
    let packed = [
        (4, chunks_in_a_resource(&zlib)),
        (8, chunks_between_offsets(&lzvn)),
        (12, chunks_between_offsets(&lzfse)),
    ];
    let mut files: Vec<File> = (0..100)
        .map(|nth| {
            File::holding(&format!("f{nth:05}"), &text(nth, 300))
                .with_an_attribute("other", Value::InTheRecord(text(nth, 200)))
        })
        .collect();
    files.extend(packed.map(|(method, fork)| {
        let name = format!("packed{method}");
        File::compressed(
            &name,
            method,
            contents.len(),
            Packed::InTheResourceFork(fork),
        )
    }));
    hfs_plus_volume(&HfsPlusVolume::of(files)).bytes
}

#[derive(Debug, Clone, Copy)]
enum OrderOnTheDisc {
    Ascending,
    Descending,
    Scattered,
}

fn a_disc_of(files: usize, order: OrderOnTheDisc, left_beside: bool) -> Vec<u8> {
    let root_at = 24;
    let files_at = 1000;
    let directory = Fields {
        flags: DIRECTORY,
        ..Fields::default()
    };
    let mut stored = vec![
        record(&[0], root_at, 0, directory),
        record(&[1], root_at, 0, directory),
    ];
    for nth in 0..files {
        let place = match order {
            OrderOnTheDisc::Ascending => nth,
            OrderOnTheDisc::Descending => files - 1 - nth,
            OrderOnTheDisc::Scattered => nth * 7919 % files,
        };
        let length = if left_beside && place % 2 == 0 {
            2018
        } else {
            1
        };
        let sector = u32::try_from(files_at + place).unwrap();
        stored.push(record(
            format!("F{nth}").as_bytes(),
            sector,
            length,
            Fields::default(),
        ));
    }
    let mut records = Vec::new();
    for one in stored {
        if records.len() % SECTOR + one.len() > SECTOR {
            records.resize(records.len().next_multiple_of(SECTOR), 0);
        }
        records.extend(one);
    }
    records.resize(records.len().next_multiple_of(SECTOR), 0);
    let length = u32::try_from(records.len()).unwrap();
    let root = record(&[0], root_at, length, directory);
    records[..34].copy_from_slice(&root);
    records[34..68].copy_from_slice(&record(&[1], root_at, length, directory));
    let mut disc = vec![0u8; (files_at + files + 2) * SECTOR];
    let volume = descriptor(1, b"", &root);
    disc[16 * SECTOR..16 * SECTOR + volume.len()].copy_from_slice(&volume);
    let end = descriptor(0xff, b"", b"");
    disc[17 * SECTOR..17 * SECTOR + end.len()].copy_from_slice(&end);
    let root_starts_at = usize::try_from(root_at).unwrap() * SECTOR;
    assert!(root_starts_at + records.len() <= files_at * SECTOR);
    disc[root_starts_at..root_starts_at + records.len()].copy_from_slice(&records);
    for place in 0..files {
        let at = (files_at + place) * SECTOR;
        disc[at] = 1;
        if left_beside && place % 2 == 1 {
            for (nth, byte) in (1..).zip(&mut disc[at - 30..at + 61]) {
                *byte = nth;
            }
            disc[at] = 0;
        }
    }
    disc
}

fn a_disc_of_udf_files(files: usize, letters_of_a_name: usize) -> Vec<u8> {
    let nodes: Vec<UdfNode> = (0..files)
        .map(|nth| {
            let name = format!("{nth:0letters_of_a_name$}");
            let mut file = UdfFile::new(&name, &text(nth, 100));
            file.form = Form::Embedded;
            UdfNode::File(file)
        })
        .collect();
    udf_image(Volume::default(), &nodes)
}

fn filled_with(opened: &str, piece: &str) -> Vec<u8> {
    let mut text: Vec<u8> = opened
        .bytes()
        .chain(piece.bytes().cycle())
        .take(LINKS_ARE_SOUGHT_IN)
        .collect();
    text.shrink_to_fit();
    text
}

#[test]
fn the_contents_in_the_attributes_of_one_tag_are_held_in_the_reading() {
    let _alone = measured_alone();
    for most in [None, Some(1 << 20)] {
        let walked = walked_within(
            xml_module(Language::Word),
            a_word_document_of_a_tag_with(20_000),
            most,
        );

        walked.holds_only_what_it_charges(&format!("20,000 attributes within {most:?}"));
        assert!(walked.holds(&text(1, 6000)));
        assert!(walked.holds(&text(2, 3000)));
    }
}

#[test]
fn what_a_reader_of_an_xml_document_holds_is_held_in_the_reading() {
    let _alone = measured_alone();
    for language in LANGUAGES {
        let held = language.holding(&text(1, 5000));
        let tag = format!("<q{}/>", attributes(4000));
        let body = format!("{held}{}{held}", levels(240, &format!("{held}{tag}{held}")));

        let walked = walked_within(xml_module(language), language.document(&body), None);

        walked.holds_only_what_it_charges(&format!("{language:?}"));
        assert!(walked.holds(&text(1, 5000)));
    }
}

#[test]
fn what_a_reader_of_an_archives_table_holds_is_held_in_the_reading() {
    let _alone = measured_alone();
    let before = format!("<x{}/>{}", attributes(4000), levels(240, ""));

    walked_within(XAR, an_archive_of(200, &before), None).holds_only_what_it_charges("xar");
}

#[test]
fn what_a_volume_and_its_decoders_hold_is_held_in_the_reading() {
    let _alone = measured_alone();
    let contents = text(9, 200_000);

    let walked = walked_within(
        HFS_PLUS,
        a_volume_of_files_compressed_in_each_way(&contents),
        None,
    );

    walked.holds_only_what_it_charges("hfs plus");
    let whole = walked
        .parts
        .iter()
        .filter(|part| **part == PartSeen::of(&contents));
    assert_eq!(whole.count(), 3);
}

#[test]
fn the_files_listed_of_a_disc_are_held_in_the_reading_in_whichever_order_they_lie() {
    let _alone = measured_alone();
    for order in [
        OrderOnTheDisc::Ascending,
        OrderOnTheDisc::Descending,
        OrderOnTheDisc::Scattered,
    ] {
        for files in [1, 12, 80, 500, 12_000] {
            let walked = walked_within(ISO_9660, a_disc_of(files, order, false), None);

            walked.holds_only_what_it_charges(&format!("{files} files {order:?}"));
            assert!(walked.parts.len() >= files);
        }
    }
}

#[test]
fn what_is_joined_at_the_end_of_a_disc_is_held_one_at_a_time() {
    let _alone = measured_alone();
    let disc = a_disc_of(8000, OrderOnTheDisc::Ascending, true);

    let walked = walked_within(ISO_9660, disc, None);

    walked.holds_only_what_it_charges("joined at the end");
    assert_eq!(
        walked.parts.iter().filter(|part| part.length == 91).count(),
        4000
    );
}

#[test]
fn what_a_udf_volume_holds_is_held_in_the_reading() {
    let _alone = measured_alone();
    for (files, letters) in [(2, 5), (45, 230)] {
        let walked = walked_within(UDF, a_disc_of_udf_files(files, letters), None);

        walked.holds_only_what_it_charges(&format!("{files} UDF files"));
        assert!(walked.holds(&text(1, 100)));
    }
}

#[test]
fn the_links_of_a_text_and_the_text_are_held_in_the_reading() {
    let _alone = measured_alone();
    let long = format!(
        "<html><form action={}><a href={}>",
        "q".repeat(2000),
        "x".repeat(2000)
    );
    for (opened, piece) in [
        ("", "ftp: "),
        ("", "no links are here, "),
        ("<html>", "<a href=x title=y>"),
        ("<html><form action=q><a href=x>", "<img src=y>"),
        (long.as_str(), "<img src=y>"),
    ] {
        let memory = BoundedMemory::bounded_by(None);
        let text = filled_with(opened, piece);
        let before = ALLOCATOR.allocated();

        let links = links_in(
            text,
            CharacterReferences::NamedAndNumeric,
            &WorkMeter::unlimited(),
            &memory,
        )
        .unwrap();

        let held = ALLOCATOR.allocated() + LINKS_ARE_SOUGHT_IN - before;
        let charged = usize::try_from(memory.held()).unwrap();
        assert!(held <= charged + HELD_OUTSIDE_EVERY_BOUND, "{piece}");
        assert!(links.had_room());
        drop(links);
        assert_eq!(memory.held(), 0);
    }
}

#[test]
fn links_there_is_no_room_for_are_left_out_by_name_and_those_before_them_are_kept() {
    let _alone = measured_alone();
    let links_within = |most: Option<u64>| {
        let links = links_in(
            filled_with("<html>", "<a href=x title=y>"),
            CharacterReferences::NamedAndNumeric,
            &WorkMeter::unlimited(),
            &BoundedMemory::bounded_by(most),
        )
        .unwrap();
        (links.had_room(), links.count())
    };

    let (had_room, every) = links_within(Some(DEFAULT_READING));
    assert!(had_room);
    let (had_room, some) = links_within(Some(400 * 1024));
    assert!(!had_room);
    assert!(some > 0 && some < every);
    assert_eq!(links_within(Some(1024)), (false, 0));
}

fn every_format_with_its_contents() -> Vec<(&'static str, Module, Vec<u8>)> {
    let word = Language::Word;
    let held = word.holding(&text(1, 5000));
    let tag = format!("<q{}/>", attributes(4000));
    vec![
        (
            "word",
            xml_module(word),
            word.document(&format!("{held}{tag}{held}")),
        ),
        (
            "attributes",
            xml_module(word),
            a_word_document_of_a_tag_with(20_000),
        ),
        ("xar", XAR, an_archive_of(200, &tag)),
        (
            "hfs plus",
            HFS_PLUS,
            a_volume_of_files_compressed_in_each_way(&text(9, 200_000)),
        ),
        (
            "iso",
            ISO_9660,
            a_disc_of(2000, OrderOnTheDisc::Scattered, true),
        ),
        ("udf", UDF, a_disc_of_udf_files(45, 230)),
    ]
}

fn each_part_once(walked: &Walked) -> Vec<PartSeen> {
    let mut parts = walked.parts.clone();
    parts.sort_unstable();
    parts.dedup();
    parts
}

#[test]
fn a_reading_there_is_no_room_for_names_the_limit_and_leaves_what_it_found_scanned() {
    let _alone = measured_alone();
    for (name, module, file) in every_format_with_its_contents() {
        let whole = walked_within(module, file.clone(), None);
        assert!(!whole.limits.contains(&NO_ROOM), "{name}");
        let mut some_was_cut_short_after_a_part = false;
        for most in (8..22).flat_map(|power| [1u64 << power, 3u64 << (power - 1)]) {
            let walked = walked_within(module, file.clone(), Some(most));

            assert!(walked.most_charged_to_the_reading <= most, "{name}");
            let had_room = [NO_ROOM, Limit::ExtraSize]
                .iter()
                .all(|limit| !walked.limits.contains(limit));
            if had_room {
                assert_eq!(
                    each_part_once(&walked),
                    each_part_once(&whole),
                    "{name} within {most}"
                );
            }
            some_was_cut_short_after_a_part |= !had_room && !walked.parts.is_empty();
        }
        assert!(some_was_cut_short_after_a_part, "{name}");
    }
}

#[test]
fn ordinary_containers_nested_as_deep_as_a_scan_goes_fit_the_default_reading() {
    let _alone = measured_alone();
    let held = |language: Language| language.holding(&text(1, 60_000));
    let mut ordinary: Vec<_> = LANGUAGES
        .map(|language| {
            let document = language.document(&held(language).repeat(3));
            ("xml", xml_module(language), document)
        })
        .to_vec();
    ordinary.push(("xar", XAR, an_archive_of(200, "")));
    ordinary.push(("udf", UDF, a_disc_of_udf_files(45, 230)));
    ordinary.push((
        "iso",
        ISO_9660,
        a_disc_of(2000, OrderOnTheDisc::Ascending, false),
    ));
    ordinary.push((
        "hfs plus",
        HFS_PLUS,
        a_volume_of_files_compressed_in_each_way(&text(9, 200_000)),
    ));
    for (name, module, file) in ordinary {
        let walked = walked_within(module, file, Some(DEFAULT_READING / LEVELS_NESTED));

        assert!(!walked.limits.contains(&NO_ROOM), "{name}");
    }
}
