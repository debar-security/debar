#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/tests/builders/rar14_archive.rs"]
#[allow(dead_code)]
mod rar14_archive;
#[path = "../../../acceptance/tests/builders/rar15_compression.rs"]
#[allow(dead_code)]
mod rar15_compression;

use std::rc::Rc;

use debar_formats::{
    ByteStore, ContainerEntry, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleOutput, Object, PartBytes,
    ProducedBytesHeld, Production, RAR_ARCHIVES, Reached, Room, StoreError, StoreFault,
};

use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use rar14_archive::{Archive14, Comment14, Entry14};
use rar15_compression::{Op, Writer, literals};
const DEFAULT_DECODER_HISTORY: u64 = 64 * 1024 * 1024;

const UNBOUNDED: Room = Room {
    scan_time_spent: false,
    largest_file: None,
    scan_bytes_left: None,
    files_left: None,
};

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn context<'h>(
    held: &'h ProducedBytesHeld,
    history: &'h DecoderHistoryHeld,
    largest_decoder_history: u64,
) -> ModuleContext<'h> {
    ModuleContext::new(
        ContextOfTheObject {
            room: UNBOUNDED,
            room_to_produce: u64::MAX,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            largest_decoder_history,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Rar,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        history,
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

struct Walked {
    parts: Vec<Vec<u8>>,
    entries: Vec<ContainerEntry>,
    reached: Vec<Limit>,
}

fn walked(archive: Vec<u8>) -> Walked {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut opening = context(&held, &history, DEFAULT_DECODER_HISTORY);
    let object = Object::held(archive, WorkMeter::unlimited());
    let mut module_entries = RAR_ARCHIVES.open(object.clone(), &mut opening).unwrap();
    let mut reached = refusals(opening);
    let (mut parts, mut entries) = (Vec::new(), Vec::new());
    loop {
        let mut walking = context(&held, &history, DEFAULT_DECODER_HISTORY);
        let output = module_entries.next(&mut walking).unwrap();
        reached.extend(refusals(walking));
        match output {
            Some(ModuleOutput::Part(part)) => parts.push(bytes_of(&object, part.bytes)),
            Some(ModuleOutput::Entry(entry)) => entries.push(entry),
            Some(_) => {}
            None => {
                return Walked {
                    parts,
                    entries,
                    reached,
                };
            }
        }
    }
}
fn refusals(context: ModuleContext<'_>) -> Vec<Limit> {
    context
        .into_refusals()
        .into_iter()
        .map(|reached| match reached {
            Reached::Alerting(limit)
            | Reached::Silently(limit)
            | Reached::InTheLinesAt { limit, .. }
            | Reached::CuttingShort(limit)
            | Reached::BeyondTheReference(limit)
            | Reached::ByTheReferenceAlone(limit)
            | Reached::DecliningTrust(limit) => limit,
        })
        .collect()
}
fn bytes_of(archive: &Object<'_>, bytes: PartBytes<'_>) -> Vec<u8> {
    let read = |source: &dyn ObjectBytes| {
        let mut all = vec![0u8; usize::try_from(source.length()).unwrap()];
        source.read_at(0, &mut all).unwrap();
        all
    };
    match bytes {
        PartBytes::Decoded { kept, .. } => read(kept.as_ref()),
        PartBytes::Produced(produced) => produced,
        PartBytes::Window { offset, length } => read(&archive.window(offset, length).unwrap()),
        _ => panic!("a RAR part is kept, produced or a window"),
    }
}

fn compressed(ops: &[Op]) -> Vec<u8> {
    Writer::new().entry(ops)
}

#[test]
fn a_rar_1_4_archive_behind_a_rar_prefix_has_its_stored_and_version_13_files_scanned() {
    let stored = b"a stored file of a RAR 1.4 archive".to_vec();
    let mut ops = literals(b"a compressed file, ");
    ops.push(Op::LongMatch {
        length: 40,
        distance: 19,
    });
    let decoded = Writer::output_of(&ops, &[]);
    let walked = walked(
        Archive14::new(&[
            Entry14::stored("a.txt", &stored),
            Entry14::stored("b.txt", &decoded).packed_as(compressed(&ops)),
            Entry14::stored("c.txt", b"a version 10 file")
                .packed_as(b"packed by RAR 1.3".to_vec())
                .of_version_byte(1),
        ])
        .bytes(),
    );
    assert_eq!(walked.parts, [stored, decoded]);
    assert_eq!(walked.reached, [Limit::UndecodedCompression]);
    let names: Vec<_> = walked
        .entries
        .iter()
        .map(|entry| (entry.name.clone().unwrap(), entry.position))
        .collect();
    assert_eq!(
        names,
        [
            (b"a.txt".to_vec(), 1),
            (b"b.txt".to_vec(), 2),
            (b"c.txt".to_vec(), 3)
        ]
    );
}

#[test]
fn a_rar_1_4_marker_past_offset_7_opens_only_with_rsfx_at_offset_28() {
    let stored = b"a stored file behind a self-extractor".to_vec();
    let mut prefix = b"Rar!\0\0\0".to_vec();
    prefix.resize(40, b'x');
    let without = Archive14::new(&[Entry14::stored("a.txt", &stored)])
        .behind(&prefix)
        .bytes();
    let without = walked(without);
    assert!(without.parts.is_empty(), "{:?}", without.parts);
    prefix[28..32].copy_from_slice(b"RSFX");
    let with = Archive14::new(&[Entry14::stored("a.txt", &stored)])
        .behind(&prefix)
        .bytes();
    assert_eq!(walked(with).parts, [stored]);
}

#[test]
fn a_rar_1_4_entry_is_tested_with_its_name_sizes_and_encryption() {
    let walked = walked(
        Archive14::new(&[
            Entry14::directory("dir"),
            Entry14::stored("dir\\a.txt", b"inside the directory"),
            Entry14::stored("e.txt", b"encrypted bytes").encrypted(),
            Entry14::stored("big.txt", b"small").declaring(u32::MAX),
        ])
        .bytes(),
    );
    let tested: Vec<_> = walked
        .entries
        .iter()
        .map(|entry| {
            (
                entry.name.clone().unwrap(),
                entry.compressed_size,
                entry.real_size,
                entry.encrypted,
            )
        })
        .collect();
    assert_eq!(
        tested,
        [
            (b"dir".to_vec(), 0, 0, false),
            (b"dir/a.txt".to_vec(), 20, 20, false),
            (b"e.txt".to_vec(), 15, 15, true),
            (b"big.txt".to_vec(), 5, 4_294_967_295, false),
        ]
    );
    assert_eq!(walked.parts[0], b"inside the directory");
    assert!(
        walked.reached.contains(&Limit::Encrypted),
        "{:?}",
        walked.reached
    );
}

#[test]
fn a_rar_1_4_entry_states_its_16_bit_checksum_as_its_check() {
    let entries = walked(
        Archive14::new(&[
            Entry14::stored("a.txt", b"abcd"),
            Entry14::stored("b.txt", b"other").with_checksum(0xfffe),
        ])
        .bytes(),
    )
    .entries;
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.stated_check)
            .collect::<Vec<_>>(),
        [
            Some(u32::from(rar14_archive::checksum(b"abcd"))),
            Some(0xfffe)
        ]
    );
}

#[test]
fn a_rar_1_4_file_failing_its_checksum_is_scanned_all_the_same() {
    let stored = b"a file whose checksum is wrong".to_vec();
    let walked =
        walked(Archive14::new(&[Entry14::stored("a.txt", &stored).with_checksum(0x1234)]).bytes());
    assert_eq!(walked.parts, [stored]);
    assert!(walked.reached.is_empty(), "{:?}", walked.reached);
}

#[test]
fn rar_1_4_comments_stored_and_packed_with_the_comment_key_are_scanned_before_the_entries() {
    let after = b"the file after the comment".to_vec();
    let stored = walked(
        Archive14::new(&[Entry14::stored("a.txt", &after)])
            .with_comment(Comment14::Stored(
                b"MARK stored before NUL\0after it".to_vec(),
            ))
            .bytes(),
    );
    assert_eq!(
        stored.parts,
        [b"MARK stored before NUL\0".to_vec(), after.clone()]
    );
    let mut ops = literals(b"a packed comment, ");
    ops.push(Op::LongMatch {
        length: 20,
        distance: 18,
    });
    let decoded = Writer::output_of(&ops, &[]);
    let packed = walked(
        Archive14::new(&[Entry14::stored("a.txt", &after)])
            .with_comment(Comment14::Packed {
                declared: 20,
                packed: compressed(&ops),
            })
            .bytes(),
    );
    let mut object = decoded;
    object.push(0);
    assert_eq!(packed.parts, [object, after]);
}

#[test]
fn a_rar_1_4_entry_is_solid_when_the_main_header_is_marked_solid() {
    let first_ops = literals(b"0123456789 the first file");
    let second_ops = [
        Op::LongMatch {
            length: 11,
            distance: 25,
        },
        Op::Literal(b'!'),
    ];
    let first = Writer::output_of(&first_ops, &[]);
    let second = Writer::output_of(&second_ops, &first);
    let mut writer = Writer::new();
    let first_packed = writer.entry(&first_ops);
    let second_packed = writer.entry(&second_ops);
    let walked = walked(
        Archive14::new(&[
            Entry14::stored("a.txt", &first).packed_as(first_packed),
            Entry14::stored("e.txt", b"skipped, encrypted").encrypted(),
            Entry14::stored("b.txt", &second).packed_as(second_packed),
        ])
        .marked_as_solid()
        .bytes(),
    );
    assert_eq!(walked.parts, [first, second]);
}

#[test]
fn a_rar_1_4_walk_ends_at_a_file_header_it_cannot_read_and_names_the_damage() {
    let first = b"the file before the damage".to_vec();
    let mut archive = Archive14::new(&[Entry14::stored("a.txt", &first)]).bytes();
    archive.extend([0u8; 30]);
    let walked = walked(archive);
    assert_eq!(walked.parts, [first]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_rar_1_4_main_header_smaller_than_7_bytes_is_read_with_no_flags_and_names_the_damage() {
    let stored = b"read from after the fixed fields".to_vec();
    let mut archive = Archive14::new(&[Entry14::stored("a.txt", &stored)])
        .marked_as_solid()
        .bytes();
    archive[11..13].copy_from_slice(&5u16.to_le_bytes());
    let walked = walked(archive);
    assert_eq!(walked.parts, [stored]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_rar_1_4_file_cut_short_is_scanned_as_far_as_it_goes() {
    let stored = b"a file the archive cuts short after these words".to_vec();
    let mut archive = Archive14::new(&[Entry14::stored("a.txt", &stored)]).bytes();
    archive.truncate(archive.len() - 10);
    let walked = walked(archive);
    assert_eq!(walked.parts, [stored[..stored.len() - 10].to_vec()]);
    assert!(!walked.reached.is_empty(), "{:?}", walked.reached);
    assert!(
        walked
            .reached
            .iter()
            .all(|limit| *limit == Limit::DamagedStructure),
        "{:?}",
        walked.reached
    );
}

#[test]
fn a_rar_1_4_packed_comment_decoding_short_of_its_declared_size_is_scanned_and_names_the_damage() {
    let after = b"the file after the comment".to_vec();
    let ops = literals(b"a packed comment that stops short");
    let decoded = Writer::output_of(&ops, &[]);
    let walked = walked(
        Archive14::new(&[Entry14::stored("a.txt", &after)])
            .with_comment(Comment14::Packed {
                declared: 200,
                packed: compressed(&ops),
            })
            .bytes(),
    );
    let mut object = decoded;
    object.push(0);
    assert_eq!(walked.parts, [object, after]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}

#[test]
fn a_rar_1_4_comment_whose_length_or_size_field_the_object_cuts_names_the_damage() {
    let stored = Archive14::new(&[])
        .with_comment(Comment14::Stored(b"a stored comment".to_vec()))
        .bytes();
    let packed = Archive14::new(&[])
        .with_comment(Comment14::Packed {
            declared: 20,
            packed: compressed(&literals(b"a packed comment")),
        })
        .bytes();
    let marker_and_main_header = 7 + 7;
    for cut in [
        stored[..=marker_and_main_header].to_vec(),
        packed[..marker_and_main_header + 3].to_vec(),
    ] {
        let walked = walked(cut);
        assert!(walked.parts.is_empty(), "{:?}", walked.parts);
        assert_eq!(walked.reached, [Limit::DamagedStructure]);
    }
}

#[test]
fn a_rar_1_4_stored_comment_the_object_cuts_is_scanned_as_far_as_it_goes_and_names_the_damage() {
    let text = b"a stored comment the end of the object cuts short".to_vec();
    let mut archive = Archive14::new(&[])
        .with_comment(Comment14::Stored(text.clone()))
        .bytes();
    archive.truncate(archive.len() - 20);
    let walked = walked(archive);
    let mut object = text[..text.len() - 20].to_vec();
    object.push(0);
    assert_eq!(walked.parts, [object]);
    assert_eq!(walked.reached, [Limit::DamagedStructure]);
}
