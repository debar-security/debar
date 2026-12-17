#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

use std::alloc::System;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, MAIL_MESSAGES, ModuleContext, ModuleOutput,
    OLE2_DOCUMENTS, Object, ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault,
    ZIP_ARCHIVES,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const KIBIBYTE: usize = 1024;
const MEBIBYTE: usize = 1024 * KIBIBYTE;
const WORKING_STATE_BYTES: usize = 256 * KIBIBYTE;
const UNBOUNDED_ROOM: u64 = u64::MAX;

type Outcome = Result<(), Box<dyn std::error::Error>>;

struct CountingOnly;

struct Counted(u64);

impl ByteStore for CountingOnly {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Counted(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Counted {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self.0.saturating_add(bytes.length());
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: 0,
        })
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(Self(0))
    }
}

impl ObjectBytes for Counted {
    fn length(&self) -> u64 {
        0
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: 0,
        })
    }
}

struct Settings {
    kind: ObjectKind,
    most_files: Option<u64>,
    room_to_produce: u64,
    regenerated_reading: BoundedMemory,
}

impl Settings {
    fn unbounded(kind: ObjectKind) -> Self {
        Self {
            kind,
            most_files: None,
            room_to_produce: UNBOUNDED_ROOM,
            regenerated_reading: BoundedMemory::bounded_by(None),
        }
    }

    fn context<'s>(&self, held: &'s ProducedBytesHeld) -> ModuleContext<'s> {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: self.most_files,
                },
                room_to_produce: self.room_to_produce,
                most_files: self.most_files,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: self.kind,
                text_normalised_in_pieces_of: None,
            },
            None,
            WorkMeter::unlimited(),
            held,
            &DecoderHistoryHeld::default(),
            &self.regenerated_reading,
        )
        .keeping_produced_bytes_in(&CountingOnly)
    }
}

struct Walked {
    most_held_at_once: usize,
    outputs: usize,
    refusals: Vec<Reached>,
}

impl Walked {
    fn named(&self, limit: Limit) -> bool {
        self.refusals.iter().any(|reached| {
            matches!(reached, Reached::Alerting(named) | Reached::Silently(named) if *named == limit)
        })
    }
}

fn walked(
    module: &dyn FormatModule,
    file: Vec<u8>,
    settings: &Settings,
) -> Result<Walked, Box<dyn std::error::Error>> {
    let held = ProducedBytesHeld::default();
    let object = Object::held(file, WorkMeter::unlimited());
    let before = ALLOCATOR.allocated();
    let mut refusals = Vec::new();
    let mut opening = settings.context(&held);
    let mut parts = module.open(object, &mut opening)?;
    refusals.extend(opening.into_refusals());
    let mut outputs = 0usize;
    loop {
        let mut context = settings.context(&held);
        let output = parts.next(&mut context)?;
        refusals.extend(context.into_refusals());
        let Some(output) = output else {
            break;
        };
        if let ModuleOutput::Part(_) | ModuleOutput::Entry(_) = output {
            outputs = outputs.saturating_add(1);
        }
    }
    drop(parts);
    Ok(Walked {
        most_held_at_once: ALLOCATOR.max_allocated().saturating_sub(before),
        outputs,
        refusals,
    })
}

fn put(file: &mut [u8], at: usize, field: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let end = at.checked_add(field.len()).ok_or("the field fits")?;
    file.get_mut(at..end)
        .ok_or("the field lies inside the file")?
        .copy_from_slice(field);
    Ok(())
}

const OLE2_SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FREE_SECTOR: u32 = 0xffff_ffff;
const FAT_SECTOR: u32 = 0xffff_fffd;
const NO_ENTRY: u32 = 0xffff_ffff;

fn ole2_whose_root_child_lies_past_the_directorys_end(
    length: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut file = vec![0u8; length];
    put(&mut file, 0, &OLE2_SIGNATURE)?;
    put(&mut file, 0x1e, &9u16.to_le_bytes())?;
    put(&mut file, 0x20, &1u16.to_le_bytes())?;
    put(&mut file, 0x2c, &1u32.to_le_bytes())?;
    put(&mut file, 0x30, &0u32.to_le_bytes())?;
    put(&mut file, 0x38, &4096u32.to_le_bytes())?;
    put(&mut file, 0x3c, &END_OF_CHAIN.to_le_bytes())?;
    put(&mut file, 0x44, &END_OF_CHAIN.to_le_bytes())?;
    put(&mut file, 0x4c, &1u32.to_le_bytes())?;
    for slot in 1..109usize {
        put(&mut file, 0x4c + slot * 4, &FREE_SECTOR.to_le_bytes())?;
    }
    let root = 512usize;
    for (unit, letter) in "Root Entry".encode_utf16().enumerate() {
        put(&mut file, root + unit * 2, &letter.to_le_bytes())?;
    }
    put(&mut file, root + 64, &22u16.to_le_bytes())?;
    put(&mut file, root + 66, &[5])?;
    put(&mut file, root + 68, &NO_ENTRY.to_le_bytes())?;
    put(&mut file, root + 72, &NO_ENTRY.to_le_bytes())?;
    let highest_unit = u32::try_from(length.saturating_sub(512) >> 1)?;
    put(&mut file, root + 76, &highest_unit.to_le_bytes())?;
    put(&mut file, root + 116, &END_OF_CHAIN.to_le_bytes())?;
    let fat = 1024usize;
    put(&mut file, fat, &END_OF_CHAIN.to_le_bytes())?;
    put(&mut file, fat + 4, &FAT_SECTOR.to_le_bytes())?;
    for slot in 2..128usize {
        put(&mut file, fat + slot * 4, &FREE_SECTOR.to_le_bytes())?;
    }
    Ok(file)
}

#[test]
fn an_ole2_directory_index_past_the_end_of_the_directory_chain_holds_no_chain_past_its_end()
-> Outcome {
    let length = 4 * MEBIBYTE;
    let reading_memory = 512 * KIBIBYTE;
    let file = ole2_whose_root_child_lies_past_the_directorys_end(length)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(reading_memory)?)),
        ..Settings::unbounded(ObjectKind::Ole2)
    };

    let walked = walked(&OLE2_DOCUMENTS, file, &settings)?;

    assert!(
        walked.most_held_at_once <= reading_memory + WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte document",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn an_ole2_walk_whose_visited_entries_do_not_fit_the_regenerated_reading_memory_names_it() -> Outcome
{
    let length = 4 * MEBIBYTE;
    let file = ole2_whose_root_child_lies_past_the_directorys_end(length)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(1024)),
        ..Settings::unbounded(ObjectKind::Ole2)
    };

    let walked = walked(&OLE2_DOCUMENTS, file, &settings)?;

    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once <= WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte document",
        walked.most_held_at_once
    );
    Ok(())
}

fn filled_up_to(file: &mut Vec<u8>, length: usize, line: &[u8]) {
    while file.len().saturating_add(line.len()) <= length {
        file.extend_from_slice(line);
    }
}

#[test]
fn a_message_of_uuencode_begin_lines_holds_no_list_of_its_blocks() -> Outcome {
    let length = 2 * MEBIBYTE;
    let mut file = Vec::with_capacity(length);
    file.extend_from_slice(b"From: a@example.com\nSubject: b\n\n");
    filled_up_to(&mut file, length, b"begin 644 a\n");
    let settings = Settings {
        most_files: Some(10_000),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(&MAIL_MESSAGES, file, &settings)?;

    assert!(
        walked.most_held_at_once <= WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte message",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_mailbox_of_separator_lines_holds_no_list_of_its_separators() -> Outcome {
    let length = 2 * MEBIBYTE;
    let mut file = Vec::with_capacity(length);
    file.extend_from_slice(b"From a\n\n");
    filled_up_to(&mut file, length, b"From \n");
    let settings = Settings {
        most_files: Some(10_000),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(&MAIL_MESSAGES, file, &settings)?;

    assert!(
        walked.most_held_at_once <= WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte mailbox",
        walked.most_held_at_once
    );
    Ok(())
}

fn zip_of_empty_members(members: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    const LOCAL: usize = 31;
    const CENTRAL: usize = 47;
    let length = members * (LOCAL + CENTRAL) + 22;
    let mut file = Vec::with_capacity(length);
    for _ in 0..members {
        file.extend_from_slice(b"PK\x03\x04");
        file.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.push(b'a');
    }
    let central_start = u32::try_from(file.len())?;
    for member in 0..members {
        file.extend_from_slice(b"PK\x01\x02");
        file.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&u32::try_from(member * LOCAL)?.to_le_bytes());
        file.push(b'a');
    }
    let central_length = u32::try_from(file.len())?.saturating_sub(central_start);
    let count = u16::try_from(members.min(usize::from(u16::MAX)))?;
    file.extend_from_slice(b"PK\x05\x06");
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&central_length.to_le_bytes());
    file.extend_from_slice(&central_start.to_le_bytes());
    file.extend_from_slice(&[0; 2]);
    Ok(file)
}

#[test]
fn a_zip_whose_central_records_do_not_fit_the_regenerated_reading_memory_names_it() -> Outcome {
    let members = 50_000;
    let room = 64 * KIBIBYTE;
    let file = zip_of_empty_members(members)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(room)?)),
        ..Settings::unbounded(ObjectKind::Zip)
    };

    let walked = walked(&ZIP_ARCHIVES, file, &settings)?;

    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once <= room + WORKING_STATE_BYTES,
        "{} bytes held at once listing {members} members",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_zip_whose_central_records_fit_the_regenerated_reading_memory_lists_every_member() -> Outcome {
    let members = 100;
    let file = zip_of_empty_members(members)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(64 * KIBIBYTE)?)),
        room_to_produce: 0,
        ..Settings::unbounded(ObjectKind::Zip)
    };

    let walked = walked(&ZIP_ARCHIVES, file, &settings)?;

    assert!(
        !walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.outputs >= members,
        "{} outputs for {members} members",
        walked.outputs
    );
    Ok(())
}
