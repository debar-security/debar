#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, ModuleContext, ModuleOutput, Object, PartBytes, ProducedBytesHeld, Production,
    RAR_ARCHIVES, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 48 * 1024 * 1024;
const LARGEST_DECODER_HISTORY: u64 = 8 * 1024 * 1024;
const LARGEST_FILE: u64 = 64 * 1024;
const AT_THE_LIMIT: u8 = 0x80;
const BELOW_THE_LIMIT_MASK: u8 = 0x7f;
const WORK_BUDGET: u64 = 64 * 1024 * 1024;
const SETTINGS_BYTES: usize = 8;
const MOST_ENTRIES: u8 = 8;
const SHAPES: usize = 6;
const DECLARED_STEP: u32 = 1024;
const RAR4_MARKER: &[u8] = b"Rar!\x1a\x07\x00";
const MAIN: u8 = 0x73;
const FILE: u8 = 0x74;
const DATA_FOLLOWS: u16 = 0x8000;
const SOLID: u16 = 0x0010;
const WINDOW_SHIFT: u16 = 5;
const VERSIONS: [u8; 5] = [15, 20, 26, 13, 14];
const VERSION_SHIFT: u32 = 5;
const SOLID_ARCHIVE: u16 = 0x0008;
const SOLID_ARCHIVE_BIT: u8 = 0x80;
const BEST_METHOD: u8 = 0x35;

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

fn low_crc16(bytes: &[u8]) -> [u8; 2] {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    let low = u16::try_from(crc.sum() & 0xffff).unwrap_or(0);
    low.to_le_bytes()
}

fn header_block(kind: u8, flags: u16, fields: &[u8]) -> Vec<u8> {
    let size = u16::try_from(fields.len().saturating_add(7)).unwrap_or(u16::MAX);
    let mut header = vec![kind];
    header.extend(flags.to_le_bytes());
    header.extend(size.to_le_bytes());
    header.extend_from_slice(fields);
    let mut block = low_crc16(&header).to_vec();
    block.extend(header);
    block
}

fn file(packed: &[u8], declared: u32, flags: u16, version: u8) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend(u32::try_from(packed.len()).unwrap_or(0).to_le_bytes());
    fields.extend(declared.to_le_bytes());
    fields.push(2);
    fields.extend([0; 4]);
    fields.extend([0; 4]);
    fields.push(version);
    fields.push(BEST_METHOD);
    fields.extend(1u16.to_le_bytes());
    fields.extend(0x20u32.to_le_bytes());
    fields.push(b'f');
    let mut record = header_block(FILE, DATA_FOLLOWS | flags, &fields);
    record.extend_from_slice(packed);
    record
}

fn archive_from(settings: [u8; SETTINGS_BYTES], packed: &[u8]) -> Vec<u8> {
    let [count, shapes @ .., declared_seed] = settings;
    let entries = count
        .checked_rem(MOST_ENTRIES)
        .unwrap_or(0)
        .saturating_add(1);
    let piece = packed.len().checked_div(usize::from(entries)).unwrap_or(0);
    let mut archive = RAR4_MARKER.to_vec();
    let main_flags = if count & SOLID_ARCHIVE_BIT == 0 {
        0
    } else {
        SOLID_ARCHIVE
    };
    archive.extend(header_block(MAIN, main_flags, &[0; 6]));
    for index in 0..entries {
        let from = piece.saturating_mul(usize::from(index));
        let to = if index.saturating_add(1) == entries {
            packed.len()
        } else {
            from.saturating_add(piece)
        };
        let piece_of = packed.get(from..to).unwrap_or_default();
        let shape = shapes
            .get(usize::from(index) % SHAPES)
            .copied()
            .unwrap_or(0);
        let window = u16::from(shape & 0x07).min(6);
        let solid = if shape & 0x10 == 0 { 0 } else { SOLID };
        let seed = declared_seed.wrapping_add(index.wrapping_mul(37));
        let declared = if declared_seed & AT_THE_LIMIT == 0 {
            u32::from(seed).saturating_mul(DECLARED_STEP)
        } else {
            u32::try_from(LARGEST_FILE)
                .unwrap_or(u32::MAX)
                .saturating_sub(u32::from(seed & BELOW_THE_LIMIT_MASK))
        };
        let version = VERSIONS
            .get(
                usize::from(shape >> VERSION_SHIFT)
                    .checked_rem(VERSIONS.len())
                    .unwrap_or(0),
            )
            .copied()
            .unwrap_or(0);
        archive.extend(file(
            piece_of,
            declared,
            (window << WINDOW_SHIFT) | solid,
            version,
        ));
    }
    archive
}

fn context<'h>(
    held: &'h ProducedBytesHeld,
    history: &'h DecoderHistoryHeld,
    work: &WorkMeter,
) -> ModuleContext<'h> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: Some(LARGEST_FILE),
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
            largest_decoder_history: LARGEST_DECODER_HISTORY,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Rar,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        held,
        history,
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

fn fuzzed(input: &[u8]) {
    let Some((settings, packed)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let archive = archive_from(*settings, packed);
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
        .ok();
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let work = WorkMeter::allowing(WORK_BUDGET);
    let object = Object::held(archive, work.clone());
    let mut opening = context(&held, &history, &work);
    let Ok(mut entries) = RAR_ARCHIVES.open(object, &mut opening) else {
        return;
    };
    loop {
        let mut walking = context(&held, &history, &work);
        match entries.next(&mut walking) {
            Ok(Some(ModuleOutput::Part(part))) => {
                if let PartBytes::Kept(bytes) = part.bytes {
                    assert!(
                        bytes.length() <= LARGEST_FILE,
                        "a file decoded to {} bytes where the room is {LARGEST_FILE}",
                        bytes.length()
                    );
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    drop(entries);
    assert!(
        history.bytes() == 0,
        "the decoder's history is still charged once the archive is walked"
    );
    ALLOCATOR.set_limit(usize::MAX).ok();
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
