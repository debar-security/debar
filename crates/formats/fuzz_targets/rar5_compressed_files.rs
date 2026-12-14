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
const LARGEST_DECODER_HISTORY: u64 = 4 * 1024 * 1024;
const LARGEST_FILE: u64 = 8 * 1024 * 1024;
const WORK_BUDGET: u64 = 64 * 1024 * 1024;
const SETTINGS_BYTES: usize = 8;
const MOST_ENTRIES: u8 = 8;
const SHAPES: usize = 6;
const DECLARED_STEP: u64 = 1024;
const RAR5_MARKER: &[u8] = b"Rar!\x1a\x07\x01\x00";
const MAIN: u8 = 1;
const FILE: u8 = 2;
const HAS_DATA: u8 = 0x02;
const SOLID: u64 = 0x40;
const BEST_METHOD: u64 = 5 << 7;
const DICTIONARY_SHIFT: u32 = 10;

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

fn number(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let low = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            bytes.push(low);
            return bytes;
        }
        bytes.push(low | 0x80);
    }
}

fn framed(header: &[u8]) -> Vec<u8> {
    let mut sized = number(u64::try_from(header.len()).unwrap_or(0));
    sized.extend_from_slice(header);
    let mut crc = flate2::Crc::new();
    crc.update(&sized);
    let mut block = crc.sum().to_le_bytes().to_vec();
    block.extend(sized);
    block
}

fn file(packed: &[u8], declared: u64, compression: u64) -> Vec<u8> {
    let mut header = vec![FILE, HAS_DATA];
    header.extend(number(u64::try_from(packed.len()).unwrap_or(0)));
    header.push(0);
    header.extend(number(declared));
    header.push(0x20);
    header.extend(number(compression));
    header.push(0);
    header.push(1);
    header.push(b'f');
    let mut record = framed(&header);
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
    let mut archive = RAR5_MARKER.to_vec();
    archive.extend(framed(&[MAIN, 0, 0]));
    for (index, piece_of) in (0..entries).zip(packed.chunks(piece.max(1))) {
        let shape = shapes
            .get(usize::from(index) % SHAPES)
            .copied()
            .unwrap_or(0);
        let growing = if shape & 0x20 == 0 { 0 } else { index };
        let shift = u64::from((shape & 0x07).saturating_add(growing).min(0x0f));
        let solid = if shape & 0x10 == 0 { 0 } else { SOLID };
        let declared = u64::from(declared_seed.wrapping_add(index.wrapping_mul(37)))
            .saturating_mul(DECLARED_STEP);
        archive.extend(file(
            piece_of,
            declared,
            BEST_METHOD | (shift << DICTIONARY_SHIFT) | solid,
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
