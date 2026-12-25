#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    ByteStore, CABINET_ARCHIVES, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleOutput, Object, PartBytes,
    ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const WORK_BUDGET: u64 = 16 * 1024 * 1024;
const HISTORY_FOR_EVERY_WINDOW: u64 = 4 * 1024 * 1024;
const NO_HISTORY: u64 = 0;
const QUANTUM: u16 = 2;
const SMALLEST_WINDOW: u8 = 10;
const WINDOWS: u8 = 12;
const SETTINGS_BYTES: usize = 4;
const MOST_FILES: u8 = 8;
const FILE_BYTES: usize = 4;
const OFFSET_STEP: u32 = 3;
const BLOCK_STEP: usize = 251;
const LARGEST_BLOCK_BYTES: usize = 0xffff;
const HEADER_BYTES: usize = 36;
const FOLDER_BYTES: usize = 8;
const FILE_ENTRY_BYTES: usize = 18;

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
            largest_decoder_history,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::MicrosoftCabinet,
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

#[derive(Debug, Clone, Copy)]
struct Listed {
    offset: u32,
    length: u32,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct File {
    bytes: Vec<u8>,
    named: Vec<Reached>,
}

#[expect(clippy::unwrap_used)]
fn cabinet_of(window: u8, blocks: &[&[u8]], files: &[Listed]) -> Vec<u8> {
    let files_at = HEADER_BYTES.saturating_add(FOLDER_BYTES);
    let data_at = files_at.saturating_add(FILE_ENTRY_BYTES.saturating_mul(files.len()));
    let mut cabinet = b"MSCF\0\0\0\0\xff\xff\xff\0\0\0\0\0".to_vec();
    cabinet.extend_from_slice(&u32::try_from(files_at).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&[0, 0, 0, 0, 3, 1, 1, 0]);
    cabinet.extend_from_slice(&u16::try_from(files.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&[0; 6]);
    cabinet.extend_from_slice(&u32::try_from(data_at).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&u16::try_from(blocks.len()).unwrap().to_le_bytes());
    cabinet.extend_from_slice(&(QUANTUM | u16::from(window) << 8).to_le_bytes());
    for file in files {
        cabinet.extend_from_slice(&file.length.to_le_bytes());
        cabinet.extend_from_slice(&file.offset.to_le_bytes());
        cabinet.extend_from_slice(b"\0\0\0\0\0\0\0\0f\0");
    }
    for block in blocks {
        cabinet.extend_from_slice(&[0; 4]);
        cabinet.extend_from_slice(&u16::try_from(block.len()).unwrap().to_le_bytes());
        cabinet.extend_from_slice(&0x8000u16.to_le_bytes());
        cabinet.extend_from_slice(block);
    }
    cabinet
}

#[expect(clippy::unwrap_used)]
fn files_of(cabinet: &[u8], largest_decoder_history: u64) -> Option<Vec<File>> {
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let object = Object::held(cabinet.to_vec(), WorkMeter::allowing(WORK_BUDGET));
    let mut opening = context(&held, &history, largest_decoder_history);
    let mut outputs = CABINET_ARCHIVES.open(object, &mut opening).ok()?;
    let mut files: Vec<File> = Vec::new();
    loop {
        let mut walking = context(&held, &history, largest_decoder_history);
        let output = outputs.next(&mut walking);
        if let Some(last) = files.last_mut() {
            last.named.extend(walking.into_refusals());
        }
        match output.ok()? {
            Some(ModuleOutput::Entry(_)) => files.push(File::default()),
            Some(ModuleOutput::Part(part)) => {
                if let (PartBytes::Decoded { kept, .. }, Some(file)) =
                    (part.bytes, files.last_mut())
                {
                    file.bytes = vec![0; usize::try_from(kept.length()).unwrap()];
                    kept.read_at(0, &mut file.bytes).unwrap();
                }
            }
            Some(_) => {}
            None => break,
        }
    }
    drop(outputs);
    assert!(
        history.bytes() == 0,
        "the decoder's window is still charged once the cabinet is walked"
    );
    Some(files)
}

fn each_file_holds_its_part_of_the_folder(files: &[File], listed: &[Listed], folder: &[u8]) {
    for (file, listed) in files.iter().zip(listed) {
        let offset = usize::try_from(listed.offset).unwrap_or(usize::MAX);
        let decoded = folder.get(offset..).unwrap_or_default();
        let common = decoded.len().min(file.bytes.len());
        assert!(
            decoded.get(..common) == file.bytes.get(..common),
            "{listed:?} does not hold its part of its folder"
        );
        let length = usize::try_from(listed.length).unwrap_or(usize::MAX);
        assert!(
            file.bytes.len() <= length,
            "{listed:?} holds {} bytes",
            file.bytes.len()
        );
        assert!(
            file.bytes.len() == length
                || file
                    .named
                    .contains(&Reached::Silently(Limit::DamagedStructure)),
            "{listed:?} holds {} bytes and names {:?}",
            file.bytes.len(),
            file.named
        );
    }
}

fn blocks_in(data: &[u8], cutting: u8) -> Vec<&[u8]> {
    let each = if cutting == 0 {
        LARGEST_BLOCK_BYTES
    } else {
        usize::from(cutting).saturating_mul(BLOCK_STEP)
    };
    data.chunks(each).collect()
}

fn fuzzed(input: &[u8]) {
    let Some((settings, rest)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [window, count, cutting, scale] = *settings;
    let count = usize::from(count % MOST_FILES).saturating_add(1);
    let Some((described, data)) = rest.split_at_checked(count.saturating_mul(FILE_BYTES)) else {
        return;
    };
    let window = SMALLEST_WINDOW.saturating_add(window % WINDOWS);
    let step = if scale & 1 == 0 { 1 } else { OFFSET_STEP };
    let (described, _) = described.as_chunks::<FILE_BYTES>();
    let listed: Vec<Listed> = described
        .iter()
        .map(|[offset, more_offset, length, more_length]| Listed {
            offset: u32::from(u16::from_le_bytes([*offset, *more_offset])).saturating_mul(step),
            length: u32::from(u16::from_le_bytes([*length, *more_length])).saturating_mul(step),
        })
        .collect();
    let folder_end = listed
        .iter()
        .map(|file| file.offset.saturating_add(file.length))
        .max()
        .unwrap_or(0);
    let blocks = blocks_in(data, cutting);
    let cabinet = cabinet_of(window, &blocks, &listed);
    let as_one_file = cabinet_of(
        window,
        &blocks,
        &[Listed {
            offset: 0,
            length: folder_end,
        }],
    );
    ALLOCATOR
        .set_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES))
        .ok();
    let held = files_of(&cabinet, HISTORY_FOR_EVERY_WINDOW);
    let decoded_again = files_of(&cabinet, NO_HISTORY);
    let folder = files_of(&as_one_file, HISTORY_FOR_EVERY_WINDOW);
    if let (Some(held), Some(decoded_again)) = (&held, &decoded_again) {
        assert!(
            held == decoded_again,
            "a folder decoded again for each file gave other files"
        );
    }
    if let (Some(held), Some([folder])) = (&held, folder.as_deref()) {
        each_file_holds_its_part_of_the_folder(held, &listed, &folder.bytes);
    }
    ALLOCATOR.set_limit(usize::MAX).ok();
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
