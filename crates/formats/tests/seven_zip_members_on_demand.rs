#![forbid(unsafe_code)]

use std::cell::Cell;
use std::rc::Rc;

use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object,
    PartBytes, ProducedBytesHeld, Production, Reached, Room, SEVEN_ZIP_ARCHIVES, StoreError,
    StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

type Outcome = Result<(), Box<dyn std::error::Error>>;

const SIGNATURE_AND_VERSION: &[u8] = b"7z\xbc\xaf\x27\x1c\x00\x04";
const SIGNATURE_HEADER_BYTES: usize = 32;
const HEADER: u8 = 0x01;
const MAIN_STREAMS_INFO: u8 = 0x04;
const FILES_INFO: u8 = 0x05;
const PACK_INFO: u8 = 0x06;
const UNPACK_INFO: u8 = 0x07;
const SUBSTREAMS_INFO: u8 = 0x08;
const SIZE: u8 = 0x09;
const FOLDER: u8 = 0x0b;
const CODERS_UNPACK_SIZE: u8 = 0x0c;
const NUMBER_OF_UNPACK_STREAMS: u8 = 0x0d;
const NAME: u8 = 0x11;
const END: u8 = 0x00;
const ONE_SIMPLE_COPY_CODER: [u8; 3] = [1, 0x01, 0x00];
const DEFAULT_DECODER_HISTORY: u64 = 64 * 1024 * 1024;
const EARLIER_FILE_BYTES: usize = 1000;
const LATER_FILE_BYTES: usize = 200 * 1024;

const UNBOUNDED: Room = Room {
    scan_time_spent: false,
    largest_file: None,
    scan_bytes_left: None,
    files_left: None,
};

fn number(value: u64) -> Vec<u8> {
    let little_endian = value.to_le_bytes();
    let mut extra = 0u32;
    while extra < 8
        && 1u64
            .checked_shl(extra.saturating_add(1).saturating_mul(7))
            .is_some_and(|capacity| value >= capacity)
    {
        extra = extra.saturating_add(1);
    }
    let marker = 0xffu8.checked_shr(extra).map_or(0xff, |low| !low);
    let high = value
        .checked_shr(extra.saturating_mul(8))
        .and_then(|high| u8::try_from(high).ok())
        .unwrap_or(0);
    let mut written = vec![marker | high];
    written.extend(
        little_endian
            .iter()
            .take(usize::try_from(extra).unwrap_or(0)),
    );
    written
}

fn copy_folder_of(files: &[&[u8]]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let packed = files.concat();
    let packed_length = u64::try_from(packed.len())?;
    let mut header = vec![HEADER, MAIN_STREAMS_INFO, PACK_INFO];
    header.extend(number(0));
    header.extend(number(1));
    header.push(SIZE);
    header.extend(number(packed_length));
    header.extend([END, UNPACK_INFO, FOLDER]);
    header.extend(number(1));
    header.push(0);
    header.extend(ONE_SIMPLE_COPY_CODER);
    header.push(CODERS_UNPACK_SIZE);
    header.extend(number(packed_length));
    header.extend([END, SUBSTREAMS_INFO, NUMBER_OF_UNPACK_STREAMS]);
    header.extend(number(u64::try_from(files.len())?));
    header.push(SIZE);
    for file in files.iter().take(files.len().saturating_sub(1)) {
        header.extend(number(u64::try_from(file.len())?));
    }
    header.extend([END, END, FILES_INFO]);
    header.extend(number(u64::try_from(files.len())?));
    let mut names = vec![0u8];
    for index in 0..files.len() {
        let name = format!("{index}.bin");
        for unit in name.encode_utf16().chain([0]) {
            names.extend_from_slice(&unit.to_le_bytes());
        }
    }
    header.push(NAME);
    header.extend(number(u64::try_from(names.len())?));
    header.extend(names);
    header.extend([END, END]);

    let mut header_check = Crc::new();
    header_check.update(&header);
    let mut archive = SIGNATURE_AND_VERSION.to_vec();
    archive.extend_from_slice(&0u32.to_le_bytes());
    archive.extend_from_slice(&packed_length.to_le_bytes());
    archive.extend_from_slice(&u64::try_from(header.len())?.to_le_bytes());
    archive.extend_from_slice(&header_check.sum().to_le_bytes());
    debug_assert_eq!(archive.len(), SIGNATURE_HEADER_BYTES);
    archive.extend(packed);
    archive.extend(header);
    Ok(archive)
}

struct SpillFailingPast {
    kept_up_to: u64,
    written: Rc<Cell<u64>>,
    fault_published: Rc<Cell<bool>>,
}

impl ByteStore for SpillFailingPast {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(FaultLatchedPast {
            kept: Vec::new(),
            kept_up_to: self.kept_up_to,
            written: Rc::clone(&self.written),
            fault: None,
            fault_published: Rc::clone(&self.fault_published),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

struct FaultLatchedPast {
    kept: Vec<u8>,
    kept_up_to: u64,
    written: Rc<Cell<u64>>,
    fault: Option<StoreFault>,
    fault_published: Rc<Cell<bool>>,
}

impl Production for FaultLatchedPast {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let written = self.written.get().saturating_add(bytes.length());
        self.written.set(written);
        if written > self.kept_up_to {
            self.fault
                .get_or_insert(StoreFault::BoundExceeded { kept_bound: 0 });
        } else if self.fault.is_none() {
            self.kept.extend_from_slice(bytes);
        }
        Ok(())
    }

    fn length(&self) -> u64 {
        self.kept.as_slice().length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.kept.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        self.fault.as_ref().map_or(Ok(()), Err)
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        if self.fault.is_some() {
            self.fault_published.set(true);
        }
        Rc::new(Kept(self.kept))
    }
}

struct Kept(Vec<u8>);

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

fn context<'s>(
    held: &'s ProducedBytesHeld,
    history: &'s DecoderHistoryHeld,
    store: &'s dyn ByteStore,
) -> ModuleContext<'s> {
    context_reading_within(held, history, store, &BoundedMemory::default())
}

fn context_reading_within<'s>(
    held: &'s ProducedBytesHeld,
    history: &'s DecoderHistoryHeld,
    store: &'s dyn ByteStore,
    reading: &BoundedMemory,
) -> ModuleContext<'s> {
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
            largest_decoder_history: DEFAULT_DECODER_HISTORY,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::SevenZip,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        history,
        reading,
    )
    .keeping_produced_bytes_in(store)
}

fn read_whole(bytes: &PartBytes<'_>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (PartBytes::Kept(kept)
    | PartBytes::KeptCopy { kept, .. }
    | PartBytes::Decoded { kept, .. }) = bytes
    else {
        return Err("a decoded 7z file is kept".into());
    };
    let mut read = vec![0; usize::try_from(kept.length())?];
    kept.read_at(0, &mut read)?;
    Ok(read)
}

fn distinct_bytes(count: usize, seed: u8) -> Vec<u8> {
    (0..count)
        .map(|at| u8::try_from(at % 251).unwrap_or(0) ^ seed)
        .collect()
}

#[test]
fn a_store_fault_writing_a_later_file_of_a_7z_folder_comes_after_the_earlier_file_is_handed_on()
-> Outcome {
    let earlier = distinct_bytes(EARLIER_FILE_BYTES, 0x11);
    let later = distinct_bytes(LATER_FILE_BYTES, 0x5a);
    let archive = copy_folder_of(&[&earlier, &later])?;
    let fault_published = Rc::new(Cell::new(false));
    let store = SpillFailingPast {
        kept_up_to: earlier.as_slice().length(),
        written: Rc::new(Cell::new(0)),
        fault_published: Rc::clone(&fault_published),
    };
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut members = SEVEN_ZIP_ARCHIVES.open(
        Object::held(archive, WorkMeter::unlimited()),
        &mut context(&held, &history, &store),
    )?;

    let mut handed_on = Vec::new();
    let ended = loop {
        match members.next(&mut context(&held, &history, &store)) {
            Ok(Some(ModuleOutput::Part(part))) => {
                handed_on.push((read_whole(&part.bytes)?, fault_published.get()));
            }
            Ok(Some(_)) => {}
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };

    assert_eq!(
        handed_on.first(),
        Some(&(earlier, false)),
        "the earlier file is handed on whole before any fault is published: {ended:?}"
    );
    assert!(
        fault_published.get() || matches!(ended, Some(ModuleError::Store(_))),
        "the fault writing the later file still reaches the scan: {ended:?}"
    );
    Ok(())
}

#[test]
fn every_file_of_a_7z_folder_decoded_on_demand_is_handed_on_whole() -> Outcome {
    let files: Vec<Vec<u8>> = [700usize, 70 * 1024, 3, 130 * 1024 + 5]
        .iter()
        .zip(1u8..)
        .map(|(length, seed)| distinct_bytes(*length, seed))
        .collect();
    let listed: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let archive = copy_folder_of(&listed)?;
    let store = SpillFailingPast {
        kept_up_to: u64::MAX,
        written: Rc::new(Cell::new(0)),
        fault_published: Rc::new(Cell::new(false)),
    };
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut members = SEVEN_ZIP_ARCHIVES.open(
        Object::held(archive, WorkMeter::unlimited()),
        &mut context(&held, &history, &store),
    )?;
    let mut handed_on = Vec::new();
    while let Some(output) = members.next(&mut context(&held, &history, &store))? {
        if let ModuleOutput::Part(part) = output {
            handed_on.push(read_whole(&part.bytes)?);
        }
    }

    assert_eq!(handed_on, files);
    Ok(())
}

#[test]
fn many_small_files_of_a_7z_folder_are_handed_on_in_order_from_one_decoded_piece() -> Outcome {
    const SMALL_FILES: usize = 20_000;
    let files: Vec<Vec<u8>> = (0..SMALL_FILES)
        .map(|index| {
            let [low, high, ..] = index.to_le_bytes();
            vec![low, high, 0x7a]
        })
        .collect();
    let listed: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let archive = copy_folder_of(&listed)?;
    let store = SpillFailingPast {
        kept_up_to: u64::MAX,
        written: Rc::new(Cell::new(0)),
        fault_published: Rc::new(Cell::new(false)),
    };
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    let mut members = SEVEN_ZIP_ARCHIVES.open(
        Object::held(archive, WorkMeter::unlimited()),
        &mut context(&held, &history, &store),
    )?;
    let mut handed_on = Vec::new();
    while let Some(output) = members.next(&mut context(&held, &history, &store))? {
        if let ModuleOutput::Part(part) = output {
            handed_on.push(read_whole(&part.bytes)?);
        }
    }

    assert!(
        handed_on == files,
        "every small file is handed on whole and in order"
    );
    Ok(())
}

#[test]
fn a_7z_file_whose_window_does_not_fit_the_container_reading_memory_is_left_out_by_name() -> Outcome
{
    let files: Vec<Vec<u8>> = (1u8..=40).map(|seed| distinct_bytes(100, seed)).collect();
    let listed: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let archive = copy_folder_of(&listed)?;
    let store = SpillFailingPast {
        kept_up_to: u64::MAX,
        written: Rc::new(Cell::new(0)),
        fault_published: Rc::new(Cell::new(false)),
    };
    let held = ProducedBytesHeld::default();
    let history = DecoderHistoryHeld::default();
    for most in (0..16_384).step_by(8) {
        let reading = BoundedMemory::bounded_by(Some(most));
        let mut opening = context_reading_within(&held, &history, &store, &reading);
        let mut members = SEVEN_ZIP_ARCHIVES.open(
            Object::held(archive.clone(), WorkMeter::unlimited()),
            &mut opening,
        )?;
        let mut reached = opening.into_refusals();
        let mut handed_on = 0;
        loop {
            let mut pulling = context_reading_within(&held, &history, &store, &reading);
            let output = members.next(&mut pulling)?;
            reached.extend(pulling.into_refusals());
            match output {
                Some(ModuleOutput::Part(_)) => handed_on += 1,
                Some(_) => {}
                None => break,
            }
        }
        assert!(
            handed_on == files.len()
                || reached.iter().any(|reached| matches!(
                    reached,
                    Reached::Silently(Limit::RegeneratedReadingMemory)
                        | Reached::CuttingShort(Limit::RegeneratedReadingMemory)
                        | Reached::BeyondTheReference(Limit::RegeneratedReadingMemory)
                )),
            "within {most}: {handed_on} files, {reached:?}"
        );
    }
    Ok(())
}
