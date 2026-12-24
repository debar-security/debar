#![forbid(unsafe_code)]

use std::alloc::System;
use std::fmt::Write as _;
use std::io::Write as _;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    AuxiliaryContentKept, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object,
    PDF_DOCUMENTS, PartBytes, ProducedBytesHeld, Production, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{FileChange, InputError, ObjectBytes};
use flate2::Compression;
use flate2::write::ZlibEncoder;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const KIBIBYTE: usize = 1024;
const MEBIBYTE: usize = 1024 * KIBIBYTE;
const WORKING_STATE_BYTES: usize = 256 * KIBIBYTE;
const DECODER_MEMORY: u64 = 4 * 1024 * 1024;
static MEASURING_THE_ALLOCATOR: std::sync::Mutex<()> = std::sync::Mutex::new(());

type Outcome = Result<(), Box<dyn std::error::Error>>;

struct ObjectStreams {
    streams: usize,
    scripts_in_each: usize,
    script_bytes: usize,
    flate_filters: usize,
}

fn script(number: usize, bytes: usize) -> Vec<u8> {
    let mut script = format!("var script{number:04} = '").into_bytes();
    script.resize(bytes, b' ');
    script.extend_from_slice(b"';");
    script
}

fn flated(mut bytes: Vec<u8>, filters: usize) -> Result<Vec<u8>, std::io::Error> {
    for _ in 0..filters {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&bytes)?;
        bytes = encoder.finish()?;
    }
    Ok(bytes)
}

fn pdf_of(layout: &ObjectStreams) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let filters = vec!["/FlateDecode"; layout.flate_filters].join(" ");
    let mut document = b"%PDF-1.5\n".to_vec();
    for stream in 0..layout.streams {
        let mut header = String::new();
        let mut bodies = Vec::new();
        for member in 0..layout.scripts_in_each {
            let number = stream
                .checked_mul(layout.scripts_in_each)
                .and_then(|first| first.checked_add(member))
                .ok_or("the script number fits")?;
            let object = number.checked_add(1000).ok_or("the object number fits")?;
            write!(header, "{object} {} ", bodies.len())?;
            bodies.extend_from_slice(b"<< /S /JavaScript /JS (");
            bodies.extend_from_slice(&script(number, layout.script_bytes));
            bodies.extend_from_slice(b") >>\n");
        }
        let mut decoded = header.clone().into_bytes();
        decoded.extend_from_slice(&bodies);
        let data = flated(decoded, layout.flate_filters)?;
        let object = stream.checked_add(1).ok_or("the stream number fits")?;
        write!(
            &mut WriteBytes(&mut document),
            "{object} 0 obj\n<< /Type/ObjStm /N {} /First {} /Filter [{filters}] /Length {}>>\nstream\n",
            layout.scripts_in_each,
            header.len(),
            data.len()
        )?;
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\n");
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

struct WriteBytes<'b>(&'b mut Vec<u8>);

impl std::fmt::Write for WriteBytes<'_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.0.extend_from_slice(text.as_bytes());
        Ok(())
    }
}

struct InMemory;

static KEPT_BY_THE_STORE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static LENGTH_KEPT_BY_THE_STORE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static MOST_LENGTH_KEPT_BY_THE_STORE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct Kept(Vec<u8>);

impl Kept {
    fn counted(bytes: Vec<u8>) -> Self {
        KEPT_BY_THE_STORE.fetch_add(bytes.capacity(), std::sync::atomic::Ordering::Relaxed);
        LENGTH_KEPT_BY_THE_STORE.fetch_add(bytes.len(), std::sync::atomic::Ordering::Relaxed);
        Self(bytes)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        KEPT_BY_THE_STORE.fetch_sub(self.0.capacity(), std::sync::atomic::Ordering::Relaxed);
        LENGTH_KEPT_BY_THE_STORE.fetch_sub(self.0.len(), std::sync::atomic::Ordering::Relaxed);
    }
}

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
        let before = self.0.capacity();
        self.0.extend_from_slice(bytes);
        KEPT_BY_THE_STORE.fetch_add(
            self.0.capacity().saturating_sub(before),
            std::sync::atomic::Ordering::Relaxed,
        );
        let kept = LENGTH_KEPT_BY_THE_STORE
            .fetch_add(bytes.len(), std::sync::atomic::Ordering::Relaxed)
            .saturating_add(bytes.len());
        MOST_LENGTH_KEPT_BY_THE_STORE.fetch_max(kept, std::sync::atomic::Ordering::Relaxed);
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

fn context(room: u64, held: &ProducedBytesHeld) -> ModuleContext<'_> {
    context_with_scan_bytes_left(None, room, held)
}

fn context_with_scan_bytes_left(
    scan_bytes_left: Option<u64>,
    room: u64,
    held: &ProducedBytesHeld,
) -> ModuleContext<'_> {
    context_charging(scan_bytes_left, room, held, WorkMeter::unlimited())
}

fn context_charging(
    scan_bytes_left: Option<u64>,
    room: u64,
    held: &ProducedBytesHeld,
    work: WorkMeter,
) -> ModuleContext<'_> {
    context_within(
        Room {
            scan_time_spent: false,
            largest_file: None,
            scan_bytes_left,
            files_left: None,
        },
        room,
        held,
        work,
    )
}

fn context_within(
    scan_room: Room,
    room: u64,
    held: &ProducedBytesHeld,
    work: WorkMeter,
) -> ModuleContext<'_> {
    ModuleContext::new(
        ContextOfTheObject {
            room: scan_room,
            room_to_produce: room,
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
            current_kind: ObjectKind::Pdf,
            text_normalised_in_pieces_of: None,
        },
        None,
        work,
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

struct Walked {
    most_kept_between_calls: usize,
    scripts_handed_on_whole: Vec<usize>,
}

fn walked_holding(
    layout: &ObjectStreams,
    room: usize,
) -> Result<Walked, Box<dyn std::error::Error>> {
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let document = pdf_of(layout)?;
    let room = u64::try_from(room)?;
    let held = ProducedBytesHeld::default();
    let object = Object::held(document, WorkMeter::unlimited());
    let before = ALLOCATOR.allocated();
    let mut parts = PDF_DOCUMENTS.open(object, &mut context(room, &held))?;
    let mut most_kept_between_calls = 0;
    let mut scripts_handed_on_whole = Vec::new();
    loop {
        most_kept_between_calls = most_kept_between_calls.max(
            ALLOCATOR
                .allocated()
                .saturating_sub(before)
                .saturating_sub(KEPT_BY_THE_STORE.load(std::sync::atomic::Ordering::Relaxed)),
        );
        let Some(output) = parts.next(&mut context(room, &held))? else {
            break;
        };
        let ModuleOutput::Part(part) = output else {
            continue;
        };
        let handed_on = match part.bytes {
            PartBytes::Produced(bytes) => bytes,
            PartBytes::Regenerable(bytes) => {
                let mut all = vec![0u8; usize::try_from(bytes.length())?];
                bytes.read_at(0, &mut all)?;
                all
            }
            PartBytes::Kept(bytes)
            | PartBytes::KeptCopy { kept: bytes, .. }
            | PartBytes::Decoded { kept: bytes, .. } => {
                let mut all = vec![0u8; usize::try_from(bytes.length())?];
                bytes.read_at(0, &mut all)?;
                all
            }
            PartBytes::HeldElsewhere {
                bytes,
                offset,
                length,
            } => {
                let mut all = vec![0u8; usize::try_from(length)?];
                bytes.read_at(offset, &mut all)?;
                all
            }
            PartBytes::Window { .. } => Vec::new(),
        };
        if let Some(number) = script_number(&handed_on)
            && handed_on == script(number, layout.script_bytes)
        {
            scripts_handed_on_whole.push(number);
        }
    }
    Ok(Walked {
        most_kept_between_calls,
        scripts_handed_on_whole,
    })
}

fn script_number(bytes: &[u8]) -> Option<usize> {
    let digits = bytes.strip_prefix(b"var script")?.get(..4)?;
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn every_script(layout: &ObjectStreams) -> Option<Vec<usize>> {
    Some((0..layout.streams.checked_mul(layout.scripts_in_each)?).collect())
}

#[test]
fn a_decoder_kept_between_the_objects_of_an_object_stream_fits_the_produced_bytes_room() -> Outcome
{
    let layout = ObjectStreams {
        streams: 1,
        scripts_in_each: 8,
        script_bytes: 32 * KIBIBYTE,
        flate_filters: 16,
    };
    let room = 256 * KIBIBYTE;

    let walked = walked_holding(&layout, room)?;

    assert_eq!(
        Some(walked.scripts_handed_on_whole),
        every_script(&layout),
        "every script is handed on"
    );
    assert!(
        walked.most_kept_between_calls <= room.saturating_add(WORKING_STATE_BYTES),
        "{} bytes kept between calls, in a room of {room}",
        walked.most_kept_between_calls
    );
    Ok(())
}

#[test]
fn forty_object_streams_of_one_mebibyte_hold_no_more_than_two_mebibytes_between_calls() -> Outcome {
    let layout = ObjectStreams {
        streams: 40,
        scripts_in_each: 1,
        script_bytes: MEBIBYTE,
        flate_filters: 1,
    };
    let room = 2 * MEBIBYTE;

    let walked = walked_holding(&layout, room)?;

    assert_eq!(
        Some(walked.scripts_handed_on_whole),
        every_script(&layout),
        "every script is handed on"
    );
    assert!(
        walked.most_kept_between_calls <= room.saturating_add(WORKING_STATE_BYTES),
        "{} bytes kept between calls, in a room of {room}",
        walked.most_kept_between_calls
    );
    Ok(())
}

struct Charged {
    work_spent: u64,
    scripts_handed_on_whole: Vec<usize>,
}

fn charged_walking(
    layout: &ObjectStreams,
    room: u64,
) -> Result<Charged, Box<dyn std::error::Error>> {
    let document = pdf_of(layout)?;
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let charging = |held| context_charging(None, room, held, work.clone());
    let object = Object::held(document, work.clone());
    let mut parts = PDF_DOCUMENTS.open(object, &mut charging(&held))?;
    let mut scripts_handed_on_whole = Vec::new();
    while let Some(output) = parts.next(&mut charging(&held))? {
        if let ModuleOutput::Part(part) = output
            && let PartBytes::Kept(bytes) = part.bytes
        {
            let mut all = vec![0u8; usize::try_from(bytes.length())?];
            work.uncharged_while(|| bytes.read_at(0, &mut all))?;
            if let Some(number) = script_number(&all)
                && all == script(number, layout.script_bytes)
            {
                scripts_handed_on_whole.push(number);
            }
        }
    }
    Ok(Charged {
        work_spent: work.spent(),
        scripts_handed_on_whole,
    })
}

#[test]
fn the_objects_of_object_streams_cost_the_same_work_however_many_produced_bytes_are_held() -> Outcome
{
    let layout = ObjectStreams {
        streams: 4,
        scripts_in_each: 16,
        script_bytes: 4 * KIBIBYTE,
        flate_filters: 2,
    };

    let unbounded = charged_walking(&layout, u64::MAX)?;
    let none_held = charged_walking(&layout, 0)?;

    assert_eq!(
        Some(unbounded.scripts_handed_on_whole.clone()),
        every_script(&layout),
        "every script is handed on"
    );
    assert_eq!(
        none_held.scripts_handed_on_whole,
        unbounded.scripts_handed_on_whole
    );
    assert_eq!(
        none_held.work_spent, unbounded.work_spent,
        "work spent holding no produced bytes and holding them without bound"
    );
    Ok(())
}

static MOST_ALLOCATED_WHILE_WRITING: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct SampledInMemory;

struct SampledPieces(Vec<Vec<u8>>);

impl ByteStore for SampledInMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(SampledPieces(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for SampledPieces {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.push(bytes.to_vec());
        MOST_ALLOCATED_WHILE_WRITING
            .fetch_max(ALLOCATOR.allocated(), std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0.iter().map(|piece| piece.as_slice().length()).sum()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.concat().as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(Kept::counted(self.0.concat()))
    }
}

fn pdf_of_one_flate_stream(decoded: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let data = flated(decoded.to_vec(), 1)?;
    let mut document = b"%PDF-1.4\n".to_vec();
    write!(
        &mut WriteBytes(&mut document),
        "1 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
        data.len()
    )?;
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

#[test]
fn a_decoded_stream_moved_into_the_store_is_never_held_twice() -> Outcome {
    const DECODED_BYTES: usize = 8 * MEBIBYTE;
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let decoded: Vec<u8> = b"BT (a line of the page) Tj ET\n"
        .iter()
        .copied()
        .cycle()
        .take(DECODED_BYTES)
        .collect();
    let document = pdf_of_one_flate_stream(&decoded)?;
    drop(decoded);
    let held = ProducedBytesHeld::default();
    let room = u64::try_from(2 * DECODED_BYTES)?;
    let sampled = |held| context(room, held).keeping_produced_bytes_in(&SampledInMemory);
    let object = Object::held(document, WorkMeter::unlimited());
    let before = ALLOCATOR.allocated();
    MOST_ALLOCATED_WHILE_WRITING.store(before, std::sync::atomic::Ordering::Relaxed);
    let mut parts = PDF_DOCUMENTS.open(object, &mut sampled(&held))?;
    let mut kept = 0usize;
    while let Some(output) = parts.next(&mut sampled(&held))? {
        if let ModuleOutput::Part(part) = output
            && let PartBytes::Kept(bytes) = part.bytes
        {
            kept = kept.max(usize::try_from(bytes.length())?);
        }
    }

    let most = MOST_ALLOCATED_WHILE_WRITING
        .load(std::sync::atomic::Ordering::Relaxed)
        .saturating_sub(before);
    assert_eq!(kept, DECODED_BYTES, "the stream is kept whole");
    assert!(
        most <= DECODED_BYTES.saturating_add(MEBIBYTE),
        "{most} bytes allocated at once while moving a {DECODED_BYTES}-byte stream into the store"
    );
    Ok(())
}

struct ChangedBeforeItIsReadAgain {
    first: Vec<u8>,
    again: Vec<u8>,
}

impl ObjectBytes for ChangedBeforeItIsReadAgain {
    fn length(&self) -> u64 {
        self.first.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.first.as_slice().read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.again.as_slice().read_at(offset, into)
    }
}

fn pdf_of_one_stored_flate_stream_in_a_window_of(
    decoded_bytes: usize,
    window: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let decoded: Vec<u8> = (0..decoded_bytes)
        .map(|at| u8::try_from(at % 251).unwrap_or(0))
        .collect();
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::none());
    encoder.write_all(&decoded)?;
    let mut data = encoder.finish()?;
    if data.len() > window {
        return Err("the stream fits its window".into());
    }
    data.resize(window, b' ');
    let mut document = b"%PDF-1.4\n".to_vec();
    write!(
        &mut WriteBytes(&mut document),
        "1 0 obj\n<< /Filter [/FlateDecode /DCTDecode] /Length {window:08} >>\nstream\n"
    )?;
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

fn failure_of_a_stream_produced_again_at_another_length(
    first_bytes: usize,
    again_bytes: usize,
) -> Result<Option<ModuleError>, Box<dyn std::error::Error>> {
    let window = first_bytes.max(again_bytes).saturating_add(KIBIBYTE);
    let first = pdf_of_one_stored_flate_stream_in_a_window_of(first_bytes, window)?;
    let again = pdf_of_one_stored_flate_stream_in_a_window_of(again_bytes, window)?;
    let document = ChangedBeforeItIsReadAgain { first, again };
    let held = ProducedBytesHeld::default();
    let object = Object::borrowed(&document, WorkMeter::unlimited());
    let mut parts = PDF_DOCUMENTS.open(object, &mut context(0, &held))?;
    loop {
        let output = match parts.next(&mut context(0, &held)) {
            Ok(Some(output)) => output,
            Ok(None) => return Ok(None),
            Err(failure) => return Ok(Some(failure)),
        };
        if let ModuleOutput::Part(part) = output
            && let PartBytes::Kept(bytes) = part.bytes
        {
            assert_eq!(
                bytes.length(),
                u64::try_from(first_bytes)?,
                "a kept stream is the stream as first measured"
            );
        }
    }
}

fn produced_again_at_another_length(measured: usize, produced_again: usize) -> Option<FileChange> {
    Some(FileChange::ProducedAgainAtAnotherLength {
        measured: u64::try_from(measured).ok()?,
        produced_again: u64::try_from(produced_again).ok()?,
    })
}

fn file_change(failure: Option<&ModuleError>) -> Option<FileChange> {
    match failure {
        Some(ModuleError::Input(InputError::ChangedWhileScanned(change))) => Some(*change),
        _ => None,
    }
}

#[test]
fn a_stream_decoding_shorter_when_read_again_fails_as_a_length_change() -> Outcome {
    const MEASURED: usize = 256 * KIBIBYTE;
    const PRODUCED_AGAIN: usize = 192 * KIBIBYTE;

    let failure = failure_of_a_stream_produced_again_at_another_length(MEASURED, PRODUCED_AGAIN)?;

    assert_eq!(
        file_change(failure.as_ref()),
        produced_again_at_another_length(MEASURED, PRODUCED_AGAIN)
    );
    Ok(())
}

#[test]
fn a_stream_decoding_longer_when_read_again_fails_as_a_length_change() -> Outcome {
    const MEASURED: usize = 192 * KIBIBYTE;
    const PRODUCED_AGAIN: usize = 256 * KIBIBYTE;

    let failure = failure_of_a_stream_produced_again_at_another_length(MEASURED, PRODUCED_AGAIN)?;

    assert_eq!(
        file_change(failure.as_ref()),
        produced_again_at_another_length(MEASURED, PRODUCED_AGAIN)
    );
    Ok(())
}

#[test]
fn a_part_too_small_to_scan_is_kept_whole_when_less_scan_room_is_left() -> Outcome {
    let document = pdf_of_one_flate_stream(b"12345")?;
    let held = ProducedBytesHeld::default();
    let object = Object::held(document, WorkMeter::unlimited());
    let three_bytes_left = |held| context_with_scan_bytes_left(Some(3), 0, held);
    let mut parts = PDF_DOCUMENTS.open(object, &mut three_bytes_left(&held))?;
    let mut kept = Vec::new();
    while let Some(output) = parts.next(&mut three_bytes_left(&held))? {
        if let ModuleOutput::Part(part) = output
            && let PartBytes::Kept(bytes) = part.bytes
        {
            let mut all = vec![0u8; usize::try_from(bytes.length())?];
            bytes.read_at(0, &mut all)?;
            kept.push(all);
        }
    }
    assert_eq!(kept, vec![b"12345".to_vec()], "the part is kept whole");
    Ok(())
}
struct Counted;

struct CountedBytes(u64);

impl ByteStore for Counted {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(CountedBytes(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for CountedBytes {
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
        Rc::new(Kept(Vec::new()))
    }
}

#[test]
fn an_object_stream_held_whole_never_takes_more_than_the_produced_bytes_room() -> Outcome {
    let room = MEBIBYTE + MEBIBYTE / 2;
    let document = pdf_of_one_object_stream_built_in_pieces(MEBIBYTE)?;
    let held = ProducedBytesHeld::default();
    let counted = |held| {
        context(u64::try_from(room).unwrap_or(u64::MAX), held).keeping_produced_bytes_in(&Counted)
    };
    let object = Object::held(document, WorkMeter::unlimited());
    let before = ALLOCATOR.allocated();
    let mut parts = PDF_DOCUMENTS.open(object, &mut counted(&held))?;
    while parts.next(&mut counted(&held))?.is_some() {}
    drop(parts);

    let most = ALLOCATOR.max_allocated().saturating_sub(before);
    assert!(
        most <= room.saturating_add(WORKING_STATE_BYTES),
        "{most} bytes allocated at once holding an object stream in a room of {room}"
    );
    Ok(())
}

fn pdf_of_one_object_stream_built_in_pieces(
    script_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let header = "1000 0 ";
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(header.as_bytes())?;
    encoder.write_all(b"<< /S /JavaScript /JS (")?;
    let opening = b"var script0000 = '";
    encoder.write_all(opening)?;
    let blanks = [b' '; KIBIBYTE];
    let mut left = script_bytes.saturating_sub(opening.len());
    while left > 0 {
        let now = left.min(blanks.len());
        encoder.write_all(blanks.get(..now).unwrap_or_default())?;
        left = left.saturating_sub(now);
    }
    encoder.write_all(b"';) >>\n")?;
    let data = encoder.finish()?;
    let mut document = b"%PDF-1.5\n".to_vec();
    write!(
        &mut WriteBytes(&mut document),
        "1 0 obj\n<< /Type/ObjStm /N 1 /First {} /Filter [/FlateDecode] /Length {}>>\nstream\n",
        header.len(),
        data.len()
    )?;
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

fn object_stream_of_one_script(script_bytes: usize) -> (Vec<u8>, usize) {
    let header = b"1000 0 ".to_vec();
    let mut decoded = header.clone();
    decoded.extend_from_slice(b"<< /S /JavaScript /JS (");
    decoded.extend_from_slice(&script(0, script_bytes));
    decoded.extend_from_slice(b") >>\n");
    (decoded, header.len())
}

fn pdf_of_one_stored_object_stream_in_a_window_of(
    script_bytes: usize,
    window: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let (decoded, first) = object_stream_of_one_script(script_bytes);
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::none());
    encoder.write_all(&decoded)?;
    let mut data = encoder.finish()?;
    if data.len() > window {
        return Err("the stream fits its window".into());
    }
    data.resize(window, b' ');
    let mut document = b"%PDF-1.5\n".to_vec();
    write!(
        &mut WriteBytes(&mut document),
        "1 0 obj\n<< /Type/ObjStm /N 1 /First {first} /Filter [/FlateDecode /DCTDecode] /Length {window:08}>>\nstream\n"
    )?;
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

#[test]
fn an_object_stream_decoded_shorter_when_decoded_again_fails_as_a_length_change() -> Outcome {
    const MEASURED: usize = 64 * KIBIBYTE;
    const DECODED_AGAIN: usize = 48 * KIBIBYTE;
    let window = MEASURED.saturating_add(KIBIBYTE);
    let first = pdf_of_one_stored_object_stream_in_a_window_of(MEASURED, window)?;
    let again = pdf_of_one_stored_object_stream_in_a_window_of(DECODED_AGAIN, window)?;
    let document = ChangedBeforeItIsReadAgain { first, again };
    let held = ProducedBytesHeld::default();
    let room = u64::try_from(96 * KIBIBYTE)?;
    let object = Object::borrowed(&document, WorkMeter::unlimited());
    let mut parts = PDF_DOCUMENTS.open(object, &mut context(room, &held))?;
    let failure = loop {
        match parts.next(&mut context(room, &held)) {
            Ok(Some(_)) => {}
            Ok(None) => break None,
            Err(failure) => break Some(failure),
        }
    };

    assert!(
        matches!(
            file_change(failure.as_ref()),
            Some(FileChange::ProducedAgainAtAnotherLength { measured, produced_again })
                if produced_again < measured
        ),
        "{failure:?}"
    );
    Ok(())
}

fn ascii85(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for group in bytes.chunks(4) {
        let mut word = [0u8; 4];
        word.get_mut(..group.len())
            .unwrap_or_default()
            .copy_from_slice(group);
        let value = u32::from_be_bytes(word);
        if value == 0 && group.len() == 4 {
            encoded.push(b'z');
            continue;
        }
        let mut digits = [0u8; 5];
        let mut left = value;
        for digit in digits.iter_mut().rev() {
            *digit = b'!'.saturating_add(u8::try_from(left % 85).unwrap_or(0));
            left /= 85;
        }
        encoded.extend_from_slice(
            digits
                .get(..group.len().saturating_add(1))
                .unwrap_or_default(),
        );
    }
    encoded.extend_from_slice(b"~>");
    encoded
}

fn pdf_of_an_ascii85_object_stream_of_a_script_and_zeros(
    script_bytes: usize,
    zero_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    pdf_of_ascii85_object_streams_of_a_script_and_zeros(1, script_bytes, zero_bytes)
}

fn pdf_of_ascii85_object_streams_of_a_script_and_zeros(
    streams: usize,
    script_bytes: usize,
    zero_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut document = b"%PDF-1.5\n".to_vec();
    for stream in 0..streams {
        let mut script_member = b"<< /S /JavaScript /JS (".to_vec();
        script_member.extend_from_slice(&script(stream, script_bytes));
        script_member.extend_from_slice(b") >>\n");
        let script_object = stream.saturating_mul(2).saturating_add(1000);
        let header = format!(
            "{script_object} 0 {} {} ",
            script_object.saturating_add(1),
            script_member.len()
        );
        let mut decoded = header.clone().into_bytes();
        decoded.extend_from_slice(&script_member);
        decoded.extend_from_slice(b"<< /Zeros (");
        let padding = (4usize.saturating_sub(decoded.len() % 4)) % 4;
        decoded.resize(decoded.len().saturating_add(padding), b' ');
        decoded.resize(decoded.len().saturating_add(zero_bytes), 0);
        decoded.extend_from_slice(b") >>\n");
        let data = ascii85(&decoded);
        write!(
            &mut WriteBytes(&mut document),
            "{} 0 obj\n<< /Type/ObjStm /N 2 /First {} /Filter /ASCII85Decode /Length {}>>\nstream\n",
            stream.saturating_add(1),
            header.len(),
            data.len()
        )?;
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\n");
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

#[test]
fn the_objects_of_an_object_stream_larger_than_the_scan_room_left_are_still_found() -> Outcome {
    const SCRIPT_BYTES: usize = 4 * KIBIBYTE;
    const ZERO_BYTES: usize = 2 * MEBIBYTE;
    let document = pdf_of_an_ascii85_object_stream_of_a_script_and_zeros(SCRIPT_BYTES, ZERO_BYTES)?;
    let held = ProducedBytesHeld::default();
    let scan_room_left = u64::try_from(64 * KIBIBYTE)?;
    let within_the_scan_room = |held| context_with_scan_bytes_left(Some(scan_room_left), 0, held);
    let object = Object::held(document, WorkMeter::unlimited());
    let mut parts = PDF_DOCUMENTS.open(object, &mut within_the_scan_room(&held))?;
    let mut scripts = Vec::new();
    while let Some(output) = parts.next(&mut within_the_scan_room(&held))? {
        if let ModuleOutput::Part(part) = output
            && let PartBytes::Kept(bytes) = part.bytes
        {
            let mut all = vec![0u8; usize::try_from(bytes.length())?];
            bytes.read_at(0, &mut all)?;
            scripts.extend(script_number(&all));
        }
    }

    assert_eq!(
        scripts,
        vec![0],
        "the script in the object stream is handed on"
    );
    Ok(())
}

#[test]
fn object_streams_past_the_auxiliary_content_budget_are_decoded_again_and_lose_no_object() -> Outcome
{
    const STREAMS: usize = 8;
    const SCRIPT_BYTES: usize = 4 * KIBIBYTE;
    const ZERO_BYTES: usize = MEBIBYTE;
    let document =
        pdf_of_ascii85_object_streams_of_a_script_and_zeros(STREAMS, SCRIPT_BYTES, ZERO_BYTES)?;
    let budget = 3 * MEBIBYTE + 3 * 64 * KIBIBYTE;
    let auxiliary_content = AuxiliaryContentKept::within(Some(u64::try_from(budget)?));
    let held = ProducedBytesHeld::default();
    let scan_room_left = u64::try_from(64 * KIBIBYTE)?;
    let streams_never_scanned = |held| {
        context_with_scan_bytes_left(Some(scan_room_left), u64::MAX, held)
            .keeping_auxiliary_content_within(&auxiliary_content)
    };
    let object = Object::held(document, WorkMeter::unlimited());
    MOST_LENGTH_KEPT_BY_THE_STORE.store(0, std::sync::atomic::Ordering::Relaxed);
    let mut parts = PDF_DOCUMENTS.open(object, &mut streams_never_scanned(&held))?;
    let mut scripts = Vec::new();
    while let Some(output) = parts.next(&mut streams_never_scanned(&held))? {
        if let ModuleOutput::Part(part) = output
            && let PartBytes::Kept(bytes) = part.bytes
        {
            let mut all = vec![0u8; usize::try_from(bytes.length())?];
            bytes.read_at(0, &mut all)?;
            scripts.extend(script_number(&all));
        }
    }

    let most_kept = MOST_LENGTH_KEPT_BY_THE_STORE.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        most_kept <= budget,
        "{most_kept} bytes of object streams kept at once, past a budget of {budget}"
    );
    assert_eq!(
        scripts,
        (0..STREAMS).collect::<Vec<_>>(),
        "every object stream's script is handed on"
    );
    Ok(())
}

fn pdf_of_an_object_stream_with_each_pair_and_object_on_a_page_of_its_own(
    pairs: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    const PAGE: usize = 16 * KIBIBYTE;
    let mut header = Vec::new();
    let mut bodies = Vec::new();
    for pair in 0..pairs {
        header.extend_from_slice(
            format!("{} {} ", pair.saturating_add(1000), bodies.len()).as_bytes(),
        );
        header.resize(pair.saturating_add(1).saturating_mul(PAGE), b' ');
        bodies.extend_from_slice(format!("<< /K {pair} >>\n").as_bytes());
        bodies.resize(pair.saturating_add(1).saturating_mul(PAGE), b' ');
    }
    let first = header.len();
    let mut decoded = header;
    decoded.extend_from_slice(&bodies);
    let data = ascii85(&decoded);
    let mut document = b"%PDF-1.5\n".to_vec();
    write!(
        &mut WriteBytes(&mut document),
        "1 0 obj\n<< /Type/ObjStm /N {pairs} /First {first} /Filter /ASCII85Decode /Length {}>>\nstream\n",
        data.len()
    )?;
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

fn work_to_walk_within(
    document: &[u8],
    auxiliary_content: &AuxiliaryContentKept,
) -> Result<u64, Box<dyn std::error::Error>> {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let charging = |held| {
        context_charging(None, u64::MAX, held, work.clone())
            .keeping_auxiliary_content_within(auxiliary_content)
    };
    let object = Object::held(document.to_vec(), work.clone());
    let mut parts = PDF_DOCUMENTS.open(object, &mut charging(&held))?;
    while parts.next(&mut charging(&held))?.is_some() {}
    Ok(work.spent())
}

#[test]
fn finding_the_objects_of_an_object_stream_decoded_again_costs_about_one_decoding_however_its_pairs_are_spread()
-> Outcome {
    let document = pdf_of_an_object_stream_with_each_pair_and_object_on_a_page_of_its_own(64)?;

    let kept = work_to_walk_within(&document, &AuxiliaryContentKept::within(None))?;
    let decoded_again = work_to_walk_within(&document, &AuxiliaryContentKept::within(Some(0)))?;

    assert!(
        decoded_again <= kept.saturating_mul(4),
        "{decoded_again} units decoding the stream again, {kept} keeping it"
    );
    Ok(())
}

thread_local! {
    static A_UNIT_IS_BEING_PRODUCED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BYTES_THE_STORE_HOLDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static MOST_BYTES_THE_STORE_HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct OneUnitAtATime;

struct ProducedAlone(Vec<u8>);

impl ByteStore for OneUnitAtATime {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        if A_UNIT_IS_BEING_PRODUCED.replace(true) {
            return Err(StoreError::Fault(StoreFault::ProducedWhileProducing));
        }
        Ok(Box::new(ProducedAlone(Vec::new())))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Drop for ProducedAlone {
    fn drop(&mut self) {
        held_by_the_store_less(self.0.len());
        A_UNIT_IS_BEING_PRODUCED.set(false);
    }
}

impl Production for ProducedAlone {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        let held = BYTES_THE_STORE_HOLDS.get().saturating_add(bytes.len());
        BYTES_THE_STORE_HOLDS.set(held);
        MOST_BYTES_THE_STORE_HELD.set(MOST_BYTES_THE_STORE_HELD.get().max(held));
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

    fn finished(mut self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(KeptAlone(std::mem::take(&mut self.0)))
    }
}

fn held_by_the_store_less(bytes: usize) {
    BYTES_THE_STORE_HOLDS.set(BYTES_THE_STORE_HOLDS.get().saturating_sub(bytes));
}

struct KeptAlone(Vec<u8>);

impl Drop for KeptAlone {
    fn drop(&mut self) {
        held_by_the_store_less(self.0.len());
    }
}

impl ObjectBytes for KeptAlone {
    fn length(&self) -> u64 {
        self.0.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}

const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];

fn retried_after(failed_attempt_bytes: usize, second_line: &[u8]) -> Vec<u8> {
    let mut stream = vec![0x78, 0x9c];
    while stream.len() < failed_attempt_bytes {
        stream.extend_from_slice(EMPTY_STORED_BLOCK);
    }
    stream.push(b'\r');
    stream.extend_from_slice(second_line);
    stream
}

fn pdf_of_a_stream_whose_second_flate_filter_retries_after(
    failed_attempt_bytes: usize,
    decoded: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let inner = retried_after(failed_attempt_bytes, &flated(decoded.to_vec(), 1)?);
    let data = flated(inner, 1)?;
    let mut document = b"%PDF-1.4\n".to_vec();
    write!(
        &mut WriteBytes(&mut document),
        "1 0 obj\n<< /Filter [/FlateDecode /FlateDecode] /Length {} >>\nstream\n",
        data.len()
    )?;
    document.extend_from_slice(&data);
    document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok(document)
}

struct HandedOn {
    parts: Vec<Vec<u8>>,
    work_spent: u64,
}

fn parts_and_work_walking(
    document: Vec<u8>,
    room: u64,
) -> Result<HandedOn, Box<dyn std::error::Error>> {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let charging = |held| {
        context_charging(None, room, held, work.clone()).keeping_produced_bytes_in(&OneUnitAtATime)
    };
    let object = Object::held(document, work.clone());
    let mut parts = PDF_DOCUMENTS.open(object, &mut charging(&held))?;
    let mut handed_on = Vec::new();
    while let Some(output) = parts.next(&mut charging(&held))? {
        if let ModuleOutput::Part(part) = output
            && let PartBytes::Kept(bytes) = part.bytes
        {
            let mut all = vec![0u8; usize::try_from(bytes.length())?];
            work.uncharged_while(|| bytes.read_at(0, &mut all))?;
            handed_on.push(all);
        }
    }
    Ok(HandedOn {
        parts: handed_on,
        work_spent: work.spent(),
    })
}

#[test]
fn a_retried_flate_filter_costs_the_same_work_however_many_produced_bytes_are_held() -> Outcome {
    const FAILED_ATTEMPT_BYTES: usize = 2 * MEBIBYTE;
    let decoded = b"var retried = 'what follows the retry';".to_vec();
    let document =
        pdf_of_a_stream_whose_second_flate_filter_retries_after(FAILED_ATTEMPT_BYTES, &decoded)?;

    let unbounded = parts_and_work_walking(document.clone(), u64::MAX)?;
    let none_held = parts_and_work_walking(document, 0)?;

    assert_eq!(
        unbounded.parts,
        vec![decoded],
        "the retried stream is handed on"
    );
    assert_eq!(none_held.parts, unbounded.parts);
    assert_eq!(
        none_held.work_spent, unbounded.work_spent,
        "work spent holding no produced bytes and holding them without bound"
    );
    Ok(())
}

fn pdf_of_object_streams_whose_second_flate_filter_retries_after(
    failed_attempt_bytes: usize,
    streams: usize,
    script_bytes: usize,
) -> Result<(Vec<u8>, usize), Box<dyn std::error::Error>> {
    let mut document = b"%PDF-1.5\n".to_vec();
    let mut decoded_bytes = 0usize;
    for stream in 0..streams {
        let object = stream.checked_add(1000).ok_or("the object number fits")?;
        let header = format!("{object} 0 ");
        let mut decoded = header.clone().into_bytes();
        decoded.extend_from_slice(b"<< /S /JavaScript /JS (");
        decoded.extend_from_slice(&script(stream, script_bytes));
        decoded.extend_from_slice(b") >>\n");
        decoded_bytes = decoded_bytes
            .checked_add(decoded.len())
            .ok_or("the decoded length fits")?;
        let inner = retried_after(failed_attempt_bytes, &flated(decoded, 1)?);
        let data = flated(inner, 1)?;
        let number = stream.checked_add(1).ok_or("the stream number fits")?;
        write!(
            &mut WriteBytes(&mut document),
            "{number} 0 obj\n<< /Type/ObjStm /N 1 /First {} /Filter [/FlateDecode /FlateDecode] /Length {}>>\nstream\n",
            header.len(),
            data.len()
        )?;
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\n");
    }
    document.extend_from_slice(b"trailer\n<< /Root 1 0 R >>\n%%EOF\n");
    Ok((document, decoded_bytes))
}

#[test]
fn object_streams_whose_flate_filters_were_retried_hold_no_more_in_the_store_than_they_decode()
-> Outcome {
    const STREAMS: usize = 64;
    const FAILED_ATTEMPT_BYTES: usize = 32 * KIBIBYTE;
    let (document, decoded_bytes) = pdf_of_object_streams_whose_second_flate_filter_retries_after(
        FAILED_ATTEMPT_BYTES,
        STREAMS,
        KIBIBYTE,
    )?;
    MOST_BYTES_THE_STORE_HELD.set(BYTES_THE_STORE_HOLDS.get());
    let before = BYTES_THE_STORE_HOLDS.get();

    let walked = parts_and_work_walking(document, 0)?;

    let scripts: Vec<usize> = walked
        .parts
        .iter()
        .filter_map(|part| script_number(part).filter(|number| *part == script(*number, KIBIBYTE)))
        .collect();
    assert_eq!(
        scripts,
        (0..STREAMS).collect::<Vec<_>>(),
        "every script is handed on"
    );
    let most = MOST_BYTES_THE_STORE_HELD.get().saturating_sub(before);
    let one_script_handed_on = script(0, KIBIBYTE).len();
    assert!(
        most <= decoded_bytes.saturating_add(one_script_handed_on),
        "{most} bytes held by the store for {STREAMS} object streams decoding to {decoded_bytes} bytes and one script handed on"
    );
    Ok(())
}
