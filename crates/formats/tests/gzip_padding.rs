#![forbid(unsafe_code)]

use std::io::Write as _;
use std::rc::Rc;

use debar_formats::{
    ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld,
    FormatModule, GZIP_FILES, ModuleContext, ModuleError, ModuleOutput, Object, PartBytes,
    ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Compression;
use flate2::write::GzEncoder;

const CONTENT: &[u8] = b"the content of one whole gzip member";
const PADDING_BYTES: usize = 1 << 20;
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

type Checked<T> = Result<T, Box<dyn std::error::Error>>;

struct Read {
    parts: Vec<Vec<u8>>,
    reached: Vec<Reached>,
    ended_with: Option<ModuleError>,
}

fn context<'h>(held: &'h ProducedBytesHeld, work: &WorkMeter) -> ModuleContext<'h> {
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
            largest_decoder_history: 64 << 20,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::Gzip,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
}

fn gzip_member() -> Checked<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(CONTENT)?;
    Ok(encoder.finish()?)
}

fn read(file: Vec<u8>, work: &WorkMeter) -> Checked<Read> {
    let held = ProducedBytesHeld::default();
    let object = Object::held(file, work.clone());
    let mut opening = context(&held, work);
    let mut members = GZIP_FILES.open(object, &mut opening)?;
    let mut read = Read {
        parts: Vec::new(),
        reached: opening.into_refusals(),
        ended_with: None,
    };
    loop {
        let mut reading = context(&held, work);
        let output = members.next(&mut reading);
        read.reached.extend(reading.into_refusals());
        match output {
            Ok(Some(ModuleOutput::Part(part))) => read.parts.push(bytes_of(part.bytes)?),
            Ok(Some(_)) => {}
            Ok(None) => return Ok(read),
            Err(error) => {
                read.ended_with = Some(error);
                return Ok(read);
            }
        }
    }
}

fn bytes_of(bytes: PartBytes<'_>) -> Checked<Vec<u8>> {
    match bytes {
        PartBytes::Kept(kept) => {
            let mut all = vec![0u8; usize::try_from(kept.length())?];
            kept.read_at(0, &mut all)?;
            Ok(all)
        }
        PartBytes::Produced(produced) => Ok(produced),
        _ => Err("a gzip member is kept or produced".into()),
    }
}

fn work_spent_reading(file: Vec<u8>) -> Checked<u64> {
    let work = WorkMeter::unlimited();
    read(file, &work)?;
    Ok(work.spent())
}

#[test]
fn a_whole_member_is_handed_on_though_the_work_runs_out_in_the_padding_after_it() -> Checked<()> {
    let member = gzip_member()?;
    let mut padded = member.clone();
    padded.resize(member.len().saturating_add(PADDING_BYTES), 0);
    let work = WorkMeter::allowing(work_spent_reading(member)?.saturating_mul(2));

    let read = read(padded, &work)?;

    assert_eq!(read.parts, [CONTENT.to_vec()]);
    Ok(())
}

#[test]
fn zero_padding_after_the_last_member_names_nothing() -> Checked<()> {
    let mut padded = gzip_member()?;
    padded.resize(padded.len().saturating_add(PADDING_BYTES), 0);

    let read = read(padded, &WorkMeter::unlimited())?;

    assert_eq!(read.parts, [CONTENT.to_vec()]);
    assert!(read.ended_with.is_none(), "{:?}", read.ended_with);
    assert_eq!(read.reached, []);
    Ok(())
}

#[test]
fn other_bytes_after_the_padding_are_damage_after_the_member_is_handed_on() -> Checked<()> {
    let mut padded = gzip_member()?;
    padded.resize(padded.len().saturating_add(PADDING_BYTES), 0);
    padded.extend_from_slice(b"junk");

    let read = read(padded, &WorkMeter::unlimited())?;

    assert_eq!(read.parts, [CONTENT.to_vec()]);
    assert!(
        matches!(read.ended_with, Some(ModuleError::Damaged { .. })),
        "{:?}",
        read.ended_with
    );
    Ok(())
}

#[test]
fn a_second_member_after_the_first_is_decoded_with_it() -> Checked<()> {
    let mut two = gzip_member()?;
    two.extend_from_slice(&gzip_member()?);

    let read = read(two, &WorkMeter::unlimited())?;

    assert_eq!(
        read.parts,
        [[CONTENT, CONTENT].concat()],
        "{:?} {:?}",
        read.ended_with,
        read.reached
    );
    assert!(read.ended_with.is_none(), "{:?}", read.ended_with);
    Ok(())
}
