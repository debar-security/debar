use std::cell::RefCell;
use std::rc::Rc;

use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object,
    PartBytes, ProducedBytesHeld, Production, Reached, Room, Settlement, StoreError, StoreFault,
    WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

const LARGEST_DECODER_HISTORY: u64 = 64 * 1024 * 1024;
const BUFFERS_RESERVED: usize = 8;
const BYTES_OF_A_BUFFER: usize = 1 << 21;

thread_local! {
    static BUFFERS: RefCell<Vec<Vec<u8>>> = RefCell::new(
        std::iter::repeat_with(|| Vec::with_capacity(BYTES_OF_A_BUFFER))
            .take(BUFFERS_RESERVED)
            .collect(),
    );
}

struct KeptInBuffersReservedBefore;

struct Kept(Vec<u8>);

impl Drop for Kept {
    fn drop(&mut self) {
        let mut buffer = std::mem::take(&mut self.0);
        buffer.clear();
        BUFFERS.with_borrow_mut(|buffers| buffers.push(buffer));
    }
}

impl Kept {
    fn read(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        let wanted =
            self.0
                .get(from..from.saturating_add(into.len()))
                .ok_or(InputError::BeyondTheEnd {
                    offset,
                    wanted: u64::try_from(into.len()).unwrap_or(u64::MAX),
                    length: self.count(),
                })?;
        into.copy_from_slice(wanted);
        Ok(())
    }

    fn count(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap_or(u64::MAX)
    }
}

pub fn reserve_the_buffers() {
    BUFFERS.with_borrow(Vec::len);
}

struct BeyondTheReference(WorkMeter);

impl WorkBeyondTheReference for BeyondTheReference {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

impl ByteStore for KeptInBuffersReservedBefore {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        let buffer = BUFFERS.with_borrow_mut(Vec::pop).unwrap_or_default();
        Ok(Box::new(Kept(buffer)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _: u64) {}
}

impl Production for Kept {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        self.count()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into)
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
        self.count()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read(offset, into)
    }
}

pub struct Opened {
    pub parts: u64,
    pub refusals: Vec<Reached>,
}

pub struct Meters {
    pub work: WorkMeter,
    pub beyond: WorkMeter,
    pub most_held: Option<u64>,
}

impl Meters {
    pub fn allowing(work: Option<u64>, beyond: Option<u64>) -> Self {
        let meter =
            |allowed: Option<u64>| allowed.map_or_else(WorkMeter::unlimited, WorkMeter::allowing);
        Self {
            work: meter(work),
            beyond: meter(beyond),
            most_held: None,
        }
    }

    pub fn spent(&self) -> u64 {
        self.work.spent().saturating_add(self.beyond.spent())
    }
}

pub fn opened_by(
    module: &dyn FormatModule,
    kind: ObjectKind,
    file: Vec<u8>,
    meters: &Meters,
) -> Result<Opened, ModuleError> {
    each_output_of(module, kind, file, meters, &mut |_| Ok(()))
}

pub fn each_output_of(
    module: &dyn FormatModule,
    kind: ObjectKind,
    file: Vec<u8>,
    meters: &Meters,
    each_output: &mut dyn FnMut(ModuleOutput<'_>) -> Result<(), ModuleError>,
) -> Result<Opened, ModuleError> {
    each_output_found_behind(0, module, kind, file, meters, each_output)
}

pub fn each_output_found_behind(
    bytes_ahead: usize,
    module: &dyn FormatModule,
    kind: ObjectKind,
    file: Vec<u8>,
    meters: &Meters,
    each_output: &mut dyn FnMut(ModuleOutput<'_>) -> Result<(), ModuleError>,
) -> Result<Opened, ModuleError> {
    let extra = ExtraContentRoom {
        store: &KeptInBuffersReservedBefore,
        memory: BoundedMemory::bounded_by(meters.most_held),
    };
    each_output_with_extra_content_in(&extra, bytes_ahead, module, kind, file, meters, each_output)
}

struct NothingFits;

impl ByteStore for NothingFits {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Err(StoreError::Refused(Limit::ExtraSize))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _: u64) {}
}

struct ExtraContentRoom<'s> {
    store: &'s dyn ByteStore,
    memory: BoundedMemory,
}

pub fn each_output_where_no_extra_content_is_kept(
    memory: &BoundedMemory,
    module: &dyn FormatModule,
    kind: ObjectKind,
    file: Vec<u8>,
    meters: &Meters,
    each_output: &mut dyn FnMut(ModuleOutput<'_>) -> Result<(), ModuleError>,
) -> Result<Opened, ModuleError> {
    let extra = ExtraContentRoom {
        store: &NothingFits,
        memory: memory.clone(),
    };
    each_output_with_extra_content_in(&extra, 0, module, kind, file, meters, each_output)
}

fn each_output_with_extra_content_in(
    extra: &ExtraContentRoom<'_>,
    bytes_ahead: usize,
    module: &dyn FormatModule,
    kind: ObjectKind,
    file: Vec<u8>,
    meters: &Meters,
    each_output: &mut dyn FnMut(ModuleOutput<'_>) -> Result<(), ModuleError>,
) -> Result<Opened, ModuleError> {
    let beyond = BeyondTheReference(meters.beyond.clone());
    reserve_the_buffers();
    let held = ProducedBytesHeld::default();
    let context = ModuleContext::new(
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
            largest_decoder_history: LARGEST_DECODER_HISTORY,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: kind,
            text_normalised_in_pieces_of: None,
        },
        None,
        meters.work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::bounded_by(meters.most_held),
    )
    .keeping_produced_bytes_in(&KeptInBuffersReservedBefore);
    let mut context = context
        .keeping_bytes_beyond_the_reference_in(extra.store)
        .reading_beyond_the_reference_within(extra.memory.clone())
        .metering_work_beyond_the_reference_by(&beyond);
    let outer = Object::held(file, meters.work.clone());
    let mut object = outer.clone();
    if let Some(found) = outer.onward_from(u64::try_from(bytes_ahead).unwrap_or(u64::MAX))
        && bytes_ahead > 0
    {
        object = found;
        object.note_the_object_it_was_found_in(&outer);
    }
    let mut source = module.open(object, &mut context)?;
    let mut parts = 0u64;
    while let Some(output) = source.next(&mut context)? {
        each_output(output)?;
        parts = parts.saturating_add(1);
    }
    Ok(Opened {
        parts,
        refusals: context.into_refusals(),
    })
}

const BYTES_READ_AT_ONCE: usize = 64 * 1024;

pub fn read_whole_where_made_again(output: &ModuleOutput<'_>) -> Result<(), ModuleError> {
    let ModuleOutput::Settling {
        settlement: Settlement::Part(part),
        ..
    } = output
    else {
        return Ok(());
    };
    let PartBytes::Regenerable(bytes) = &part.bytes else {
        return Ok(());
    };
    let mut piece = vec![0; BYTES_READ_AT_ONCE];
    let mut at = 0u64;
    while let Some(left) = bytes.length().checked_sub(at).filter(|left| *left > 0) {
        let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(piece.len());
        let piece = piece.get_mut(..wanted).unwrap_or_default();
        bytes.read_at(at, piece)?;
        at = at.saturating_add(u64::try_from(wanted).unwrap_or(u64::MAX));
    }
    Ok(())
}
