use std::rc::Rc;

use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, EXCEL_XML_DOCUMENTS, FormatModule, HANGUL_XML_DOCUMENTS, ModuleContext,
    ModuleError, Object, ProducedBytesHeld, Production, Reached, Room, StoreError, StoreFault,
    WORD_XML_DOCUMENTS, WorkBeyondTheReference, XML_DATA_PACKAGES,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::xml_document::Language;

struct Counted;

struct Length(u64);

struct BeyondTheReference(WorkMeter);

impl WorkBeyondTheReference for BeyondTheReference {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

impl ByteStore for Counted {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Length(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _: u64) {}
}

impl Production for Length {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self
            .0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Length {
    fn length(&self) -> u64 {
        self.0
    }

    fn read_at(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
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

fn module_of(language: Language) -> (&'static dyn FormatModule, ObjectKind) {
    match language {
        Language::Word => (&WORD_XML_DOCUMENTS, ObjectKind::XmlWord),
        Language::Excel => (&EXCEL_XML_DOCUMENTS, ObjectKind::XmlSpreadsheet),
        Language::Hangul => (&HANGUL_XML_DOCUMENTS, ObjectKind::XmlHangul),
        Language::Package => (&XML_DATA_PACKAGES, ObjectKind::XmlDataPackage),
    }
}

pub fn opened(language: Language, file: Vec<u8>, meters: &Meters) -> Result<Opened, ModuleError> {
    let (module, kind) = module_of(language);
    let beyond = BeyondTheReference(meters.beyond.clone());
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
            largest_decoder_history: 0,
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
    .keeping_produced_bytes_in(&Counted);
    let mut context = context
        .keeping_bytes_beyond_the_reference_in(&Counted)
        .reading_beyond_the_reference_within(BoundedMemory::bounded_by(meters.most_held))
        .metering_work_beyond_the_reference_by(&beyond);
    let object = Object::held(file, meters.work.clone());
    let mut source = module.open(object, &mut context)?;
    let mut parts = 0u64;
    while source.next(&mut context)?.is_some() {
        parts = parts.saturating_add(1);
    }
    Ok(Opened {
        parts,
        refusals: context.into_refusals(),
    })
}
