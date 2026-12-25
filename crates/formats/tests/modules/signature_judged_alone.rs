use std::rc::Rc;

use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, ModuleContext, ModuleError, ModuleOutput, Object,
    ProducedBytesHeld, Production, Room, SignatureTrust, StoreError, StoreFault, TrustJudged,
    WINDOWS_EXECUTABLE_SIGNATURES,
};
use debar_image::{ObjectKind, SecondsSinceTheEpoch};
use debar_matching::{TrustingRule, TrustingRules, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

const JUDGED_AT: SecondsSinceTheEpoch = SecondsSinceTheEpoch(1_780_272_000);

struct InMemory;

struct Kept(Vec<u8>);

impl ByteStore for InMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Kept(Vec::new())))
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

pub fn judged_alone(
    executable: Vec<u8>,
    rules: Vec<TrustingRule>,
    listing_work: &WorkMeter,
    trust_work: &WorkMeter,
) -> Result<bool, ModuleError> {
    let mut context = ModuleContext::new(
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
            current_kind: ObjectKind::WindowsExecutable,
            text_normalised_in_pieces_of: None,
        },
        None,
        listing_work.clone(),
        &ProducedBytesHeld::default(),
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&InMemory)
    .with_signature_trust(Some(SignatureTrust {
        rules: Rc::new(TrustingRules::listed_newest_first(rules)),
        moment: Some(JUDGED_AT),
        work: trust_work.clone(),
        memory: BoundedMemory::default(),
    }));
    let mut listed = WINDOWS_EXECUTABLE_SIGNATURES
        .open(Object::held(executable, listing_work.clone()), &mut context)?;
    let mut trusted = false;
    while let Some(output) = listed.next(&mut context)? {
        if let ModuleOutput::EveryEmbeddedCertificateRead {
            trust_judgement: Some(judgement),
        } = output
        {
            trusted = matches!(judgement.judged(&mut context)?, TrustJudged::Trusted { .. });
        }
    }
    Ok(trusted)
}
