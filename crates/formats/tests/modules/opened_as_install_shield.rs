use std::rc::Rc;

use debar_formats::{
    Accounts, AfterTheEntry, BoundedMemory, ByteStore, ContentBeingScanned, ContextOfTheObject,
    DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, FormatModule, HeaderCheck,
    INSTALL_SHIELD_PACKAGES, INSTALL_SHIELD_PROGRAMS, ModuleContext, ModuleError, ModuleOutput,
    Object, ObjectWindow, PartBytes, ProducedBytesHeld, Production, ReadFrom, Room, Settlement,
    StoreError, StoreFault, WorkBeyondTheReference,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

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

pub fn opened(
    file: Vec<u8>,
    being_scanned: ContentBeingScanned,
    work: &WorkMeter,
) -> Result<usize, ModuleError> {
    let accounts = Accounts::kept_apart(BoundedMemory::default(), work.clone());
    let handed_on = opened_keeping(&accounts, file, being_scanned, work)?;
    if !accounts.everything_scanned_was_kept() {
        return Err(InputError::WorkSpent.into());
    }
    Ok(handed_on)
}

const MARKS_LIE_APART: u64 = 512;

pub fn marks_checked(file: Vec<u8>, work: &WorkMeter) -> Result<usize, ModuleError> {
    let object = Object::held(file, work.clone());
    let mut held = 0usize;
    let mut at = 0u64;
    while let Some(from) = object.window(at, object.length().saturating_sub(at))
        && from.length() > 0
    {
        let check = INSTALL_SHIELD_PACKAGES.header_check_where_only_debar_finds_it(
            ObjectKind::InstallShieldSetupInAProgram,
            &from,
            &mut |_| AfterTheEntry::Stop,
        )?;
        held = held.saturating_add(usize::from(!matches!(
            check,
            HeaderCheck::HoldsNothingOfItsFormat { .. }
        )));
        at = at.saturating_add(MARKS_LIE_APART);
    }
    Ok(held)
}

pub fn opened_keeping(
    accounts: &Accounts,
    file: Vec<u8>,
    being_scanned: ContentBeingScanned,
    work: &WorkMeter,
) -> Result<usize, ModuleError> {
    let module: &dyn FormatModule = if file.starts_with(b"MZ") {
        &INSTALL_SHIELD_PROGRAMS
    } else {
        &INSTALL_SHIELD_PACKAGES
    };
    let current_kind = if file.starts_with(b"MZ") {
        ObjectKind::WindowsExecutable
    } else {
        ObjectKind::InstallShieldMsi
    };
    let beyond = BeyondTheReference(work.clone());
    let held = ProducedBytesHeld::default();
    let paid_for = ModuleContext::new(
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
            current_kind,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(&Counted);
    let mut context = paid_for
        .keeping_bytes_beyond_the_reference_in(&Counted)
        .reading_beyond_the_reference_within(BoundedMemory::default())
        .metering_work_beyond_the_reference_by(&beyond)
        .keeping_accounts(Some(accounts.clone()))
        .scanning(being_scanned);
    let mut readings = module.open(Object::held(file, work.clone()), &mut context)?;
    let mut handed_on = 0usize;
    while let Some(output) = readings.next(&mut context)? {
        handed_on = handed_on.saturating_add(1);
        let part = match output {
            ModuleOutput::Part(part) => part,
            ModuleOutput::Settling { owed, settlement } => {
                owed.settled_by_the_scan();
                match settlement {
                    Settlement::Part(part) => part,
                    Settlement::Fact(_) => continue,
                }
            }
            _ => continue,
        };
        match part.bytes {
            PartBytes::Window { offset, length } => {
                accounts.scanned_window(ObjectWindow { offset, length });
            }
            PartBytes::Decoded {
                from: ReadFrom::TheObject(lies),
                ..
            } => accounts.scanned(*lies),
            _ => {}
        }
    }
    Ok(handed_on)
}
