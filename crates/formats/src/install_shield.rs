mod cabinet_files;
mod cabinet_sets;
mod cabinet_tables;
mod cabinet_volumes;
mod chunks;
mod encoded_files;
mod gaps;
mod inflated_bytes;
mod kept_cabinets;
mod marked_cabinets;
mod packages;
mod programs;
mod read_ahead;
mod records;
mod scrambled_names;
mod set_as_the_reference_reads;
mod setups;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::{ContentBeingScanned, ModuleContext};
use crate::formats::Format;
use crate::install_shield::cabinet_sets::CabinetSet;
use crate::install_shield::cabinet_tables::{CABINET_MARK, COMMON_HEADER_BYTES, common_header};
use crate::install_shield::packages::{PACKAGE_MARK, Package, SETUP_STREAM_MARK};
use crate::install_shield::records::{LastRecord, Records};
use crate::install_shield::setups::check_of_a_mark;
use crate::little_endian::read_within;
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleError, ObjectWindow,
    PartSource, Stage,
};
use crate::object::Object;

pub use programs::{INSTALL_SHIELD_PROGRAMS, InstallShieldPrograms};

pub struct InstallShieldPackages;

pub static INSTALL_SHIELD_PACKAGES: InstallShieldPackages = InstallShieldPackages;

pub const FORMAT: Format = Format {
    name: "install_shield",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::InstallShieldSetupInAProgram],
    opened_by: &[&INSTALL_SHIELD_PACKAGES],
};

const CLAIMED_KINDS: [ObjectKind; 2] = [
    ObjectKind::InstallShieldMsi,
    ObjectKind::InstallShieldCabinet,
];
const MARK_BYTES: u64 = 14;

impl FormatModule for InstallShieldPackages {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        Ok(if is_a_cabinet(from)? {
            HeaderCheck::NotNeeded
        } else {
            HeaderCheck::HoldsNothingOfItsFormat {
                because: "a mark with no cabinet header that holds behind it",
            }
        })
    }

    fn header_check_where_only_debar_finds_it(
        &self,
        found: ObjectKind,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        if found == ObjectKind::InstallShieldSetupInAProgram {
            Ok(check_of_a_mark(from)?)
        } else {
            self.header_check(from, entries)
        }
    }

    fn ends_with_an_archive_found_beyond_the_reference(
        &self,
        object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        let Some(start) = read_within(object, 0, COMMON_HEADER_BYTES)? else {
            return Ok(false);
        };
        Ok(common_header(&start).is_some_and(|header| header.is_of_a_known_version))
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        if context.content_being_scanned() == ContentBeingScanned::Required {
            return Ok(Box::new(Package::opened(object, context)?));
        }
        let start = read_within(&object, 0, MARK_BYTES)?.unwrap_or_default();
        if start.starts_with(CABINET_MARK) {
            return Ok(Box::new(CabinetSet::of_one_cabinet(object, context)));
        }
        if start == SETUP_STREAM_MARK {
            return Ok(Box::new(Package::opened_as_a_setup_stream(
                object, context,
            )?));
        }
        let mut records = Records::starting_at(object.clone(), 0, LastRecord::MayEndTheObject);
        if start != PACKAGE_MARK && records.next()?.is_some() {
            return Ok(Box::new(CabinetSet::of_the_records_in(object, context)));
        }
        Ok(Box::new(Package::opened(object, context)?))
    }
}

fn is_a_cabinet(from: &Object<'_>) -> Result<bool, InputError> {
    let Some(start) = read_within(from, 0, COMMON_HEADER_BYTES)? else {
        return Ok(true);
    };
    if !start.starts_with(CABINET_MARK) {
        return Ok(true);
    }
    Ok(common_header(&start).is_some_and(|header| header.is_of_a_known_version))
}

impl StatesBytesInUse for InstallShieldPackages {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        each(everything_in(object));
        Ok(BytesInUse::Stated)
    }
}
