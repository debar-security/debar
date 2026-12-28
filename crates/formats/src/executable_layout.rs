mod address_index;
mod elf;
pub(crate) mod header_fields;
mod installer_marks;
mod mach_o;
mod program_resources;
mod version_information;
mod walk_room;
mod windows_executable;
mod windows_executable_icons;
mod windows_executable_imports;

pub(crate) use address_index::{AddressIndex, MappedSection};
pub(crate) use installer_marks::{
    installer_carrying_its_files, places_an_install_shield_setup_is_looked_for,
    where_certificates_at_the_end_start, where_whole_certificates_end,
};
pub(crate) use version_information::AddressMap;
pub use version_information::RoomForVersionInformation;
pub(crate) use windows_executable::{
    CertificateTableEntry, HeadersHeld, PackingLayout, PackingSection, WidePackingLayout,
    aligned_down, aligned_up_without_wrapping, certificate_table_entry, hashed_sections,
    headers_held, hook_point_facts, narrow_packing_layout, where_its_sections_and_certificates_end,
    wide_packing_layout,
};
pub use windows_executable_icons::{ExecutableIcons, executable_icons};
pub use windows_executable_imports::{
    DEFAULT_MOST_EXECUTABLE_IMPORTS, ExecutableImports, ImportsDigested, ImportsWanted,
    executable_imports,
};

use debar_image::ObjectKind;
use debar_matching::{ByteWork, ExecutableLayout, VersionInformationNeed, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::signature_program::ExecutableFacts;

pub fn program_executable_facts(
    kind: ObjectKind,
    object: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<Option<ExecutableFacts>, InputError> {
    let charged = EveryReadCharged { object, work };
    match kind {
        ObjectKind::WindowsExecutable => windows_executable::program_facts(&charged),
        ObjectKind::Elf => elf::program_facts(&charged),
        ObjectKind::MachO => mach_o::program_facts(&charged),
        _ => Ok(None),
    }
}

struct EveryReadCharged<'c> {
    object: &'c dyn ObjectBytes,
    work: &'c WorkMeter,
}

impl ObjectBytes for EveryReadCharged<'_> {
    fn length(&self) -> u64 {
        self.object.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.work.charge_bytes_within_the_budget(
            ByteWork::Read,
            u64::try_from(into.len()).unwrap_or(u64::MAX),
        )?;
        self.object.read_at(offset, into)
    }
}

pub fn executable_layout(
    kind: ObjectKind,
    object: &dyn ObjectBytes,
    work: &WorkMeter,
    version_information: VersionInformationNeed,
    room: &mut RoomForVersionInformation,
) -> Result<Option<ExecutableLayout>, InputError> {
    match kind {
        ObjectKind::WindowsExecutable => {
            windows_executable::layout(object, work, version_information, room)
        }
        ObjectKind::Elf => elf::layout(object),
        ObjectKind::MachO => mach_o::layout(object),
        _ => Ok(None),
    }
}
