mod address_index;
mod elf;
pub(crate) mod header_fields;
mod mach_o;
mod version_information;
mod windows_executable;
mod windows_executable_icons;

pub(crate) use windows_executable::{
    CertificateTableEntry, PackingLayout, PackingSection, aligned_down,
    aligned_up_without_wrapping, certificate_table_entry, hashed_sections, narrow_packing_layout,
};
pub use windows_executable_icons::{ExecutableIcons, executable_icons};

use debar_image::ObjectKind;
use debar_matching::{ExecutableLayout, VersionInformationNeed, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::signature_program::ExecutableFacts;

pub fn program_executable_facts(
    kind: ObjectKind,
    object: &dyn ObjectBytes,
) -> Result<Option<ExecutableFacts>, InputError> {
    match kind {
        ObjectKind::WindowsExecutable => windows_executable::program_facts(object),
        _ => Ok(None),
    }
}

pub fn executable_layout(
    kind: ObjectKind,
    object: &dyn ObjectBytes,
    work: &WorkMeter,
    version_information: VersionInformationNeed,
) -> Result<Option<ExecutableLayout>, InputError> {
    match kind {
        ObjectKind::WindowsExecutable => {
            windows_executable::layout(object, work, version_information)
        }
        ObjectKind::Elf => elf::layout(object),
        ObjectKind::MachO => mach_o::layout(object),
        _ => Ok(None),
    }
}
