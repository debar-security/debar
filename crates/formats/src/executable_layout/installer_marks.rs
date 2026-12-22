use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::program_resources::{NameWanted, ResourceType, Resources, Visited};
use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::windows_executable::{
    ProgramResources, ProgramWithDataAfterIt, program_with_data_after_it,
};
use crate::facts::Unsupported;
use crate::little_endian::{Fields, read_within};

const INSTALL_SHIELD_MARKS: [&[u8]; 2] = [b"ISSetupStream\0", b"InstallShield\0"];
const INSTALL_SHIELD_MARK_BYTES: u64 = 14;
const INNO_SETUP_TABLE_RESOURCE: u32 = 11111;
const INNO_SETUP_TABLE_MARK: &[u8] = b"rDlPtS";
const INNO_SETUP_TABLE_START_BYTES: u64 = 20;
const INNO_SETUP_DECLARED_SIZES_AT: usize = 12;
const INNO_SETUP_POINTER_AT: u64 = 0x30;
const INNO_SETUP_POINTER_BYTES: u64 = 12;
const INNO_SETUP_POINTER_MARK: &[u8] = b"Inno";

pub fn installer_carrying_its_files(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<Option<Unsupported>, InputError> {
    let Some(ProgramWithDataAfterIt { data_at, resources }) = program_with_data_after_it(object)?
    else {
        return Ok(None);
    };
    if install_shield_setup_starts_at(object, data_at)? {
        return Ok(Some(Unsupported::InstallShieldInstaller));
    }
    let carries_an_inno_setup = inno_setup_table_pointed_at_by_the_header(object)?
        || match resources {
            Some(resources) => inno_setup_table_among(object, &resources, work)?,
            None => false,
        };
    Ok(carries_an_inno_setup.then_some(Unsupported::InnoSetupInstaller))
}

fn install_shield_setup_starts_at(object: &dyn ObjectBytes, at: u64) -> Result<bool, InputError> {
    let start = read_within(object, at, INSTALL_SHIELD_MARK_BYTES)?;
    Ok(start.is_some_and(|start| INSTALL_SHIELD_MARKS.contains(&start.as_slice())))
}

fn inno_setup_table_pointed_at_by_the_header(object: &dyn ObjectBytes) -> Result<bool, InputError> {
    let Some(pointer) = read_within(object, INNO_SETUP_POINTER_AT, INNO_SETUP_POINTER_BYTES)?
    else {
        return Ok(false);
    };
    let fields = Fields::of(&pointer);
    let table_at = fields.u32_at(4);
    if !pointer.starts_with(INNO_SETUP_POINTER_MARK) || fields.u32_at(8) != !table_at {
        return Ok(false);
    }
    inno_setup_table_starts_at(object, u64::from(table_at))
}

fn inno_setup_table_among(
    object: &dyn ObjectBytes,
    program: &ProgramResources,
    work: &WorkMeter,
) -> Result<bool, InputError> {
    let mut found = false;
    let mut pages = ResourcePages::new(object, work);
    let mut resources = Resources::new(&mut pages, &program.addresses, program.root);
    resources.each_data_entry(
        ResourceType::RawData,
        NameWanted::Id(INNO_SETUP_TABLE_RESOURCE),
        &mut |resources, _, data_entry| {
            let Some(table_at) = resources.contents_of(data_entry)? else {
                return Ok(Visited::Unchanged);
            };
            if inno_setup_table_starts_at(object, table_at)? {
                found = true;
                return Ok(Visited::StopTheWalk);
            }
            Ok(Visited::Unchanged)
        },
    )?;
    Ok(found)
}

fn inno_setup_table_starts_at(object: &dyn ObjectBytes, at: u64) -> Result<bool, InputError> {
    let Some(start) = read_within(object, at, INNO_SETUP_TABLE_START_BYTES)? else {
        return Ok(false);
    };
    let fields = Fields::of(&start);
    Ok(
        start.starts_with(INNO_SETUP_TABLE_MARK)
            && fields.u32_at(INNO_SETUP_DECLARED_SIZES_AT) != 0,
    )
}
