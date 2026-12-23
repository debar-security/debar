use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::program_resources::{NameWanted, ResourceType, Resources, Visited};
use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::windows_executable::{ProgramResources, program_with_resources};
use crate::facts::Unsupported;
use crate::little_endian::{Fields, read_within};
use crate::pulled::SOURCE_READ_BYTES;

const INSTALL_SHIELD_MARKS: [&[u8]; 2] = [b"ISSetupStream\0", b"InstallShield\0"];
const INSTALL_SHIELD_MARK_BYTES: u64 = 14;
const LEAST_FILE_ALIGNMENT: usize = 512;
const INNO_SETUP_TABLE_RESOURCE: u32 = 11111;
const INNO_SETUP_TABLE_MARK: &[u8] = b"rDlPtS";
const INNO_SETUP_TABLE_MARK_BEFORE_A_REVISION: &[u8] = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a";
const INNO_SETUP_SHORTEST_TABLE_BYTES: u64 = 40;
const INNO_SETUP_LONGEST_TABLE_BYTES: u64 = 64;
const INNO_SETUP_REVISION_AT: usize = 12;
const PLACES_WITHOUT_A_REVISION: [Place; 1] = [Place::OfFourBytes(16)];
const PLACES_IN_REVISION_1: [Place; 3] = [
    Place::OfFourBytes(20),
    Place::OfFourBytes(32),
    Place::OfFourBytes(36),
];
const PLACES_IN_REVISION_2: [Place; 3] = [
    Place::OfEightBytes(24),
    Place::OfEightBytes(40),
    Place::OfEightBytes(48),
];
const INNO_SETUP_POINTER_AT: u64 = 0x30;
const INNO_SETUP_POINTER_BYTES: u64 = 12;
const INNO_SETUP_POINTER_MARK: &[u8] = b"Inno";

#[derive(Debug, Clone, Copy)]
enum Place {
    OfFourBytes(usize),
    OfEightBytes(usize),
}

impl Place {
    fn read_from(self, table: &Fields<'_>) -> u64 {
        match self {
            Self::OfFourBytes(at) => u64::from(table.u32_at(at)),
            Self::OfEightBytes(at) => {
                let high = u64::from(table.u32_at(at.saturating_add(4)));
                u64::from(table.u32_at(at)) | (high << 32)
            }
        }
    }
}

pub fn installer_carrying_its_files(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
) -> Result<Option<Unsupported>, InputError> {
    let Some(program) = program_with_resources(object)? else {
        return Ok(None);
    };
    let carries_an_inno_setup = inno_setup_table_pointed_at_by_the_header(object)?
        || match program.resources {
            Some(resources) => inno_setup_table_among(object, &resources, work)?,
            None => false,
        };
    if carries_an_inno_setup {
        return Ok(Some(Unsupported::InnoSetupInstaller));
    }
    let carries_an_install_shield_setup = install_shield_setup_starts_at(object, program.ends_at)?
        || install_shield_setup_starts_where_a_section_could_end(object)?;
    Ok(carries_an_install_shield_setup.then_some(Unsupported::InstallShieldInstaller))
}

fn install_shield_setup_starts_where_a_section_could_end(
    object: &dyn ObjectBytes,
) -> Result<bool, InputError> {
    let mut window = Vec::new();
    let mut at = 0u64;
    while at < object.length() {
        let length = object.length().saturating_sub(at).min(SOURCE_READ_BYTES);
        window.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut window)?;
        if window
            .chunks(LEAST_FILE_ALIGNMENT)
            .any(starts_with_an_install_shield_mark)
        {
            return Ok(true);
        }
        at = at.saturating_add(length);
    }
    Ok(false)
}

fn starts_with_an_install_shield_mark(bytes: &[u8]) -> bool {
    INSTALL_SHIELD_MARKS
        .iter()
        .any(|mark| bytes.starts_with(mark))
}

fn install_shield_setup_starts_at(object: &dyn ObjectBytes, at: u64) -> Result<bool, InputError> {
    let start = read_within(object, at, INSTALL_SHIELD_MARK_BYTES)?;
    Ok(start.is_some_and(|start| starts_with_an_install_shield_mark(&start)))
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
    inno_setup_table_leads_to_files(object, u64::from(table_at))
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
            if inno_setup_table_leads_to_files(object, table_at)? {
                found = true;
                return Ok(Visited::StopTheWalk);
            }
            Ok(Visited::Unchanged)
        },
    )?;
    Ok(found)
}

fn inno_setup_table_leads_to_files(object: &dyn ObjectBytes, at: u64) -> Result<bool, InputError> {
    let left = object.length().saturating_sub(at);
    let length = left.clamp(
        INNO_SETUP_SHORTEST_TABLE_BYTES,
        INNO_SETUP_LONGEST_TABLE_BYTES,
    );
    let Some(table) = read_within(object, at, length)? else {
        return Ok(false);
    };
    if !table.starts_with(INNO_SETUP_TABLE_MARK) {
        return Ok(false);
    }
    let fields = Fields::of(&table);
    let places: &[Place] = if table.starts_with(INNO_SETUP_TABLE_MARK_BEFORE_A_REVISION) {
        match fields.u32_at(INNO_SETUP_REVISION_AT) {
            1 => &PLACES_IN_REVISION_1,
            2 => &PLACES_IN_REVISION_2,
            _ => return Ok(true),
        }
    } else {
        &PLACES_WITHOUT_A_REVISION
    };
    Ok(places
        .iter()
        .map(|place| place.read_from(&fields))
        .any(|place| place != 0 && place < object.length()))
}
