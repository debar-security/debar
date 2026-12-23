use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::program_resources::{NameWanted, ResourceType, Resources, Visited};
use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::windows_executable::{
    DebugDirectory, ProgramResources, certificate_table_entry, program_with_resources,
};
use crate::facts::Unsupported;
use crate::little_endian::{Fields, read_within};

const CERTIFICATE_START_BYTES: u64 = 9;
const CERTIFICATE_REVISION_AT: usize = 4;
const CERTIFICATE_KIND_AT: usize = 6;
const CERTIFICATE_REVISIONS: [u16; 2] = [0x0100, 0x0200];
const SIGNED_DATA: u16 = 2;
const DER_SEQUENCE: u8 = 0x30;
const DEBUG_ENTRY_BYTES: usize = 28;
const DEBUG_ENTRIES_READ_AT_ONCE: u64 = 64 * 28;
const DEBUG_DATA_BYTES_AT: usize = 16;
const DEBUG_DATA_PLACE_AT: usize = 24;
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
        || match &program.resources {
            Some(resources) => inno_setup_table_among(object, resources, work)?,
            None => false,
        };
    if carries_an_inno_setup {
        return Ok(Some(Unsupported::InnoSetupInstaller));
    }
    Ok(None)
}

pub fn where_certificates_at_the_end_start(
    object: &dyn ObjectBytes,
) -> Result<Option<u64>, InputError> {
    let Some(entry) = certificate_table_entry(object)? else {
        return Ok(None);
    };
    let starts_at = u64::from(entry.offset);
    let left = object.length().saturating_sub(starts_at);
    if u64::from(entry.size) < left {
        return Ok(None);
    }
    let Some(start) = read_within(object, starts_at, CERTIFICATE_START_BYTES)? else {
        return Ok(None);
    };
    let fields = Fields::of(&start);
    let is_a_certificate = u64::from(fields.u32_at(0)) <= left
        && CERTIFICATE_REVISIONS.contains(&fields.u16_at(CERTIFICATE_REVISION_AT))
        && fields.u16_at(CERTIFICATE_KIND_AT) == SIGNED_DATA
        && start.last() == Some(&DER_SEQUENCE);
    Ok(is_a_certificate.then_some(starts_at))
}

pub fn places_an_install_shield_setup_is_looked_for(
    object: &dyn ObjectBytes,
) -> Result<Vec<u64>, InputError> {
    let Some(program) = program_with_resources(object)? else {
        return Ok(Vec::new());
    };
    let declared = program.bytes_declared;
    let with_debug_data = match &program.debug_directory {
        Some(directory) => {
            declared.saturating_add(debug_data_reaching_past(object, directory, declared)?)
        }
        None => declared,
    };
    let certificates = program.certificate_table_bytes;
    Ok(vec![
        program.ends_at,
        declared,
        declared.saturating_add(certificates),
        with_debug_data,
        with_debug_data.saturating_add(certificates),
    ])
}

fn debug_data_reaching_past(
    object: &dyn ObjectBytes,
    directory: &DebugDirectory,
    place: u64,
) -> Result<u64, InputError> {
    let mut bytes_past = 0u64;
    let mut at = directory.at;
    let end = directory
        .at
        .saturating_add(directory.bytes)
        .min(object.length());
    while at < end {
        let length = end.saturating_sub(at).min(DEBUG_ENTRIES_READ_AT_ONCE);
        let Some(entries) = read_within(object, at, length)? else {
            break;
        };
        for entry in entries.as_chunks::<DEBUG_ENTRY_BYTES>().0 {
            let fields = Fields::of(entry);
            let bytes = u64::from(fields.u32_at(DEBUG_DATA_BYTES_AT));
            let starts_at = u64::from(fields.u32_at(DEBUG_DATA_PLACE_AT));
            if starts_at.saturating_add(bytes) > place {
                bytes_past = bytes_past.saturating_add(bytes);
            }
        }
        at = at.saturating_add(length);
    }
    Ok(bytes_past)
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
