use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::program_resources::{NameWanted, ResourceType, Resources, Visited};
use crate::executable_layout::version_information::resource_pages::ResourcePages;
use crate::executable_layout::walk_room::left_some_out;
use crate::executable_layout::windows_executable::{
    DebugDirectory, ProgramResources, ProgramWithResources, certificate_table_entry,
    program_with_resources,
};
use crate::facts::Unsupported;
use crate::held_bytes::BoundedMemory;
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

const INSTALL_SHIELD_MARKS: [&[u8]; 2] = [b"ISSetupStream\0", b"InstallShield\0"];
const INSTALL_SHIELD_MARK_BYTES: u64 = 14;
const CERTIFICATE_START_BYTES: u64 = 14;
const CERTIFICATE_HEADER_BYTES: u64 = 8;
const CERTIFICATE_CONTENT_AT: usize = 8;
const CERTIFICATES_ALIGNED_TO: u64 = 8;
const UNITS_FOR_A_CERTIFICATE: u64 = 16;
const CERTIFICATE_REVISION_AT: usize = 4;
const CERTIFICATE_KIND_AT: usize = 6;
const CERTIFICATE_REVISIONS: [u16; 2] = [0x0100, 0x0200];
const SIGNED_DATA: u16 = 2;
const DER_SEQUENCE: u8 = 0x30;
const DER_LONG_LENGTH: u8 = 0x80;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallerLookedFor {
    pub found: Option<Unsupported>,
    pub some_resources_left_out: bool,
}

pub fn installer_carrying_its_files(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
    memory: &BoundedMemory,
) -> Result<InstallerLookedFor, InputError> {
    let mut looked_for = InstallerLookedFor {
        found: None,
        some_resources_left_out: false,
    };
    let Some(program) = program_with_resources(object)? else {
        return Ok(looked_for);
    };
    if inno_setup_table_pointed_at_by_the_header(object)? {
        looked_for.found = Some(Unsupported::InnoSetupInstaller);
        return Ok(looked_for);
    }
    if let Some(resources) = &program.resources {
        looked_for = inno_setup_table_among(object, resources, work, memory)?;
    }
    if looked_for.found.is_some() {
        return Ok(looked_for);
    }
    for at in places_an_installer_keeps_its_setup(object, &program)? {
        if install_shield_setup_starts_at(object, at)? {
            looked_for.found = Some(Unsupported::InstallShieldInstaller);
            break;
        }
    }
    Ok(looked_for)
}

pub fn where_certificates_at_the_end_start(object: &Object<'_>) -> Result<Option<u64>, InputError> {
    let Some(entry) = certificate_table_entry(object)? else {
        return Ok(None);
    };
    let starts_at = u64::from(entry.offset);
    let ends_at = where_certificates_from(object, starts_at, MustHold::ItsWholeLength)?;
    let reach_the_end = ends_at > starts_at
        && object.length().saturating_sub(ends_at) < CERTIFICATES_ALIGNED_TO
        && u64::from(entry.size) >= object.length().saturating_sub(starts_at);
    Ok(reach_the_end.then_some(starts_at))
}

pub fn where_whole_certificates_end(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<Option<u64>, InputError> {
    let length = window.length.min(CERTIFICATES_ALIGNED_TO);
    let start = read_within(object, window.offset, length)?.unwrap_or_default();
    let mut at = window.offset;
    for byte in start {
        let ends_at = where_certificates_from(object, at, MustHold::ItsWholeLength)?;
        if ends_at > at {
            return Ok(Some(ends_at.min(window.end())));
        }
        if byte != 0 {
            return Ok(None);
        }
        at = at.saturating_add(1);
    }
    Ok(None)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MustHold {
    ItsStart,
    ItsWholeLength,
}

fn where_certificates_from(
    object: &Object<'_>,
    starts_at: u64,
    must_hold: MustHold,
) -> Result<u64, InputError> {
    let mut at = starts_at;
    while let Some(length) = length_of_the_certificate_at(object, at, must_hold)? {
        at = at.saturating_add(length);
    }
    Ok(at)
}

fn length_of_the_certificate_at(
    object: &Object<'_>,
    at: u64,
    must_hold: MustHold,
) -> Result<Option<u64>, InputError> {
    object
        .work()
        .charge_within_the_budget(UNITS_FOR_A_CERTIFICATE)?;
    let Some(start) = read_within(object, at, CERTIFICATE_START_BYTES)? else {
        return Ok(None);
    };
    let fields = Fields::of(&start);
    let content = start.get(CERTIFICATE_CONTENT_AT..).unwrap_or_default();
    let is_filled_as_declared = |declared: u64| match must_hold {
        MustHold::ItsStart => content.first() == Some(&DER_SEQUENCE),
        MustHold::ItsWholeLength => length_of_a_der_sequence(content).is_some_and(|signed_data| {
            let used = signed_data.saturating_add(CERTIFICATE_HEADER_BYTES);
            declared >= used && declared.saturating_sub(used) < CERTIFICATES_ALIGNED_TO
        }),
    };
    let declared = u64::from(fields.u32_at(0));
    let is_a_certificate = CERTIFICATE_REVISIONS.contains(&fields.u16_at(CERTIFICATE_REVISION_AT))
        && fields.u16_at(CERTIFICATE_KIND_AT) == SIGNED_DATA
        && declared > CERTIFICATE_HEADER_BYTES
        && is_filled_as_declared(declared);
    let padded = declared
        .checked_next_multiple_of(CERTIFICATES_ALIGNED_TO)
        .unwrap_or(u64::MAX);
    let left = object.length().saturating_sub(at);
    Ok((is_a_certificate && declared <= left).then(|| padded.min(left)))
}

fn length_of_a_der_sequence(start: &[u8]) -> Option<u64> {
    let [DER_SEQUENCE, first, rest @ ..] = start else {
        return None;
    };
    if *first < DER_LONG_LENGTH {
        return Some(u64::from(*first).saturating_add(2));
    }
    let length_bytes = usize::from(first & !DER_LONG_LENGTH);
    let bytes = rest.get(..length_bytes).filter(|bytes| !bytes.is_empty())?;
    let length = bytes
        .iter()
        .fold(0u64, |length, byte| length << 8 | u64::from(*byte));
    let header_bytes = u64::try_from(length_bytes).ok()?.saturating_add(2);
    Some(length.saturating_add(header_bytes))
}

pub fn places_an_install_shield_setup_is_looked_for(
    object: &Object<'_>,
) -> Result<Vec<u64>, InputError> {
    let Some(program) = program_with_resources(object)? else {
        return Ok(Vec::new());
    };
    let certificates = certificate_table_entry(object)?.filter(|entry| entry.offset > 0);
    let after_the_certificates = match certificates {
        Some(entry) => {
            where_certificates_from(object, u64::from(entry.offset), MustHold::ItsStart)?
        }
        None => program.bytes_declared,
    };
    let mut places = places_an_installer_keeps_its_setup(object, &program)?.to_vec();
    places.push(after_the_certificates);
    Ok(places)
}

fn places_an_installer_keeps_its_setup(
    object: &dyn ObjectBytes,
    program: &ProgramWithResources,
) -> Result<[u64; 5], InputError> {
    let declared = program.bytes_declared;
    let with_debug_data = match &program.debug_directory {
        Some(directory) => {
            declared.saturating_add(debug_data_reaching_past(object, directory, declared)?)
        }
        None => declared,
    };
    let certificates = program.certificate_table_bytes;
    Ok([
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
    memory: &BoundedMemory,
) -> Result<InstallerLookedFor, InputError> {
    let mut found = None;
    let walked = Resources::new(
        ResourcePages::new(object, work),
        &program.addresses,
        program.root,
        memory,
    )
    .each_data_entry(
        ResourceType::RawData,
        NameWanted::Id(INNO_SETUP_TABLE_RESOURCE),
        &mut |resources, data_entry| {
            let Some(table_at) = resources.contents_of(data_entry)? else {
                return Ok(Visited::Settled);
            };
            if inno_setup_table_leads_to_files(object, table_at)? {
                found = Some(Unsupported::InnoSetupInstaller);
                return Ok(Visited::StopTheWalk);
            }
            Ok(Visited::Settled)
        },
    );
    Ok(InstallerLookedFor {
        some_resources_left_out: left_some_out(walked)?,
        found,
    })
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
