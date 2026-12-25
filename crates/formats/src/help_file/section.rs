use std::num::NonZeroU64;

use debar_platform::input::{InputError, ObjectBytes};

use crate::help_file::header::{Header, signed_at};
use crate::help_file::index::{Search, searched};
use crate::help_file::listing::Place;
use crate::help_file::numbers::low_half;
use crate::little_endian::{Fields, read_within};
use crate::lzx::{LZX_FRAME_BYTES, LzxWindow};
use crate::object::Object;

pub const CONTENT: &[u8] = b"::DataSpace/Storage/MSCompressed/Content";
const CONTROL_DATA: &[u8] = b"::DataSpace/Storage/MSCompressed/ControlData";
const LENGTH_OF_THE_SECTION: &[u8] = b"::DataSpace/Storage/MSCompressed/SpanInfo";
const RESET_TABLE: &[u8] = b"::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";

const CONTROL_DATA_BYTES: u64 = 28;
const CONTROL_SIGNATURE_AT: usize = 4;
const CONTROL_SIGNATURE: &[u8] = b"LZXC";
const CONTROL_VERSION_AT: usize = 8;
const RESET_INTERVAL_AT: usize = 12;
const WINDOW_AT: usize = 16;
const IN_BYTES: u32 = 1;
const IN_FRAMES: u32 = 2;
const LENGTH_FILE_BYTES: u64 = 8;
const TABLE_HEADER_BYTES: u64 = 40;
const LARGEST_TABLE: u64 = 1_000_000;
const TABLE_ENTRIES_AT: usize = 4;
const TABLE_ENTRY_BYTES_AT: usize = 8;
const TABLE_STARTS_AT: usize = 12;
const TABLE_DECODED_LENGTH_AT: usize = 16;
const TABLE_FRAME_BYTES_AT: usize = 32;
const FIRST_FRAME_THE_REFERENCE_MISPLACES: u64 = 65_536;
const NOTHING_IS_WITHIN_IT: u64 = 0;
pub const FRAME: u64 = 32_768;

#[derive(Default)]
pub struct SystemFiles {
    content: Option<Place>,
    control_data: Option<Place>,
    length: Option<Place>,
    reset_table: Option<Place>,
    listed_twice: bool,
}

impl SystemFiles {
    pub fn note(&mut self, name: &[u8], place: Place) {
        let slot = match name {
            CONTENT => &mut self.content,
            CONTROL_DATA => &mut self.control_data,
            LENGTH_OF_THE_SECTION => &mut self.length,
            RESET_TABLE => &mut self.reset_table,
            _ => return,
        };
        self.listed_twice |= slot.replace(place).is_some_and(|earlier| earlier != place);
    }

    pub fn is_the_content(&self, place: Place) -> bool {
        self.content == Some(place)
    }

    pub const fn listed_twice(&self) -> bool {
        self.listed_twice
    }
}

pub struct Section {
    pub window: LzxWindow,
    pub interval_frames: NonZeroU64,
    content_at: Option<i64>,
    table: Option<ResetTable>,
    length: Option<u64>,
    a_failure_loses_the_member: bool,
    first_failure_is_forgiven: bool,
    pub content: Place,
}

struct ResetTable {
    at: u64,
    length: u64,
    entries: u32,
    entry_bytes: u32,
    starts_at: u32,
    decoded_length: i64,
}

enum TableFound {
    Usable(ResetTable),
    Unusable,
    Failed,
}

pub enum StartsAt {
    Entry {
        position: u64,
        length: u64,
        compressed_at: Option<u64>,
    },
    TheBeginning {
        length: u64,
        compressed_at: Option<u64>,
        member_lost: bool,
    },
    Nowhere,
}

impl Section {
    pub fn of(
        file: &Object<'_>,
        header: &Header,
        system: &SystemFiles,
    ) -> Result<Option<Self>, InputError> {
        let Some((content, _)) = place_of(file, header, system.content, CONTENT)? else {
            return Ok(None);
        };
        let Some((control, _)) = place_of(file, header, system.control_data, CONTROL_DATA)? else {
            return Ok(None);
        };
        if control.length != CONTROL_DATA_BYTES {
            return Ok(None);
        }
        let Some(control) = stored(file, header, control)? else {
            return Ok(None);
        };
        let Some((window, interval_frames)) = window_and_interval(&control) else {
            return Ok(None);
        };
        let table = reset_table(file, header, system)?;
        let (length, first_failure_is_forgiven) = section_length(file, header, system)?;
        Ok(Some(Self {
            window,
            interval_frames,
            content_at: i64::try_from(content.offset)
                .ok()
                .and_then(|offset| header.content_at.checked_add(offset)),
            a_failure_loses_the_member: matches!(table, TableFound::Failed),
            first_failure_is_forgiven,
            table: match table {
                TableFound::Usable(table) => Some(table),
                TableFound::Unusable | TableFound::Failed => None,
            },
            length,
            content,
        }))
    }

    pub fn is_declared(
        file: &Object<'_>,
        header: &Header,
        system: &SystemFiles,
    ) -> Result<bool, InputError> {
        let content = place_of(file, header, system.content, CONTENT)?;
        if content.is_some_and(|(content, _)| content.length > 0) {
            return Ok(true);
        }
        let (length, _) = section_length(file, header, system)?;
        Ok(length.is_some()
            || matches!(
                reset_table(file, header, system)?,
                TableFound::Usable(table) if table.decoded_length > 0
            ))
    }

    pub const fn interval_bytes(&self) -> u64 {
        self.interval_frames.get().saturating_mul(FRAME)
    }

    pub const fn has_a_table(&self) -> bool {
        self.table.is_some()
    }

    pub fn intervals_listed(&self) -> u64 {
        self.table.as_ref().map_or(0, |table| {
            let present = table
                .length
                .saturating_sub(u64::from(table.starts_at))
                .checked_div(u64::from(table.entry_bytes))
                .unwrap_or(0);
            u64::from(table.entries)
                .min(present)
                .div_ceil(self.interval_frames.get())
        })
    }

    pub fn declared_length(&self) -> u64 {
        let by_the_table = self
            .table
            .as_ref()
            .map_or(0, |table| u64::try_from(table.decoded_length).unwrap_or(0));
        self.length.unwrap_or(0).max(by_the_table)
    }

    pub fn compressed_at(
        &self,
        file: &Object<'_>,
        interval: u64,
    ) -> Result<Option<u64>, InputError> {
        let entry = interval.saturating_mul(self.interval_frames.get());
        Ok(self
            .entry(file, entry)?
            .and_then(|onward| self.seekable(file, onward)))
    }

    pub fn starts_at(&mut self, file: &Object<'_>, offset: u64) -> Result<StartsAt, InputError> {
        let interval = offset.checked_div(self.interval_bytes()).unwrap_or(0);
        let entry = u64::from(low_half(
            u64::from(low_half(interval)).saturating_mul(self.interval_frames.get()),
        ));
        if let Some(onward) = self.entry(file, entry)?
            && let Some(table) = &self.table
        {
            if entry >= FIRST_FRAME_THE_REFERENCE_MISPLACES
                || !entry.is_multiple_of(self.interval_frames.get())
            {
                return Ok(StartsAt::Nowhere);
            }
            let position = entry.saturating_mul(FRAME);
            let interval_bytes = i64::try_from(self.interval_bytes()).unwrap_or(i64::MAX);
            let length = table
                .decoded_length
                .wrapping_add(interval_bytes.saturating_sub(1))
                & interval_bytes.wrapping_neg();
            let wraps_past_the_least_number = i64::try_from(position)
                .ok()
                .and_then(|position| length.checked_sub(position))
                .is_none();
            let length = if wraps_past_the_least_number {
                NOTHING_IS_WITHIN_IT
            } else {
                match u64::try_from(length) {
                    Ok(length) if length >= position => length,
                    _ => return Ok(StartsAt::Nowhere),
                }
            };
            return Ok(StartsAt::Entry {
                position,
                length,
                compressed_at: self.seekable(file, onward),
            });
        }
        let forgiven = std::mem::take(&mut self.first_failure_is_forgiven);
        Ok(self
            .length
            .map_or(StartsAt::Nowhere, |length| StartsAt::TheBeginning {
                length,
                compressed_at: self.seekable(file, 0),
                member_lost: self.a_failure_loses_the_member && !forgiven,
            }))
    }

    pub fn beginning(&self, file: &Object<'_>) -> Option<(u64, u64)> {
        Some((self.seekable(file, 0)?, self.length?))
    }

    fn seekable(&self, file: &Object<'_>, onward: i64) -> Option<u64> {
        let at = self.content_at?.checked_add(onward)?;
        u64::try_from(at).ok().filter(|at| *at <= file.length())
    }

    fn entry(&self, file: &Object<'_>, entry: u64) -> Result<Option<i64>, InputError> {
        let Some(table) = &self.table else {
            return Ok(None);
        };
        let Some(entry) = u32::try_from(entry)
            .ok()
            .filter(|entry| *entry < table.entries)
        else {
            return Ok(None);
        };
        let onward = u64::from(
            table
                .starts_at
                .wrapping_add(entry.wrapping_mul(table.entry_bytes)),
        );
        let entry_bytes = u64::from(table.entry_bytes);
        if onward.saturating_add(entry_bytes) > table.length {
            return Ok(None);
        }
        let mut field = [0; 8];
        let wanted = usize::try_from(entry_bytes)
            .ok()
            .and_then(|length| field.get_mut(..length));
        let Some(wanted) = wanted else {
            return Ok(None);
        };
        file.read_at(table.at.saturating_add(onward), wanted)?;
        Ok(Some(i64::from_le_bytes(field)))
    }
}

fn place_of(
    file: &Object<'_>,
    header: &Header,
    listed: Option<Place>,
    name: &[u8],
) -> Result<Option<(Place, FoundIn)>, InputError> {
    if let Some(place) = listed {
        return Ok(Some((place, FoundIn::TheListing)));
    }
    Ok(match searched(file, header, name)? {
        Search::Found(place) => Some((place, FoundIn::TheIndex)),
        Search::NotFound | Search::Failed => None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FoundIn {
    TheListing,
    TheIndex,
}

fn stored(file: &Object<'_>, header: &Header, place: Place) -> Result<Option<Vec<u8>>, InputError> {
    match header.in_the_stored_section(place.offset) {
        Some(at) if place.section == 0 => read_within(file, at, place.length),
        _ => Ok(None),
    }
}

fn window_and_interval(control: &[u8]) -> Option<(LzxWindow, NonZeroU64)> {
    let fields = Fields::of(control);
    if control.get(CONTROL_SIGNATURE_AT..CONTROL_VERSION_AT) != Some(CONTROL_SIGNATURE) {
        return None;
    }
    let unit = match fields.u32_at(CONTROL_VERSION_AT) {
        IN_BYTES => 1,
        IN_FRAMES => u32::try_from(LZX_FRAME_BYTES).ok()?,
        _ => return None,
    };
    let interval = i32::from_le_bytes(
        fields
            .u32_at(RESET_INTERVAL_AT)
            .wrapping_mul(unit)
            .to_le_bytes(),
    );
    let window = fields.u32_at(WINDOW_AT).wrapping_mul(unit);
    if !window.is_power_of_two() {
        return None;
    }
    let window = LzxWindow::of(u16::try_from(window.trailing_zeros()).ok()?)?;
    let interval = u64::try_from(interval).ok()?;
    if !interval.is_multiple_of(FRAME) {
        return None;
    }
    let frames = NonZeroU64::new(interval.checked_div(FRAME)?)?;
    Some((window, frames))
}

fn reset_table(
    file: &Object<'_>,
    header: &Header,
    system: &SystemFiles,
) -> Result<TableFound, InputError> {
    let place = match system.reset_table {
        Some(place) => place,
        None => match searched(file, header, RESET_TABLE)? {
            Search::Found(place) => place,
            Search::NotFound => return Ok(TableFound::Unusable),
            Search::Failed => return Ok(TableFound::Failed),
        },
    };
    if !(TABLE_HEADER_BYTES..=LARGEST_TABLE).contains(&place.length) {
        return Ok(TableFound::Unusable);
    }
    let at = header
        .in_the_stored_section(place.offset)
        .filter(|at| place.section == 0 && at.saturating_add(place.length) <= file.length());
    let Some(at) = at else {
        return Ok(TableFound::Failed);
    };
    let Some(bytes) = read_within(file, at, TABLE_HEADER_BYTES)? else {
        return Ok(TableFound::Failed);
    };
    let fields = Fields::of(&bytes);
    let entry_bytes = fields.u32_at(TABLE_ENTRY_BYTES_AT);
    if u64::from(fields.u32_at(TABLE_FRAME_BYTES_AT)) != FRAME || ![4, 8].contains(&entry_bytes) {
        return Ok(TableFound::Unusable);
    }
    Ok(TableFound::Usable(ResetTable {
        at,
        length: place.length,
        entries: fields.u32_at(TABLE_ENTRIES_AT),
        entry_bytes,
        starts_at: fields.u32_at(TABLE_STARTS_AT),
        decoded_length: signed_at(&bytes, TABLE_DECODED_LENGTH_AT),
    }))
}

fn section_length(
    file: &Object<'_>,
    header: &Header,
    system: &SystemFiles,
) -> Result<(Option<u64>, bool), InputError> {
    let Some((place, found_in)) = place_of(file, header, system.length, LENGTH_OF_THE_SECTION)?
    else {
        return Ok((None, false));
    };
    let bytes = if place.length == LENGTH_FILE_BYTES {
        stored(file, header, place)?
    } else {
        None
    };
    let length = bytes
        .and_then(|bytes| u64::try_from(signed_at(&bytes, 0)).ok())
        .filter(|length| *length > 0);
    Ok((length, found_in == FoundIn::TheIndex))
}
