use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AfterTheWindow, WhereItLies};
use crate::install_shield::cabinet_tables::{
    COMMON_HEADER_BYTES, Generation, ListedFile, common_header, long_at,
};
use crate::install_shield::gaps::what_follows;
use crate::install_shield::kept_cabinets::KeptCabinets;
use crate::install_shield::read_ahead::ReadAhead;
use crate::little_endian::{Fields, read_within};
use crate::module::ObjectWindow;
use crate::object::Object;

pub const FIRST_VOLUME: u32 = 1;
const OLD_VOLUME_HEADER_BYTES: u64 = 40;
const VOLUME_HEADER_BYTES: u64 = 64;
const USUAL_END_OF_THE_HEADERS: u64 = 512;
const NO_PLACE: u64 = 0x7fff_ffff;
const UNSCRAMBLED_FOR_A_UNIT: u64 = 4;
const UNITS_FOR_A_VOLUME: u64 = 16;
const READ_FOR_A_UNIT: u64 = 32;
const COMPARED_AT_ONCE: u64 = 8192;
const LOOKED_AT_FOR_A_UNIT: u64 = 8;
const COMPARED_FOR_A_UNIT: u64 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Segment {
    at: u64,
    compressed: u64,
    expanded: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Volume {
    number: u32,
    window: ObjectWindow,
    generation: Generation,
    tables: ObjectWindow,
    tables_stated: ObjectWindow,
    data_at: u64,
    first_index: u32,
    last_index: u32,
    first: Segment,
    last: Segment,
    is_of_a_version_in_use: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TablesRead {
    cabinet: ObjectWindow,
    tables: ObjectWindow,
    pub run_past_the_cabinet: bool,
    first_data_at: Option<u64>,
    read_up_to: u64,
}

impl TablesRead {
    pub const fn were_read_up_to(&mut self, in_the_cabinet: u64) {
        self.read_up_to = in_the_cabinet;
    }

    pub fn list_data_at(&mut self, at: u64) {
        let lies_behind_them = at > self.tables.offset && at < self.cabinet.end();
        if lies_behind_them && self.first_data_at.is_none_or(|first| at < first) {
            self.first_data_at = Some(at);
        }
    }
}

pub struct WhereDataMayLie {
    pub behind_the_header: ObjectWindow,
    pub beside_the_tables: [ObjectWindow; 2],
}

impl Volume {
    pub fn read_from(
        object: &Object<'_>,
        number: u32,
        window: ObjectWindow,
    ) -> Result<Option<Self>, InputError> {
        object.work().charge_within_the_budget(UNITS_FOR_A_VOLUME)?;
        let start = COMMON_HEADER_BYTES.saturating_add(VOLUME_HEADER_BYTES);
        let Some(bytes) = read_within(object, window.offset, start.min(window.length))? else {
            return Ok(None);
        };
        let Some(header) = common_header(&bytes) else {
            return Ok(None);
        };
        let needed = volume_header_bytes(header.generation);
        if window.length < COMMON_HEADER_BYTES.saturating_add(needed) {
            return Ok(None);
        }
        let fields = Fields::of(bytes.get(20..).unwrap_or_default());
        let short = |at: usize| u64::from(fields.u32_at(at));
        let long = |at: usize| long_at(&fields, at);
        let tables = ObjectWindow {
            offset: header.tables.unwrap_or(USUAL_END_OF_THE_HEADERS),
            length: header.length_of_all_its_tables(object, window)?,
        };
        let tables_stated = ObjectWindow {
            offset: tables.offset,
            length: header.tables_length.min(tables.length),
        };
        let segment = |at, expanded, compressed| Segment {
            at,
            compressed,
            expanded,
        };
        Ok(Some(match header.generation {
            Generation::PointedAt => Self {
                number,
                window,
                generation: header.generation,
                tables,
                tables_stated,
                data_at: short(0),
                first_index: fields.u32_at(8),
                last_index: fields.u32_at(12),
                first: segment(short(16), short(20), short(24)),
                last: segment(short(28), short(32), short(36)),
                is_of_a_version_in_use: header.is_of_a_version_in_use,
            },
            Generation::InRecords => Self {
                number,
                window,
                generation: header.generation,
                tables,
                tables_stated,
                data_at: long(0),
                first_index: fields.u32_at(8),
                last_index: fields.u32_at(12),
                first: segment(long(16), long(24), long(32)),
                last: segment(long(40), long(48), long(56)),
                is_of_a_version_in_use: header.is_of_a_version_in_use,
            },
        }))
    }

    pub const fn states_no_tables(&self) -> bool {
        self.tables.length == 0
    }

    pub fn is_headed_as_written(&self) -> bool {
        self.is_of_a_version_in_use
            && self.tables.offset >= self.header_ends_at()
            && self.data_at >= self.header_ends_at()
            && self.data_at <= self.window.length
            && self.first_index <= self.last_index.saturating_add(1)
    }

    pub fn where_its_tables_end(&self) -> u64 {
        self.tables_stated.end()
    }

    pub fn where_its_piece_ends(&self, file: &ListedFile) -> u64 {
        let piece = self.piece_of(file);
        piece.at.saturating_add(piece.length_stated)
    }

    pub fn data_of_whole_files(&self) -> ObjectWindow {
        let starts_at = if has_a_place(self.first) {
            self.first.at.saturating_add(self.first.compressed)
        } else {
            self.data_at
        };
        let ends_at = if has_a_place(self.last) {
            self.last.at
        } else {
            self.window.length
        }
        .min(self.window.length);
        let starts_at = starts_at.min(ends_at);
        ObjectWindow {
            offset: self.window.offset.saturating_add(starts_at),
            length: ends_at.saturating_sub(starts_at),
        }
    }

    const fn header_ends_at(&self) -> u64 {
        COMMON_HEADER_BYTES.saturating_add(volume_header_bytes(self.generation))
    }

    const fn placed(&self, starts_at: u64, ends_at: u64) -> ObjectWindow {
        what_follows(
            self.window.offset.saturating_add(starts_at),
            self.window.offset.saturating_add(ends_at),
        )
    }

    fn holds_a_copy_of(
        &self,
        tables: ObjectWindow,
        object: &Object<'_>,
    ) -> Result<bool, InputError> {
        if self.tables.length != tables.length || self.tables.end() > self.window.length {
            return Ok(false);
        }
        let mut own = ReadAhead::of(object.clone(), COMPARED_AT_ONCE);
        let mut read = ReadAhead::of(object.clone(), COMPARED_AT_ONCE);
        let own_at = self.window.offset.saturating_add(self.tables.offset);
        let mut compared = 0;
        while compared < tables.length {
            let length = COMPARED_AT_ONCE.min(tables.length.saturating_sub(compared));
            own.charge(length.div_ceil(COMPARED_FOR_A_UNIT))?;
            let of_its_own = own.exactly(own_at.saturating_add(compared), length)?;
            let of_the_read = read.exactly(tables.offset.saturating_add(compared), length)?;
            if of_its_own.is_none() || of_its_own != of_the_read {
                return Ok(false);
            }
            compared = compared.saturating_add(length);
        }
        Ok(true)
    }

    fn tables_known_to_be_there(
        &self,
        read: Option<&TablesRead>,
        object: &Object<'_>,
    ) -> Result<ObjectWindow, InputError> {
        let none = what_follows(USUAL_END_OF_THE_HEADERS, USUAL_END_OF_THE_HEADERS);
        let Some(read) = read.filter(|_| self.tables.length > 0) else {
            return Ok(none);
        };
        if self.window != read.cabinet {
            return Ok(if self.holds_a_copy_of(read.tables, object)? {
                self.tables
            } else {
                none
            });
        }
        let ends_at = [
            Some(self.data_at),
            read.first_data_at
                .map(|at| at.saturating_sub(self.window.offset)),
        ]
        .into_iter()
        .flatten()
        .filter(|at| *at > self.tables.offset)
        .fold(self.tables.end(), u64::min);
        Ok(what_follows(self.tables.offset, ends_at))
    }

    pub fn tables_as_read(&self) -> TablesRead {
        TablesRead {
            cabinet: self.window,
            tables: self.placed(
                self.tables.offset,
                self.tables.end().min(self.window.length),
            ),
            run_past_the_cabinet: self.tables_stated.end() > self.window.length,
            first_data_at: None,
            read_up_to: self.tables.end(),
        }
    }

    pub fn where_a_file_may_hide_behind_its_tables(
        &self,
        object: &Object<'_>,
        read: &TablesRead,
        accounts: Option<&Accounts>,
    ) -> Result<Vec<ObjectWindow>, InputError> {
        if self.window != read.cabinet || self.tables.length == 0 {
            return Ok(Vec::new());
        }
        let behind_what_was_read =
            self.placed(read.read_up_to.min(self.window.length), self.window.length);
        let padding_ends_at =
            where_zeros_end(object, behind_what_was_read)?.saturating_sub(self.window.offset);
        let mut places = [
            read.read_up_to,
            padding_ends_at.saturating_sub(1).max(read.read_up_to),
            padding_ends_at,
            self.tables_stated.end(),
            self.tables.end(),
            self.data_at,
        ];
        places.sort_unstable();
        let mut windows: Vec<ObjectWindow> = Vec::with_capacity(places.len());
        for place in places {
            let behind_it = self.placed(place.min(self.window.length), self.window.length);
            let lies_behind_the_tables = place > self.tables.offset;
            if !lies_behind_the_tables
                || windows
                    .last()
                    .is_some_and(|last| last.offset == behind_it.offset)
            {
                continue;
            }
            let mut unread = behind_it;
            if let Some(accounts) = accounts {
                unread.length = 0;
                accounts.each_gap_in(behind_it, &mut |gap| {
                    if gap.offset == behind_it.offset {
                        unread = gap;
                    }
                    AfterTheWindow::Stop
                })?;
            }
            if unread.length > 0 {
                windows.push(unread);
            }
        }
        Ok(windows)
    }

    pub fn where_data_may_lie(
        &self,
        read: Option<&TablesRead>,
        object: &Object<'_>,
        accounts: Option<&Accounts>,
    ) -> Result<WhereDataMayLie, InputError> {
        let tables = self.tables_known_to_be_there(read, object)?;
        let length = self.window.length;
        let headers_end_at = USUAL_END_OF_THE_HEADERS.min(tables.offset).min(length);
        let header_ends_at = self.header_ends_at().min(headers_end_at);
        let mut left_behind_the_header = self.placed(header_ends_at, header_ends_at);
        if let Some(accounts) = accounts {
            let behind_the_header = self.placed(header_ends_at, headers_end_at);
            accounts.each_gap_in(behind_the_header, &mut |gap| {
                if gap.offset == behind_the_header.offset {
                    left_behind_the_header = gap;
                }
                AfterTheWindow::Stop
            })?;
        }
        let stated = [self.first, self.last]
            .into_iter()
            .filter(|segment| has_a_place(*segment))
            .map(|segment| segment.at)
            .fold(self.data_at, u64::min)
            .max(header_ends_at);
        let data_from = left_behind_the_header
            .end()
            .min(self.window.offset.saturating_add(stated));
        let end = self.window.end();
        let tables_at = self.window.offset.saturating_add(tables.offset).min(end);
        let after_the_tables = self.window.offset.saturating_add(tables.end());
        Ok(WhereDataMayLie {
            behind_the_header: what_follows(left_behind_the_header.offset, data_from),
            beside_the_tables: [
                what_follows(data_from, tables_at),
                what_follows(after_the_tables.max(data_from).min(end), end),
            ],
        })
    }

    fn cuts(&self, file: &ListedFile) -> bool {
        let cut_at = |segment: Segment| {
            let length = if file.is_compressed {
                segment.compressed
            } else {
                segment.expanded
            };
            has_a_place(segment) && length != file.length_in_the_cabinet()
        };
        match self.generation {
            Generation::InRecords => file.is_split,
            Generation::PointedAt => {
                file.is_split
                    || (file.index == self.last_index && cut_at(self.last))
                    || (file.index > 0 && file.index == self.first_index && cut_at(self.first))
            }
        }
    }

    fn piece_of(&self, file: &ListedFile) -> Piece {
        let is_cut = self.cuts(file);
        let segment = if is_cut && file.index == self.last_index && has_a_place(self.last) {
            Some(self.last)
        } else if is_cut && file.index == self.first_index {
            Some(self.first)
        } else {
            None
        };
        let (at, length) = segment.map_or((file.data_at, file.length_in_the_cabinet()), |piece| {
            let length = if file.is_compressed {
                piece.compressed
            } else {
                piece.expanded
            };
            (piece.at, length)
        });
        Piece {
            place: if at < self.window.length {
                PieceLies::InTheCabinet
            } else if at == self.window.length && self.data_at == at {
                PieceLies::BesideACabinetWithoutData
            } else {
                PieceLies::PastItsEnd
            },
            is_cut,
            at,
            length_stated: length,
            window: ObjectWindow {
                offset: self
                    .window
                    .offset
                    .saturating_add(at.min(self.window.length)),
                length: length.min(self.window.length.saturating_sub(at)),
            },
        }
    }
}

fn where_zeros_end(object: &Object<'_>, window: ObjectWindow) -> Result<u64, InputError> {
    let mut ahead = ReadAhead::of(object.clone(), COMPARED_AT_ONCE);
    let mut at = window.offset;
    while at < window.end() {
        ahead.refill(at)?;
        let held = ahead.as_much_as_is_held(at);
        ahead.charge(COMPARED_AT_ONCE.div_ceil(LOOKED_AT_FOR_A_UNIT))?;
        if let Some(zeros) = held.iter().position(|byte| *byte != 0) {
            let zeros = u64::try_from(zeros).unwrap_or(u64::MAX);
            return Ok(at.saturating_add(zeros).min(window.end()));
        }
        at = at.saturating_add(COMPARED_AT_ONCE);
    }
    Ok(window.end())
}

const fn volume_header_bytes(generation: Generation) -> u64 {
    match generation {
        Generation::PointedAt => OLD_VOLUME_HEADER_BYTES,
        Generation::InRecords => VOLUME_HEADER_BYTES,
    }
}

const fn has_a_place(segment: Segment) -> bool {
    segment.at != 0 && segment.at != NO_PLACE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PieceLies {
    InTheCabinet,
    BesideACabinetWithoutData,
    PastItsEnd,
}

struct Piece {
    place: PieceLies,
    is_cut: bool,
    at: u64,
    length_stated: u64,
    window: ObjectWindow,
}

pub enum FileStart<'o> {
    Here(Box<FileData<'o>>),
    BesideTheCabinets,
    InAMissingVolume,
}

pub struct Volumes<'o> {
    object: Object<'o>,
    read_last: Option<Volume>,
    first_not_passed: u32,
}

impl<'o> Volumes<'o> {
    pub const fn of(object: Object<'o>) -> Self {
        Self {
            object,
            read_last: None,
            first_not_passed: FIRST_VOLUME,
        }
    }

    fn numbered(
        &mut self,
        number: u32,
        cabinets: &KeptCabinets,
    ) -> Result<Option<Volume>, InputError> {
        if self.read_last.is_none_or(|volume| volume.number != number) {
            self.read_last = match cabinets.first_of_the_number(number) {
                Some(window) => Volume::read_from(&self.object, number, window)?,
                None => None,
            };
        }
        Ok(self.read_last)
    }

    fn where_it_starts(
        &mut self,
        file: &ListedFile,
        cabinets: &KeptCabinets,
    ) -> Result<Option<Volume>, InputError> {
        if let Some(number) = file.volume {
            return self.numbered(number, cabinets);
        }
        loop {
            let volume = self.numbered(self.first_not_passed, cabinets)?;
            if volume.is_none_or(|volume| file.index <= volume.last_index) {
                return Ok(volume);
            }
            self.first_not_passed = self.first_not_passed.saturating_add(1);
        }
    }

    pub fn data_of(
        &mut self,
        file: ListedFile,
        cabinets: &mut KeptCabinets,
        accounts: Option<&Accounts>,
    ) -> Result<FileStart<'o>, InputError> {
        let Some(volume) = self.where_it_starts(&file, cabinets)? else {
            return Ok(FileStart::InAMissingVolume);
        };
        let piece = volume.piece_of(&file);
        match piece.place {
            PieceLies::InTheCabinet => {}
            PieceLies::BesideACabinetWithoutData => {
                cabinets.files_were_read_from(volume.number);
                return Ok(FileStart::BesideTheCabinets);
            }
            PieceLies::PastItsEnd => return Ok(FileStart::InAMissingVolume),
        }
        cabinets.files_were_read_from(volume.number);
        let start = Position {
            volume: volume.number,
            is_cut: piece.is_cut,
            window: piece.window,
            left: file.length_in_the_cabinet(),
            read: 0,
        };
        Ok(FileStart::Here(Box::new(FileData {
            object: self.object.clone(),
            file,
            start,
            now: start,
            lies: WhereItLies::noted_in(accounts),
            a_volume_is_missing: false,
        })))
    }
}

#[derive(Debug, Clone, Copy)]
struct Position {
    volume: u32,
    is_cut: bool,
    window: ObjectWindow,
    left: u64,
    read: u64,
}

pub struct FileData<'o> {
    object: Object<'o>,
    pub file: ListedFile,
    start: Position,
    now: Position,
    lies: WhereItLies,
    pub a_volume_is_missing: bool,
}

impl<'o> FileData<'o> {
    pub fn lying_in(object: Object<'o>, window: ObjectWindow, accounts: Option<&Accounts>) -> Self {
        let start = Position {
            volume: 0,
            is_cut: false,
            window,
            left: window.length,
            read: 0,
        };
        Self {
            object,
            file: ListedFile::of_unlisted_data(window.length),
            start,
            now: start,
            lies: WhereItLies::noted_in(accounts),
            a_volume_is_missing: false,
        }
    }

    pub fn read_again_from_the_start(&mut self, accounts: Option<&Accounts>) {
        self.now = self.start;
        self.lies = WhereItLies::noted_in(accounts);
        self.a_volume_is_missing = false;
    }

    pub fn as_one_window(&self) -> Option<ObjectWindow> {
        let lies_in_one_piece = !self.start.is_cut || self.start.window.length == self.start.left;
        (lies_in_one_piece && !self.file.is_compressed && !self.file.is_scrambled)
            .then_some(self.start.window)
    }

    pub const fn starts_at(&self) -> u64 {
        self.start.window.offset
    }

    pub const fn left(&self) -> u64 {
        self.now.left
    }

    pub const fn read_so_far(&self) -> u64 {
        self.now.read
    }

    pub fn into_where_the_first_bytes_lie(self, count: u64) -> WhereItLies {
        self.lies.up_to(count)
    }

    pub fn read(
        &mut self,
        most: usize,
        into: &mut Vec<u8>,
        volumes: &mut Volumes<'_>,
        cabinets: &mut KeptCabinets,
    ) -> Result<(), InputError> {
        into.clear();
        while into.len() < most && self.now.left > 0 {
            if self.now.window.length == 0 && !self.goes_on_in_the_next(volumes, cabinets)? {
                break;
            }
            let wanted = u64::try_from(most.saturating_sub(into.len())).unwrap_or(u64::MAX);
            let length = wanted.min(self.now.left).min(self.now.window.length);
            self.object
                .work()
                .charge_within_the_budget(length.div_ceil(READ_FOR_A_UNIT))?;
            let from = into.len();
            into.resize(from.saturating_add(usize::try_from(length).unwrap_or(0)), 0);
            let fresh = into.get_mut(from..).unwrap_or_default();
            self.object.read_at(self.now.window.offset, fresh)?;
            if self.file.is_scrambled {
                self.object
                    .work()
                    .charge_within_the_budget(length.div_ceil(UNSCRAMBLED_FOR_A_UNIT))?;
                unscramble(fresh, self.now.read);
            }
            self.lies.read_on_from(ObjectWindow {
                offset: self.now.window.offset,
                length,
            });
            self.now.window.offset = self.now.window.offset.saturating_add(length);
            self.now.window.length = self.now.window.length.saturating_sub(length);
            self.now.left = self.now.left.saturating_sub(length);
            self.now.read = self.now.read.saturating_add(length);
        }
        Ok(())
    }

    fn goes_on_in_the_next(
        &mut self,
        volumes: &mut Volumes<'_>,
        cabinets: &mut KeptCabinets,
    ) -> Result<bool, InputError> {
        if !self.now.is_cut {
            return Ok(false);
        }
        let number = self.now.volume.saturating_add(1);
        let Some(volume) = volumes.numbered(number, cabinets)? else {
            self.a_volume_is_missing = true;
            return Ok(false);
        };
        cabinets.files_were_read_from(number);
        let piece = volume.piece_of(&self.file);
        self.now.volume = number;
        self.now.is_cut = piece.is_cut;
        self.now.window = piece.window;
        Ok(piece.window.length > 0)
    }
}

fn unscramble(bytes: &mut [u8], read_before: u64) {
    let mut turn = u8::try_from(read_before % 0x47).unwrap_or(0);
    for byte in bytes {
        *byte = (*byte ^ 0xd5).rotate_right(2).wrapping_sub(turn);
        turn = if turn == 0x46 {
            0
        } else {
            turn.saturating_add(1)
        };
    }
}
