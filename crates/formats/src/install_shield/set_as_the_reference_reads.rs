use debar_platform::input::InputError;

use crate::install_shield::cabinet_tables::NAME_AT_IN_A_RECORD;
use crate::install_shield::kept_cabinets::KeptCabinets;
use crate::install_shield::read_ahead::ReadAhead;
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;

const HEADER_BYTES: u64 = 16;
const MAGIC: u32 = 0x2863_5349;
const VERSION_AT: usize = 4;
const TABLES_AT: usize = 0x0c;
const TABLES_BYTES: u64 = 0x48;
const DIRECTORIES_AT: usize = 0x0c;
const FILE_COUNT_AT: usize = 0x28;
const DIRECTORIES_LENGTH_AT: usize = 0x2c;
const ITEM_BYTES: u32 = 87;
const ITEMS_READ_AT_ONCE: u64 = 87 * 64;
const UNITS_FOR_AN_ITEM: u64 = 4;
const FLAGS_AT: usize = 0;
const LENGTH_AT: usize = 2;
const DATA_LENGTH_AT: usize = 10;
const DATA_AT: usize = 18;
const LINK_FLAGS_AT: usize = 84;
const CABINET_AT: usize = 85;
const ONLY_COMPRESSED: u16 = 4;
const INVALID: u16 = 8;
const SAME_AS_AN_EARLIER_FILE: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    Opened(ObjectWindow),
    WithoutItsData,
    BeyondTheEnd,
    PassedOver,
    OpenedOnlyByTheFormat,
}

pub struct Items<'o> {
    ahead: ReadAhead<'o>,
    header_at: u64,
    next_at: u32,
    left: u32,
    version: u32,
    last_name_at: u32,
}

impl<'o> Items<'o> {
    pub fn listed_in(object: Object<'o>, header: ObjectWindow) -> Result<Option<Self>, InputError> {
        let mut ahead = ReadAhead::of(object, ITEMS_READ_AT_ONCE);
        if header.length == 0 {
            return Ok(None);
        }
        let Some(start) = ahead.exactly(header.offset, HEADER_BYTES)? else {
            return Ok(None);
        };
        let fields = Fields::of(start);
        let tables_at = fields.u32_at(TABLES_AT);
        let version = fields.u32_at(VERSION_AT);
        let is_a_cabinet_header = fields.u32_at(0) == MAGIC;
        let tables = ahead.exactly(
            header.offset.saturating_add(u64::from(tables_at)),
            TABLES_BYTES,
        )?;
        let Some(tables) = tables.filter(|_| is_a_cabinet_header) else {
            return Ok(None);
        };
        let fields = Fields::of(tables);
        let next_at = tables_at
            .wrapping_add(fields.u32_at(DIRECTORIES_AT))
            .wrapping_add(fields.u32_at(DIRECTORIES_LENGTH_AT));
        let left = fields.u32_at(FILE_COUNT_AT);
        Ok(Some(Self {
            ahead,
            header_at: header.offset,
            next_at,
            left,
            version,
            last_name_at: 0,
        }))
    }

    pub const fn last_name_at(&self) -> u32 {
        self.last_name_at
    }

    pub const fn version(&self) -> u32 {
        self.version
    }

    pub fn next(&mut self, cabinets: &KeptCabinets) -> Result<Option<Item>, InputError> {
        let Some(left) = self.left.checked_sub(1) else {
            return Ok(None);
        };
        self.ahead.charge(UNITS_FOR_AN_ITEM)?;
        let at = self.header_at.saturating_add(u64::from(self.next_at));
        let Some(item) = self.ahead.exactly(at, u64::from(ITEM_BYTES))? else {
            self.pass_over_those_beyond_the_end();
            return Ok(Some(Item::BeyondTheEnd));
        };
        let name_at = Fields::of(item).u32_at(NAME_AT_IN_A_RECORD);
        let item = item_of(item, cabinets);
        self.last_name_at = self.last_name_at.max(name_at);
        self.left = left;
        self.next_at = self.next_at.wrapping_add(ITEM_BYTES);
        Ok(Some(item))
    }

    fn pass_over_those_beyond_the_end(&mut self) {
        let until_it_wraps = u32::MAX
            .saturating_sub(self.next_at)
            .checked_div(ITEM_BYTES)
            .unwrap_or(0)
            .saturating_add(1);
        let passed_over = until_it_wraps.min(self.left);
        self.left = self.left.saturating_sub(passed_over);
        self.next_at = self
            .next_at
            .wrapping_add(passed_over.wrapping_mul(ITEM_BYTES));
    }
}

fn item_of(bytes: &[u8], cabinets: &KeptCabinets) -> Item {
    let fields = Fields::of(bytes);
    let long = |at: usize| {
        let high = u64::from(fields.u32_at(at.saturating_add(4)));
        u64::from(fields.u32_at(at)) | (high << 32)
    };
    let flags = fields.u16_at(FLAGS_AT);
    let is_the_same_as_an_earlier_file =
        fields.u16_at(LINK_FLAGS_AT) & SAME_AS_AN_EARLIER_FILE != 0;
    if long(LENGTH_AT) == 0 || flags & INVALID != 0 {
        return Item::PassedOver;
    }
    if flags != ONLY_COMPRESSED {
        return Item::OpenedOnlyByTheFormat;
    }
    if is_the_same_as_an_earlier_file {
        return Item::PassedOver;
    }
    let (data_at, data_length) = (long(DATA_AT), long(DATA_LENGTH_AT));
    cabinets
        .first_of_the_number(u32::from(fields.u16_at(CABINET_AT)))
        .filter(|cabinet| {
            data_length > 0
                && data_at
                    .checked_add(data_length)
                    .is_some_and(|end| end <= cabinet.length)
        })
        .map_or(Item::WithoutItsData, |cabinet| {
            Item::Opened(ObjectWindow {
                offset: cabinet.offset.saturating_add(data_at),
                length: data_length,
            })
        })
}
