use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::formats::FORMATS;
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

pub type EndsOfAnObject = fn(&Object<'_>, &BoundedMemory) -> Result<Vec<u64>, InputError>;
pub type EndsOfARow = fn(&Object<'_>, &BoundedMemory) -> Result<Option<EndsInARow>, InputError>;

#[derive(Clone, Copy)]
pub enum WhereItEnds {
    WhereItsStructureEnds(EndsOfAnObject),
    WhereItsStructureEndsAndTellsItsStart {
        of_a_whole_object: EndsOfAnObject,
        of_a_row: EndsOfARow,
    },
    ItsModuleReadsOrNamesWhatFollows,
    NotTold {
        because: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndOfOneInARow {
    pub starts_at: Option<u64>,
    pub structure_ends_at: u64,
    pub ends_at: u64,
}

impl EndOfOneInARow {
    #[must_use]
    pub fn places(&self) -> [u64; 2] {
        [self.structure_ends_at, self.ends_at]
    }
}

pub struct EndsInARow {
    by_place: ChargedList<EndOfOneInARow>,
    by_start: ChargedList<EndOfOneInARow>,
}

impl EndsInARow {
    #[must_use]
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            by_place: ChargedList::within(memory),
            by_start: ChargedList::within(memory),
        }
    }

    #[must_use]
    pub fn pushed(&mut self, end: EndOfOneInARow) -> bool {
        self.by_place.pushed(end) && (end.starts_at.is_none() || self.by_start.pushed(end))
    }

    #[must_use]
    pub fn in_order(mut self) -> Self {
        self.by_place.sort_by_key(|end| end.structure_ends_at);
        self.by_start.sort_by_key(|end| end.starts_at);
        self
    }

    #[must_use]
    pub fn told_at(&self, place: usize) -> Option<EndOfOneInARow> {
        self.by_place.as_slice().get(place).copied()
    }

    #[must_use]
    pub fn one_leads_back_to(&self, start: u64) -> bool {
        self.leading_back_to(start).next().is_some()
    }

    pub fn of_the_one_starting_at(&self, start: u64) -> impl Iterator<Item = u64> {
        let by_place = self.by_place.as_slice();
        let first_behind = by_place.partition_point(|end| end.structure_ends_at <= start);
        let the_next = by_place
            .get(first_behind)
            .filter(|_| !self.one_leads_back_to(start));
        self.leading_back_to(start)
            .chain(the_next)
            .flat_map(EndOfOneInARow::places)
    }

    fn leading_back_to(&self, start: u64) -> impl Iterator<Item = &EndOfOneInARow> {
        let by_start = self.by_start.as_slice();
        let told_from = by_start.partition_point(|end| end.starts_at < Some(start));
        by_start
            .get(told_from..)
            .unwrap_or_default()
            .iter()
            .take_while(move |end| end.starts_at == Some(start))
    }
}

#[must_use]
pub fn ends_told_by_the_format_of(kind: ObjectKind) -> Option<EndsOfAnObject> {
    where_one_of(kind).find_map(|ends| match ends {
        WhereItEnds::WhereItsStructureEnds(ends_of)
        | WhereItEnds::WhereItsStructureEndsAndTellsItsStart {
            of_a_whole_object: ends_of,
            ..
        } => Some(ends_of),
        WhereItEnds::ItsModuleReadsOrNamesWhatFollows | WhereItEnds::NotTold { .. } => None,
    })
}

#[must_use]
pub fn ends_in_a_row_told_by_the_format_of(kind: ObjectKind) -> Option<EndsOfARow> {
    where_one_of(kind).find_map(|ends| match ends {
        WhereItEnds::WhereItsStructureEndsAndTellsItsStart { of_a_row, .. } => Some(of_a_row),
        WhereItEnds::WhereItsStructureEnds(_)
        | WhereItEnds::ItsModuleReadsOrNamesWhatFollows
        | WhereItEnds::NotTold { .. } => None,
    })
}

fn where_one_of(kind: ObjectKind) -> impl Iterator<Item = WhereItEnds> {
    FORMATS
        .iter()
        .filter(move |format| format.kinds.contains(&kind))
        .map(|format| format.ends)
}
