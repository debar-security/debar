use crate::pdf::filters::EndOfTheData;
use crate::pdf::syntax::{EndsWhere, StreamRead, Unsettled};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Undone {
    EveryFilter,
    NotEveryFilter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    pub filters: Undone,
    pub ends: EndOfTheData,
}

#[derive(Debug)]
#[must_use]
pub struct DoubtfulReading<B> {
    bytes: B,
    doubt: Option<Unsettled>,
}

impl<B> DoubtfulReading<B> {
    pub const fn of(bytes: B) -> Self {
        Self {
            bytes,
            doubt: Some(Unsettled::Damaged),
        }
    }

    pub fn settled_by(self, read: &StreamRead, decoded: Decoded) -> Self {
        let every_object_was_read = read.dictionary.unsettled.is_none();
        let every_filter_was_undone = decoded.filters == Undone::EveryFilter;
        let its_end_is_confirmed = matches!(
            (decoded.ends, read.ends_where),
            (
                EndOfTheData::Marked | EndOfTheData::WhereTheInputEnds,
                EndsWhere::ItsLengthSays
                    | EndsWhere::NoLengthReachesPastItsEnd
                    | EndsWhere::AShorterLengthSays,
            ) | (EndOfTheData::Marked, EndsWhere::ItsEndIsFound)
        );
        let is_certain = every_object_was_read && every_filter_was_undone && its_end_is_confirmed;
        Self {
            doubt: if is_certain {
                None
            } else {
                read.dictionary.unsettled.or(self.doubt)
            },
            bytes: self.bytes,
        }
    }

    pub fn taken_with_its_doubt(self) -> (B, Option<Unsettled>) {
        (self.bytes, self.doubt)
    }

    pub const fn read_with_its_doubt(&self) -> (&B, Option<Unsettled>) {
        (&self.bytes, self.doubt)
    }

    pub fn holding<C>(self, hold: impl FnOnce(B) -> Option<C>) -> Option<DoubtfulReading<C>> {
        Some(DoubtfulReading {
            bytes: hold(self.bytes)?,
            doubt: self.doubt,
        })
    }
}
