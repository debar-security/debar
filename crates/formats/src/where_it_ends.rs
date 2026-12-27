use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::formats::FORMATS;
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

pub type EndsOfAnObject = fn(&Object<'_>, &BoundedMemory) -> Result<Vec<u64>, InputError>;

pub type HoldsMoreThanText = fn(&Object<'_>) -> Result<bool, InputError>;

#[derive(Clone, Copy)]
pub enum WhereItEnds {
    WhereItsStructureEnds(EndsOfAnObject),
    WhereItsStructureEndsIfItStandsFirst(EndsOfAnObject),
    WhereItsStructureEndsWithinAText {
        ends_of: EndsOfAnObject,
        holds_more_than_text: HoldsMoreThanText,
    },
    ItsModuleReadsOrNamesWhatFollows,
    NotTold {
        because: &'static str,
    },
}

#[must_use]
pub fn ends_told_by_the_format_of(kind: ObjectKind) -> Option<EndsOfAnObject> {
    where_one_of(kind).find_map(|ends| match ends {
        WhereItEnds::WhereItsStructureEnds(ends_of)
        | WhereItEnds::WhereItsStructureEndsIfItStandsFirst(ends_of)
        | WhereItEnds::WhereItsStructureEndsWithinAText { ends_of, .. } => Some(ends_of),
        WhereItEnds::ItsModuleReadsOrNamesWhatFollows | WhereItEnds::NotTold { .. } => None,
    })
}

#[must_use]
pub fn only_text_belongs_behind_the_end_of(kind: ObjectKind) -> Option<HoldsMoreThanText> {
    where_one_of(kind).find_map(|ends| match ends {
        WhereItEnds::WhereItsStructureEndsWithinAText {
            holds_more_than_text,
            ..
        } => Some(holds_more_than_text),
        WhereItEnds::WhereItsStructureEnds(_)
        | WhereItEnds::WhereItsStructureEndsIfItStandsFirst(_)
        | WhereItEnds::ItsModuleReadsOrNamesWhatFollows
        | WhereItEnds::NotTold { .. } => None,
    })
}

#[must_use]
pub fn is_followed_behind_another(kind: ObjectKind) -> bool {
    where_one_of(kind).any(|ends| match ends {
        WhereItEnds::WhereItsStructureEnds(_)
        | WhereItEnds::WhereItsStructureEndsWithinAText { .. } => true,
        WhereItEnds::WhereItsStructureEndsIfItStandsFirst(_)
        | WhereItEnds::ItsModuleReadsOrNamesWhatFollows
        | WhereItEnds::NotTold { .. } => false,
    })
}

fn where_one_of(kind: ObjectKind) -> impl Iterator<Item = WhereItEnds> {
    FORMATS
        .iter()
        .filter(move |format| format.kinds.contains(&kind))
        .map(|format| format.ends)
}
