use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::formats::FORMATS;
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

pub type EndsOfAnObject = fn(&Object<'_>, &BoundedMemory) -> Result<Vec<u64>, InputError>;

#[derive(Clone, Copy)]
pub enum WhereItEnds {
    WhereItsStructureEnds(EndsOfAnObject),
    ItsModuleReadsOrNamesWhatFollows,
    NotTold { because: &'static str },
}

#[must_use]
pub fn ends_told_by_the_format_of(kind: ObjectKind) -> Option<EndsOfAnObject> {
    FORMATS
        .iter()
        .filter(|format| format.kinds.contains(&kind))
        .find_map(|format| match format.ends {
            WhereItEnds::WhereItsStructureEnds(ends_of) => Some(ends_of),
            WhereItEnds::ItsModuleReadsOrNamesWhatFollows | WhereItEnds::NotTold { .. } => None,
        })
}
