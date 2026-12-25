use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::ObjectBytes;

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::hand_on_beyond_the_reference;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};

pub type Ready<'o> = VecDeque<ModuleOutput<'o>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileIs {
    TheHeader,
    Installed,
}

impl FileIs {
    pub const fn numbered(number: u64) -> Self {
        if number == 0 {
            Self::TheHeader
        } else {
            Self::Installed
        }
    }

    pub const fn is_handed_on_at(self, length: u64) -> bool {
        match self {
            Self::TheHeader => length > 0,
            Self::Installed => length > LARGEST_OBJECT_LEFT_UNSCANNED,
        }
    }

    pub const fn part(self, bytes: PartBytes<'_>, found_by: FoundBy) -> Part<'_> {
        let kind = match (self, found_by) {
            (Self::TheHeader, FoundBy::TheReference) => Some(ObjectKind::Untyped),
            _ => None,
        };
        Part {
            bytes,
            role: PartRole::Child { kind, found_by },
        }
    }
}

pub enum HeaderBlock {
    AsItLies(ObjectWindow),
    Decoded(Rc<dyn ObjectBytes>),
}

impl HeaderBlock {
    pub fn as_an_object_of_its_own(
        &self,
        context: &mut ModuleContext,
        ready: &mut Ready<'_>,
    ) -> Result<(), ModuleError> {
        let bytes = match self {
            Self::AsItLies(window) => as_it_lies(*window),
            Self::Decoded(kept) => PartBytes::Decoded {
                kept: Rc::clone(kept),
                from: ReadFrom::BytesOtherPartsHold,
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
        };
        hand_on_beyond_the_reference(context, ready, holds_nothing, |_| {
            Ok(Some(FileIs::TheHeader.part(bytes, FoundBy::DebarAlone)))
        })
    }
}

pub const fn as_it_lies<'o>(window: ObjectWindow) -> PartBytes<'o> {
    PartBytes::Window {
        offset: window.offset,
        length: window.length,
    }
}

pub fn read_from(window: ObjectWindow, context: &ModuleContext) -> ReadFrom {
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(window);
    ReadFrom::TheObject(Box::new(lies))
}

pub fn holds_nothing(owed: ContentOwed) {
    owed.was_never_of_this_format("a file of an installer too short to hold anything");
}

pub fn reads_as_nothing_here(owed: ContentOwed) {
    owed.was_never_of_this_format("a block of an installer in a compression it is not in");
}
