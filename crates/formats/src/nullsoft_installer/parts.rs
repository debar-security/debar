use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, Settlement, WhereItLies};
use crate::beyond_the_reference::{hand_on_beyond_the_reference, read_beyond_the_reference};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::nullsoft_installer::first_header::starts_with_a_first_header;
use crate::object::Object;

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
        let role = match (self, found_by) {
            (Self::TheHeader, FoundBy::TheReference) => PartRole::RawDataOfTheObject,
            (Self::TheHeader, FoundBy::DebarAlone) | (Self::Installed, _) => PartRole::Child {
                kind: None,
                found_by,
            },
        };
        Part { bytes, role }
    }
}

pub enum HeaderBlock {
    AsItLies(ObjectWindow),
    Decoded(Rc<dyn ObjectBytes>),
}

impl HeaderBlock {
    pub fn read_beyond_the_reference<'o>(
        &self,
        installer: &Object<'o>,
        context: &ModuleContext,
    ) -> Option<Object<'o>> {
        let installer = read_beyond_the_reference(installer, context);
        match self {
            Self::AsItLies(window) => installer.window(window.offset, window.length),
            Self::Decoded(kept) => Some(Object::kept(
                Rc::<dyn ObjectBytes>::clone(kept),
                installer.work(),
            )),
        }
    }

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandedOn {
    pub is_an_installer: bool,
    pub first_length: u64,
    pub last_length: u64,
}

pub fn handed_on(ready: &Ready<'_>, outer: &Object<'_>) -> Result<HandedOn, InputError> {
    let mut handed_on = HandedOn::default();
    for output in ready {
        let (ModuleOutput::Part(part)
        | ModuleOutput::Settling {
            settlement: Settlement::Part(part),
            ..
        }) = output
        else {
            continue;
        };
        let (length, is_an_installer) = match &part.bytes {
            PartBytes::Window { offset, length } => {
                let bytes = outer.window(*offset, *length);
                let is_one = bytes.map(|bytes| starts_with_a_first_header(&bytes));
                (*length, is_one.transpose()? == Some(true))
            }
            PartBytes::Decoded { kept, .. } => {
                (kept.length(), starts_with_a_first_header(kept.as_ref())?)
            }
            _ => continue,
        };
        handed_on.is_an_installer |= is_an_installer;
        if handed_on.first_length == 0 {
            handed_on.first_length = length;
        }
        handed_on.last_length = length;
    }
    Ok(handed_on)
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

pub fn is_no_uninstaller(owed: ContentOwed) {
    owed.was_never_of_this_format("what a script names for an uninstaller makes none");
}
