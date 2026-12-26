use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct Ole2DocumentsBehindTheirSize;

pub static OLE2_DOCUMENTS_BEHIND_THEIR_SIZE: Ole2DocumentsBehindTheirSize =
    Ole2DocumentsBehindTheirSize;

pub const FORMAT: Format = Format {
    name: "ole2_behind_its_size",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&OLE2_DOCUMENTS_BEHIND_THEIR_SIZE],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::HangulOle2];
const SIZE_BYTES: u64 = 4;

impl FormatModule for Ole2DocumentsBehindTheirSize {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DocumentBehindItsSize(Some(
            what_follows_the_size(&object),
        ))))
    }
}

impl StatesBytesInUse for Ole2DocumentsBehindTheirSize {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        each(what_follows_the_size(object));
        Ok(BytesInUse::Stated)
    }
}

fn what_follows_the_size(object: &Object<'_>) -> ObjectWindow {
    ObjectWindow {
        offset: SIZE_BYTES,
        length: object.length().saturating_sub(SIZE_BYTES),
    }
}

struct DocumentBehindItsSize(Option<ObjectWindow>);

impl<'o> PartSource<'o> for DocumentBehindItsSize {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.take().map(|document| {
            ModuleOutput::Part(Part {
                bytes: PartBytes::Window {
                    offset: document.offset,
                    length: document.length,
                },
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            })
        }))
    }
}
