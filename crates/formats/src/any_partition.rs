use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use crate::object::Object;

pub struct PartitionsOfAnyKind;

pub static PARTITIONS_OF_ANY_KIND: PartitionsOfAnyKind = PartitionsOfAnyKind;

pub const FORMAT: Format = Format {
    name: "any_partition",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&PARTITIONS_OF_ANY_KIND],
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::AnyPartition];

impl FormatModule for PartitionsOfAnyKind {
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
        partition: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let is_typed_again = context.content_the_reference_passes_over_is_scanned();
        Ok(Box::new(TypedAgain {
            length: is_typed_again.then(|| partition.length()),
        }))
    }
}

impl StatesBytesInUse for PartitionsOfAnyKind {
    fn bytes_in_use(
        &self,
        partition: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        each(everything_in(partition));
        Ok(BytesInUse::Stated)
    }
}

struct TypedAgain {
    length: Option<u64>,
}

impl<'o> PartSource<'o> for TypedAgain {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.length.take().map(|length| {
            context.content_owed().handed_on_as(Part {
                bytes: PartBytes::Window { offset: 0, length },
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::DebarAlone,
                },
            })
        }))
    }
}
