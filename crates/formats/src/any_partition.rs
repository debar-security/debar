use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::file_system_volume::hfs_plus_volumes_within;
use crate::formats::Format;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct PartitionsOfAnyKind;

pub static PARTITIONS_OF_ANY_KIND: PartitionsOfAnyKind = PartitionsOfAnyKind;

pub const FORMAT: Format = Format {
    name: "any_partition",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&PARTITIONS_OF_ANY_KIND],
    ends: WhereItEnds::NotTold {
        because: "a volume or partition is as long as the bytes that hold it",
    },
    marked_away_from_its_first_byte: None,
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
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(Box::new(TypedAgain::default()));
        }
        if let Some(accounts) = context.accounts() {
            accounts.all_its_bytes_are_in_use();
        }
        let whole = everything_in(&partition);
        let volumes = hfs_plus_volumes_within(&partition)?;
        let is_the_whole = volumes.contains(&Some(whole));
        Ok(Box::new(TypedAgain {
            whole: (!is_the_whole).then_some(whole),
            volumes,
        }))
    }
}

impl StatesBytesInUse for PartitionsOfAnyKind {
    fn bytes_in_use(
        &self,
        partition: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if accounts.are_all_its_bytes_in_use() {
            each(everything_in(partition));
        }
        Ok(BytesInUse::Stated)
    }
}

#[derive(Default)]
struct TypedAgain {
    whole: Option<ObjectWindow>,
    volumes: [Option<ObjectWindow>; 2],
}

impl<'o> PartSource<'o> for TypedAgain {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let typed_again = self.whole.take().map(|whole| (whole, None));
        let handed_on = typed_again.or_else(|| {
            let volume = self.volumes.iter_mut().find_map(Option::take)?;
            Some((volume, Some(ObjectKind::HfsPlusPartition)))
        });
        Ok(handed_on.map(|(window, kind)| {
            context.content_owed().handed_on_as(Part {
                bytes: PartBytes::Window {
                    offset: window.offset,
                    length: window.length,
                },
                role: PartRole::Child {
                    kind,
                    found_by: FoundBy::DebarAlone,
                },
            })
        }))
    }
}
