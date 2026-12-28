mod as_the_reference_reads;
mod attributes;
mod behind_padding;
mod beyond_the_reference;
mod bytes_in_use;
mod bytes_of_a_tree;
mod catalog_record;
mod checked;
mod compressed_content;
mod compression_header;
mod folded_names;
mod fork_in_place;
mod forks;
mod journal;
mod nodes_used;
mod own_files;
mod set_aside;
mod tree;
mod volume;

use debar_image::{EngineFeature, FoundBy, ObjectKind};
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::byte_store::StoreError;
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::file_system_volume::holds_a_volume_of_another_kind;
use crate::formats::Format;
use crate::hfs_plus::as_the_reference_reads::ReferenceWalk;
use crate::hfs_plus::beyond_the_reference::{EverythingInTheVolume, window_handed_on};
use crate::hfs_plus::bytes_in_use::blocks_allocated;
use crate::hfs_plus::catalog_record::HandedOn;
use crate::hfs_plus::volume::ReadFrom;
pub use crate::hfs_plus::volume::Volume;
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, ObjectWindow, PartSource, Stage,
    nothing_left_unopened,
};
use crate::object::Object;
use crate::want_of_work::left_out_for_want_of_work;
use crate::where_it_ends::WhereItEnds;

pub struct HfsPlusVolumes;

pub static HFS_PLUS_VOLUMES: HfsPlusVolumes = HfsPlusVolumes;

pub const FORMAT: Format = Format {
    name: "hfs_plus",
    kinds: &[ObjectKind::HfsPlusPartition],
    found_inside: &[],
    opened_by: &[&HFS_PLUS_VOLUMES],
    ends: WhereItEnds::NotTold {
        because: "a volume or partition is as long as the bytes that hold it",
    },
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::HfsPlusPartition];

impl FormatModule for HfsPlusVolumes {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ArchiveHfsPlus,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let Some((volume, read_from)) = Volume::of(&object)? else {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
            return Ok(Box::new(TypedAgain::of(&object)?));
        };
        let the_reference_opens_it =
            read_from == ReadFrom::ItsHeader && volume.is_marked_as_the_reference_reads();
        if read_from == ReadFrom::ItsSpareHeader {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        let walk = if the_reference_opens_it {
            ReferenceWalk::of(&object, &volume, context)?
        } else {
            None
        };
        let phase = walk.map_or(Phase::ReferenceWalkEnded, |walk| {
            Phase::AsTheReferenceReads(Box::new(walk))
        });
        Ok(Box::new(VolumeOpened {
            typed_again: TypedAgain::of(&object)?,
            object,
            volume,
            handed_on: ChargedList::within(context.regenerated_reading()),
            phase,
        }))
    }
}

impl StatesBytesInUse for HfsPlusVolumes {
    fn bytes_in_use(
        &self,
        volume: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        blocks_allocated(volume, accounts, each)
    }
}

struct TypedAgain(Option<ObjectWindow>);

impl TypedAgain {
    fn of(object: &Object<'_>) -> Result<Self, InputError> {
        let is_another_volume_too = holds_a_volume_of_another_kind(object)?;
        Ok(Self(is_another_volume_too.then(|| everything_in(object))))
    }
}

impl<'o> PartSource<'o> for TypedAgain {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(None);
        }
        Ok(self.0.take().map(|whole| window_handed_on(whole, context)))
    }
}

struct VolumeOpened<'o> {
    typed_again: TypedAgain,
    object: Object<'o>,
    volume: Volume,
    handed_on: ChargedList<HandedOn>,
    phase: Phase<'o>,
}

enum Phase<'o> {
    AsTheReferenceReads(Box<ReferenceWalk<'o>>),
    ReferenceWalkEnded,
    BeyondTheReference(Box<EverythingInTheVolume<'o>>),
    Finished,
}

impl<'o> PartSource<'o> for VolumeOpened<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Phase::AsTheReferenceReads(walk) = &mut self.phase {
            if let Some(output) = walk.next(context, &mut self.handed_on)? {
                return Ok(Some(output));
            }
            self.phase = Phase::ReferenceWalkEnded;
        }
        if let Some(output) = self.typed_again.next(context)? {
            return Ok(Some(output));
        }
        if matches!(self.phase, Phase::Finished) {
            return Ok(None);
        }
        let Some(mut beyond) = context.beyond_the_reference() else {
            self.phase = Phase::Finished;
            if context.content_the_reference_passes_over_is_scanned() {
                let owed = context.content_owed();
                context
                    .left_out_where_found(FoundBy::DebarAlone, Limit::AddedScanTime)
                    .settles(owed);
            }
            return Ok(None);
        };
        let next = self.next_beyond_the_reference(context, &mut beyond);
        context.name_what_was_left_out_of(beyond);
        match next {
            Ok(next) => Ok(next),
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                self.phase = Phase::Finished;
                context.reached_beyond_the_reference(limit.of_extra_content());
                Ok(None)
            }
            Err(error) => {
                self.phase = Phase::Finished;
                left_out_for_want_of_work(error, context)?;
                Ok(None)
            }
        }
    }
}

impl<'o> VolumeOpened<'o> {
    fn next_beyond_the_reference(
        &mut self,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(&mut self.phase, Phase::Finished) {
                Phase::AsTheReferenceReads(_) | Phase::ReferenceWalkEnded => {
                    let handed_on = std::mem::replace(
                        &mut self.handed_on,
                        ChargedList::within(context.regenerated_reading()),
                    );
                    self.phase = Phase::BeyondTheReference(Box::new(EverythingInTheVolume::of(
                        &self.object,
                        &self.volume,
                        handed_on,
                        context,
                        beyond,
                    )?));
                }
                Phase::BeyondTheReference(mut everything) => {
                    let next = everything.next(&self.volume, context, beyond)?;
                    if next.is_some() {
                        self.phase = Phase::BeyondTheReference(everything);
                    }
                    return Ok(next);
                }
                Phase::Finished => return Ok(None),
            }
        }
    }
}
