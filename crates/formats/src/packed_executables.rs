pub mod fixed_dos_header;
pub mod rebuilt_executable;
pub mod tag_bit_stream;
pub mod unpacked_child;
pub mod working_image;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::aspack_packed_executables::{AspackAttempt, aspack_attempt, aspack_recognised};
use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::{PackingLayout, narrow_packing_layout};
use crate::facts::Unsupported;
use crate::fsg_packed_executables::{FsgAttempt, fsg_attempt};
use crate::limits::Limit;
use crate::mew_packed_executables::{MewAttempt, mew_attempt};
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::nspack_packed_executables::{NspackAttempt, nspack_attempt, nspack_recognised};
use crate::object::Object;
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::pespin_packed_executables::{PespinAttempt, pespin_attempt, pespin_recognised};
use crate::petite_packed_executables::{PetiteAttempt, petite_attempt, petite_recognised};
use crate::upack_packed_executables::{UnpackedUpack, UpackAttempt, upack_attempt};
use crate::upx_packed_executables::{UpxAttempt, upx_attempt, upx_packed_image_left_unopened};
use crate::yc_packed_executables::{YcAttempt, yc_attempt, yc_recognised};

pub struct PackedExecutables;

pub static PACKED_EXECUTABLES: PackedExecutables = PackedExecutables;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];
const ENTRY_BYTES_BEFORE_THE_LATER_PACKERS: u64 = 200;

impl FormatModule for PackedExecutables {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(UnpackedChild {
            object: Some(object),
            left: Vec::new(),
        }))
    }
}

struct UnpackedChild<'o> {
    object: Option<Object<'o>>,
    left: Vec<ModuleOutput<'o>>,
}

impl<'o> PartSource<'o> for UnpackedChild<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(object) = self.object.take() {
            self.left = outputs_in_the_reference_order(&object, context)?;
            self.left.reverse();
        }
        Ok(self.left.pop())
    }
}

fn outputs_in_the_reference_order<'o>(
    object: &Object<'o>,
    context: &mut ModuleContext,
) -> Result<Vec<ModuleOutput<'o>>, ModuleError> {
    let switched_on = context.unpackers_switched_on();
    if !switched_on.any_is_on() && !context.records_wanted() {
        return Ok(Vec::new());
    }
    let Some(layout) = narrow_packing_layout(object)? else {
        return Ok(Vec::new());
    };
    let mut outputs = Vec::new();
    let mew = mew_attempt(object, &layout, switched_on, context)?;
    match mew {
        MewAttempt::Unpacked(child) => return Ok(vec![child]),
        MewAttempt::ScanEnds => return Ok(outputs),
        MewAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::MewPackedImage));
        }
        MewAttempt::SwitchedOff | MewAttempt::NotMew | MewAttempt::NotUnpacked => {}
    }
    let mew_not_unpacked = matches!(mew, MewAttempt::NotUnpacked);
    let upack = upack_attempt(object, &layout, switched_on, context)?;
    match upack {
        UpackAttempt::Unpacked(unpacked) => return Ok(vec![upack_child(&unpacked, context)?]),
        UpackAttempt::ScanEnds => return Ok(outputs),
        UpackAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::UpackPackedImage));
        }
        UpackAttempt::SwitchedOff | UpackAttempt::NotUpack | UpackAttempt::NotUnpacked => {}
    }
    let fsg = fsg_attempt(object, &layout, switched_on, context)?;
    match fsg {
        FsgAttempt::Unpacked(child) => {
            outputs.insert(0, child);
            return Ok(outputs);
        }
        FsgAttempt::ScanEnds => return Ok(outputs),
        FsgAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::FsgPackedImage));
        }
        FsgAttempt::SwitchedOff | FsgAttempt::NotFsg | FsgAttempt::NotUnpacked => {}
    }
    let recognised_and_not_unpacked = mew_not_unpacked
        || matches!(upack, UpackAttempt::NotUnpacked)
        || matches!(fsg, FsgAttempt::NotUnpacked);
    let upx = upx_tried(object, &layout, switched_on, context, &mut outputs)?;
    let (later, found_by_debar_alone) = match upx {
        UpxAttempt::Unpacked(child, FoundBy::TheReference) => {
            outputs.insert(0, child);
            return Ok(outputs);
        }
        UpxAttempt::Unpacked(child, FoundBy::DebarAlone) => (Later::Tried, Some(child)),
        UpxAttempt::LimitEndsTheScan => (Later::ScanEnds, None),
        UpxAttempt::SizesEndTheScan => (Later::Stopped, None),
        UpxAttempt::NotUnpacked => (Later::Tried, None),
    };
    let later = match later {
        Later::Tried if !reaches_the_later_packers(object, &layout) => Later::Stopped,
        Later::Tried | Later::ScanEnds | Later::Stopped => later,
    };
    let later_not_unpacked = match later {
        Later::Tried => match later_packers(object, &layout, switched_on, context, &mut outputs)? {
            LaterOutcome::Unpacked(child) => {
                outputs.insert(0, child);
                return Ok(outputs);
            }
            LaterOutcome::Left { not_unpacked } => not_unpacked,
        },
        Later::ScanEnds => false,
        Later::Stopped => a_later_packer_recognised(object, &layout)?,
    };
    if let Some(child) = found_by_debar_alone {
        outputs.insert(0, child);
        return Ok(outputs);
    }
    if recognised_and_not_unpacked || later_not_unpacked {
        context.reached_silently(Limit::DamagedStructure);
    }
    Ok(outputs)
}

enum Later {
    Tried,
    ScanEnds,
    Stopped,
}

fn reaches_the_later_packers(object: &Object<'_>, layout: &PackingLayout) -> bool {
    object
        .length()
        .saturating_sub(u64::from(layout.entry_point))
        >= ENTRY_BYTES_BEFORE_THE_LATER_PACKERS
}

fn a_later_packer_recognised(
    object: &Object<'_>,
    layout: &PackingLayout,
) -> Result<bool, InputError> {
    Ok(petite_recognised(object, layout)?
        || pespin_recognised(object, layout)?
        || yc_recognised(object, layout)?
        || aspack_recognised(object, layout)?
        || nspack_recognised(object, layout)?)
}

enum LaterOutcome<'o> {
    Unpacked(ModuleOutput<'o>),
    Left { not_unpacked: bool },
}

fn later_packers<'o>(
    object: &Object<'o>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
    outputs: &mut Vec<ModuleOutput<'o>>,
) -> Result<LaterOutcome<'o>, ModuleError> {
    let petite_not_unpacked = match petite_attempt(object, layout, switched_on, context)? {
        PetiteAttempt::Unpacked(child) => return Ok(LaterOutcome::Unpacked(child)),
        PetiteAttempt::ScanEnds => {
            return Ok(LaterOutcome::Left {
                not_unpacked: false,
            });
        }
        PetiteAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::PetitePackedImage));
            false
        }
        PetiteAttempt::NotUnpacked => true,
        PetiteAttempt::SwitchedOff | PetiteAttempt::NotPetite | PetiteAttempt::RefusedAtALimit => {
            false
        }
    };
    let pespin_not_unpacked = match pespin_attempt(object, layout, switched_on, context)? {
        PespinAttempt::Unpacked(child) => return Ok(LaterOutcome::Unpacked(child)),
        PespinAttempt::ScanEnds => {
            return Ok(LaterOutcome::Left {
                not_unpacked: false,
            });
        }
        PespinAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::PespinPackedImage));
            false
        }
        PespinAttempt::NotUnpacked => true,
        PespinAttempt::SwitchedOff | PespinAttempt::NotPespin | PespinAttempt::RefusedAtALimit => {
            false
        }
    };
    let yc_not_unpacked = match yc_attempt(object, layout, switched_on, context)? {
        YcAttempt::Unpacked(child) => return Ok(LaterOutcome::Unpacked(child)),
        YcAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::YcPackedImage));
            false
        }
        YcAttempt::NotUnpacked => true,
        YcAttempt::SwitchedOff | YcAttempt::NotYc | YcAttempt::RefusedAtALimit => false,
    };
    let aspack_not_unpacked = match aspack_attempt(object, layout, switched_on, context)? {
        AspackAttempt::Unpacked(child) => return Ok(LaterOutcome::Unpacked(child)),
        AspackAttempt::ScanEnds => {
            return Ok(LaterOutcome::Left {
                not_unpacked: false,
            });
        }
        AspackAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::AspackPackedImage));
            false
        }
        AspackAttempt::NotUnpacked => true,
        AspackAttempt::SwitchedOff | AspackAttempt::NotAspack | AspackAttempt::RefusedAtALimit => {
            false
        }
    };
    let nspack_not_unpacked = match nspack_attempt(object, layout, switched_on, context)? {
        NspackAttempt::Unpacked(child) => return Ok(LaterOutcome::Unpacked(child)),
        NspackAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::SwitchedOff(Unsupported::NspackPackedImage));
            false
        }
        NspackAttempt::NotUnpacked => true,
        NspackAttempt::SwitchedOff
        | NspackAttempt::NotNspack
        | NspackAttempt::RefusedAtALimit
        | NspackAttempt::ScanEnds => false,
    };
    Ok(LaterOutcome::Left {
        not_unpacked: petite_not_unpacked
            || pespin_not_unpacked
            || yc_not_unpacked
            || aspack_not_unpacked
            || nspack_not_unpacked,
    })
}

fn upx_tried<'o>(
    object: &Object<'o>,
    layout: &PackingLayout,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
    outputs: &mut Vec<ModuleOutput<'o>>,
) -> Result<UpxAttempt<'o>, ModuleError> {
    if switched_on.is_on(Unpacker::Upx) {
        return upx_attempt(object, layout, context);
    }
    if context.records_wanted()
        && let Some(unopened) = upx_packed_image_left_unopened(object, layout)?
    {
        outputs.push(ModuleOutput::SwitchedOff(unopened));
    }
    Ok(UpxAttempt::NotUnpacked)
}

fn upack_child<'o>(
    unpacked: &UnpackedUpack,
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    unpacked_child(
        &[
            Piece::Bytes(&unpacked.headers),
            Piece::Bytes(&unpacked.section),
            Piece::Zeros(unpacked.padding),
        ],
        context,
    )
}
