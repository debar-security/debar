pub mod fixed_dos_header;
mod later_packers;
pub mod rebuilt_executable;
pub mod tag_bit_stream;
pub mod unpacked_child;
pub mod working_image;

use debar_image::{FoundBy, ObjectKind};

use crate::accounts::AccountsForItself;
use crate::context::{ModuleContext, Unpacker, UnpackersSwitchedOn};
use crate::executable_layout::{PackingLayout, narrow_packing_layout, wide_packing_layout};
use crate::facts::Unsupported;
use crate::fsg_packed_executables::{FsgAttempt, fsg_attempt};
use crate::limits::Limit;
use crate::mew_packed_executables::{MewAttempt, mew_attempt};
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;
use crate::packed_executables::later_packers::{
    LaterOutcome, a_later_packer_recognised, later_packers, reaches_the_later_packers,
};
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::upack_packed_executables::{UnpackedUpack, UpackAttempt, upack_attempt};
use crate::upx_packed_executables::{
    UpxAttempt, upx_attempt, upx_packed_image_left_unopened, wide_upx_attempt,
    wide_upx_packed_image_left_unopened,
};

pub struct PackedExecutables;

pub static PACKED_EXECUTABLES: PackedExecutables = PackedExecutables;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];

impl FormatModule for PackedExecutables {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "packed executable",
        }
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
        return wide_outputs(object, switched_on, context);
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
        UpackAttempt::Unpacked(unpacked) => {
            return Ok(vec![upack_child(object, &unpacked, context)?]);
        }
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
    let (found_by_the_reference, later_not_unpacked) = match later {
        Later::Tried => match later_packers(object, &layout, switched_on, context, &mut outputs)? {
            LaterOutcome::Unpacked(child) => (Some(child), false),
            LaterOutcome::Left { not_unpacked } => (None, not_unpacked),
        },
        Later::ScanEnds => (None, false),
        Later::Stopped => (None, a_later_packer_recognised(object, &layout)?),
    };
    let mut images: Vec<ModuleOutput<'o>> = found_by_the_reference
        .into_iter()
        .chain(found_by_debar_alone)
        .collect();
    if images.is_empty() && (recognised_and_not_unpacked || later_not_unpacked) {
        context.reached_silently(Limit::DamagedStructure);
    }
    images.append(&mut outputs);
    Ok(images)
}

enum Later {
    Tried,
    ScanEnds,
    Stopped,
}

fn wide_outputs<'o>(
    object: &Object<'o>,
    switched_on: UnpackersSwitchedOn,
    context: &mut ModuleContext,
) -> Result<Vec<ModuleOutput<'o>>, ModuleError> {
    let Some(layout) = wide_packing_layout(object)? else {
        return Ok(Vec::new());
    };
    if switched_on.is_on(Unpacker::Upx) {
        return Ok(match wide_upx_attempt(object, &layout, context)? {
            UpxAttempt::Unpacked(child, _) => vec![child],
            UpxAttempt::NotUnpacked
            | UpxAttempt::LimitEndsTheScan
            | UpxAttempt::SizesEndTheScan => Vec::new(),
        });
    }
    if context.records_wanted()
        && let Some(unopened) = wide_upx_packed_image_left_unopened(object, &layout)?
    {
        return Ok(vec![ModuleOutput::SwitchedOff(unopened)]);
    }
    Ok(Vec::new())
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
    object: &Object<'_>,
    unpacked: &UnpackedUpack,
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    unpacked_child(
        object,
        &[
            Piece::Bytes(&unpacked.headers),
            Piece::Bytes(&unpacked.section),
            Piece::Zeros(unpacked.padding),
        ],
        context,
    )
}
