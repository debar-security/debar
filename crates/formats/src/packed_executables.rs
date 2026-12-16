pub mod fixed_dos_header;
pub mod rebuilt_executable;
pub mod unpacked_child;
pub mod working_image;

use debar_image::{FoundBy, ObjectKind};

use crate::context::{ModuleContext, Unpacker};
use crate::executable_layout::narrow_packing_layout;
use crate::facts::Unsupported;
use crate::fsg_packed_executables::{FsgAttempt, fsg_attempt};
use crate::limits::Limit;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::nspack_packed_executables::{NspackAttempt, nspack_attempt, nspack_recognised};
use crate::object::Object;
use crate::packed_executables::unpacked_child::{Piece, unpacked_child};
use crate::upack_packed_executables::{UnpackedUpack, UpackAttempt, upack_attempt};
use crate::upx_packed_executables::{UpxAttempt, upx_attempt, upx_packed_image_left_unopened};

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
    let recognised_and_not_unpacked =
        matches!(upack, UpackAttempt::NotUnpacked) || matches!(fsg, FsgAttempt::NotUnpacked);
    let upx = if switched_on.is_on(Unpacker::Upx) {
        upx_attempt(object, &layout, context)?
    } else {
        if context.records_wanted()
            && let Some(unopened) = upx_packed_image_left_unopened(object, &layout)?
        {
            outputs.push(ModuleOutput::SwitchedOff(unopened));
        }
        UpxAttempt::NotUnpacked
    };
    let mut found_by_debar_alone = None;
    let nspack = match upx {
        UpxAttempt::Unpacked(child, FoundBy::TheReference) => {
            outputs.insert(0, child);
            return Ok(outputs);
        }
        UpxAttempt::Unpacked(child, FoundBy::DebarAlone) => {
            found_by_debar_alone = Some(child);
            nspack_attempt(object, &layout, switched_on, context)?
        }
        UpxAttempt::LimitEndsTheScan => NspackAttempt::ScanEnds,
        UpxAttempt::SizesEndTheScan if nspack_recognised(object, &layout)? => {
            NspackAttempt::NotUnpacked
        }
        UpxAttempt::SizesEndTheScan => NspackAttempt::NotNspack,
        UpxAttempt::NotUnpacked => nspack_attempt(object, &layout, switched_on, context)?,
    };
    let nspack_not_unpacked = match nspack {
        NspackAttempt::Unpacked(child) => {
            outputs.insert(0, child);
            return Ok(outputs);
        }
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
    if let Some(child) = found_by_debar_alone {
        outputs.insert(0, child);
        return Ok(outputs);
    }
    if recognised_and_not_unpacked || nspack_not_unpacked {
        context.reached_silently(Limit::DamagedStructure);
    }
    Ok(outputs)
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
