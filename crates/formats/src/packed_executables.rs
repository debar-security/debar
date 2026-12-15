pub mod fixed_dos_header;
pub mod rebuilt_executable;
pub mod working_image;

use debar_image::{FoundBy, ObjectKind};

use crate::context::{ModuleContext, Unpacker};
use crate::executable_layout::narrow_packing_layout;
use crate::facts::{Fact, Unsupported};
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource, Stage,
};
use crate::object::Object;
use crate::upack_packed_executables::{UnpackedUpack, UpackAttempt, upack_attempt};
use crate::upx_packed_executables::{upx_packed_image_left_unopened, upx_unpacked_child};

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
    let Some(layout) = narrow_packing_layout(object)? else {
        return Ok(Vec::new());
    };
    let switched_on = context.unpackers_switched_on();
    let mut outputs = Vec::new();
    let upack = upack_attempt(object, &layout, switched_on, context)?;
    match upack {
        UpackAttempt::Unpacked(unpacked) => return Ok(vec![upack_child(&unpacked, context)?]),
        UpackAttempt::ScanEnds => return Ok(outputs),
        UpackAttempt::SwitchedOff if context.records_wanted() => {
            outputs.push(ModuleOutput::Fact(Fact::Unsupported(
                Unsupported::UpackPackedImage,
            )));
        }
        UpackAttempt::SwitchedOff | UpackAttempt::NotUpack | UpackAttempt::NotUnpacked => {}
    }
    let upx = if switched_on.is_on(Unpacker::Upx) {
        upx_unpacked_child(object, &layout, context)?
    } else {
        if context.records_wanted()
            && let Some(unopened) = upx_packed_image_left_unopened(object, &layout)?
        {
            outputs.push(ModuleOutput::Fact(Fact::Unsupported(unopened)));
        }
        None
    };
    match upx {
        Some(child) => outputs.insert(0, child),
        None if matches!(upack, UpackAttempt::NotUnpacked) => {
            context.reached_silently(Limit::DamagedStructure);
        }
        None => {}
    }
    Ok(outputs)
}

fn upack_child<'o>(
    unpacked: &UnpackedUpack,
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    let mut production = context.produce().map_err(ModuleError::Store)?;
    let section = unpacked.section_bytes().unwrap_or_default();
    for piece in [
        unpacked.rebuilt.headers.as_slice(),
        section,
        &vec![0; unpacked.rebuilt.padding],
    ] {
        production.write(piece).map_err(ModuleError::Store)?;
    }
    Ok(ModuleOutput::Part(Part {
        bytes: PartBytes::Kept(production.finished()),
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }))
}
