use debar_image::FoundBy;

use crate::context::ModuleContext;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::Object;

const HANDED_OUT_BETWEEN_CHARGES: usize = 64 * 1024;
static ZEROS: [u8; HANDED_OUT_BETWEEN_CHARGES] = [0; HANDED_OUT_BETWEEN_CHARGES];

pub enum Piece<'p> {
    Bytes(&'p [u8]),
    Zeros(usize),
}

pub fn unpacked_child<'o>(
    object: &Object<'_>,
    pieces: &[Piece<'_>],
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    let mut production = context.produce().map_err(ModuleError::Store)?;
    let mut charged_and_written = |bytes: &[u8]| -> Result<(), ModuleError> {
        object.charge_decoded(bytes.len())?;
        production.write(bytes).map_err(ModuleError::Store)
    };
    for piece in pieces {
        match piece {
            Piece::Bytes(bytes) => {
                for handed_out in bytes.chunks(HANDED_OUT_BETWEEN_CHARGES) {
                    charged_and_written(handed_out)?;
                }
            }
            Piece::Zeros(length) => {
                let mut left = *length;
                while left > 0 {
                    let handed_out = left.min(HANDED_OUT_BETWEEN_CHARGES);
                    charged_and_written(ZEROS.get(..handed_out).unwrap_or_default())?;
                    left = left.saturating_sub(handed_out);
                }
            }
        }
    }
    Ok(ModuleOutput::Part(Part {
        bytes: PartBytes::Kept(production.finished()),
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }))
}
