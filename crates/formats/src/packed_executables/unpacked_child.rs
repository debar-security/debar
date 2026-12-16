use debar_image::FoundBy;

use crate::context::ModuleContext;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};

pub enum Piece<'p> {
    Bytes(&'p [u8]),
    Zeros(usize),
}

pub fn unpacked_child<'o>(
    pieces: &[Piece<'_>],
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    let mut production = context.produce().map_err(ModuleError::Store)?;
    for piece in pieces {
        match piece {
            Piece::Bytes(bytes) => production.write(bytes).map_err(ModuleError::Store)?,
            Piece::Zeros(length) => production
                .write(&vec![0; *length])
                .map_err(ModuleError::Store)?,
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
