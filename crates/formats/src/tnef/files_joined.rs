use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::Object;
use crate::tnef::charge_for_a_part;
use crate::tnef::files_the_reference_reads::JoinedFile;

const BYTES_COPIED_AT_ONCE: u64 = 16 * 1024;

pub fn handed_on<'o>(
    file: &Object<'o>,
    joined: &JoinedFile,
    context: &mut ModuleContext,
) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
    charge_for_a_part(file, joined.length)?;
    let owed = context.content_owed();
    let bytes = if joined.pieces == 1 {
        PartBytes::Window {
            offset: joined.first.offset,
            length: joined.first.length,
        }
    } else {
        if let Err(limit) = context.admit_a_part(joined.length) {
            context.left_out_under(limit).settles(owed);
            return Ok(None);
        }
        match pieces_in_one(file, joined, context) {
            Ok(bytes) => bytes,
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.left_out_under(limit).settles(owed);
                return Ok(None);
            }
            Err(error) => return Err(error),
        }
    };
    Ok(Some(owed.handed_on_as(Part {
        bytes,
        role: if joined.pieces == 1 {
            PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            }
        } else {
            PartRole::ReadingOfOtherParts { kind: None }
        },
    })))
}

fn pieces_in_one<'o>(
    file: &Object<'o>,
    joined: &JoinedFile,
    context: &ModuleContext,
) -> Result<PartBytes<'o>, ModuleError> {
    let mut production = context.produce()?;
    let mut lies = WhereItLies::noted_in(context.accounts());
    let mut copied = Vec::new();
    let mut pieces = joined.each_piece();
    while let Some(piece) = pieces.next(file)? {
        let mut at = piece.offset;
        while at < piece.end() {
            let length = piece.end().saturating_sub(at).min(BYTES_COPIED_AT_ONCE);
            copied.resize(usize::try_from(length).unwrap_or(0), 0);
            file.charge_decoded(copied.len())?;
            file.read_at(at, &mut copied)?;
            production.write(&copied)?;
            at = at.saturating_add(length);
        }
        lies.read_on_from(piece);
    }
    Ok(PartBytes::Decoded {
        kept: production.finished(),
        from: ReadFrom::TheObject(Box::new(lies)),
        ended: DecodingEnd::WhereTheFormatEndsIt,
    })
}
