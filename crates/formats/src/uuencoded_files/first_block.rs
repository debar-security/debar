use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::encoded_lines::lines::{LineReader, Reading, up_to_the_first_nul};
use crate::encoded_lines::uuencoded_block::{announces_a_uuencoded_block, next_uudecoded_line};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const BYTES_WRITTEN_TOGETHER: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinesOfABlock {
    pub from: u64,
    pub to: u64,
}

pub fn first_block<'o>(
    text: &Object<'o>,
    context: &mut ModuleContext,
) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
    let Some(mut reader) = reader_behind_the_first_line(text, Reading::First)? else {
        return Ok(None);
    };
    let owed = context.content_owed();
    let from = reader.position();
    let mut to = from;
    let decoded = context
        .produce()
        .map_err(ModuleError::Store)
        .and_then(|mut production| {
            let mut piece = Vec::new();
            while next_uudecoded_line(&mut reader, &mut piece)? {
                to = reader.position();
                if piece.len() >= BYTES_WRITTEN_TOGETHER {
                    production.write(&piece)?;
                    piece.clear();
                }
            }
            production.write(&piece)?;
            Ok(production)
        });
    let production = match decoded {
        Err(ModuleError::Store(StoreError::Refused(limit))) => {
            context.left_out_under(limit).settles(owed);
            return Ok(None);
        }
        decoded => decoded?,
    };
    if production.length() == 0 {
        owed.was_never_of_this_format("a block of no data");
        return Ok(None);
    }
    let mut where_read = WhereItLies::noted_in(context.accounts());
    where_read.read_on_from(ObjectWindow {
        offset: from,
        length: to.saturating_sub(from),
    });
    Ok(Some(owed.handed_on_as(Part {
        bytes: PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::TheObject(Box::new(where_read)),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    })))
}

pub fn lines_of_the_first_block(text: &Object<'_>) -> Result<Option<LinesOfABlock>, InputError> {
    let Some(mut reader) = reader_behind_the_first_line(text, Reading::Again)? else {
        return Ok(None);
    };
    let from = reader.position();
    let mut to = from;
    let mut decoded = Vec::new();
    while next_uudecoded_line(&mut reader, &mut decoded)? {
        to = reader.position();
        decoded.clear();
    }
    Ok(Some(LinesOfABlock { from, to }))
}

fn reader_behind_the_first_line<'o>(
    text: &Object<'o>,
    reading: Reading,
) -> Result<Option<LineReader<'o>>, InputError> {
    let mut reader = LineReader::new(text, 0, text.length(), reading);
    let first = reader.next_line_up_to_a_line_feed()?;
    let is_announced =
        first.is_some_and(|line| announces_a_uuencoded_block(up_to_the_first_nul(&line.text)));
    Ok(is_announced.then_some(reader))
}
