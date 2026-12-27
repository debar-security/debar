use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::{Production, StoreError};
use crate::context::ModuleContext;
use crate::encoded_lines::lines::{LineReader, Reading, up_to_the_first_nul, without_line_ends};
use crate::encoded_lines::uuencoded_block::{
    UuencodedLine, announces_a_uuencoded_block, next_line_of_a_uuencoded_block,
    reached_the_end_line,
};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const BYTES_AROUND_THE_DATA_OF_A_LINE: u64 = 3;
const BYTES_A_BLOCK_ENDS_WITH: u64 = 8;
const BYTES_WRITTEN_TOGETHER: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAlready {
    Nothing,
    Lines { from: u64, to: u64 },
    AWholeBlock { up_to: u64 },
}

pub struct FirstBlock<'o> {
    pub handed_on: Option<ModuleOutput<'o>>,
    pub decoded: Option<Rc<dyn ObjectBytes>>,
    pub read: ReadAlready,
}

impl FirstBlock<'_> {
    const fn of_no_data(read: ReadAlready) -> Self {
        Self {
            handed_on: None,
            decoded: None,
            read,
        }
    }
}

pub fn first_block<'o>(
    text: &Object<'o>,
    context: &mut ModuleContext,
) -> Result<FirstBlock<'o>, ModuleError> {
    let mut reader = LineReader::new(text, 0, text.length(), Reading::First);
    let Some(first) = reader
        .next_line_up_to_a_line_feed()?
        .filter(|line| announces_a_uuencoded_block(up_to_the_first_nul(&line.text)))
    else {
        return Ok(FirstBlock::of_no_data(ReadAlready::Nothing));
    };
    let owed = context.content_owed();
    let from = reader.position();
    let read = context
        .produce()
        .map_err(ModuleError::Store)
        .and_then(|mut production| {
            let lines = lines_decoded(&mut reader, production.as_mut())?;
            Ok((production, lines))
        });
    let (production, lines) = match read {
        Err(ModuleError::Store(StoreError::Refused(limit))) => {
            context.left_out_under(limit).settles(owed);
            return Ok(FirstBlock::of_no_data(ReadAlready::Nothing));
        }
        read => read?,
    };
    let read = if lines.make_a_whole_block && holds_no_line_but_one(&first.text) {
        ReadAlready::AWholeBlock {
            up_to: reader.position(),
        }
    } else {
        ReadAlready::Lines { from, to: lines.to }
    };
    if production.length() == 0 {
        owed.was_never_of_this_format("a block of no data");
        return Ok(FirstBlock::of_no_data(read));
    }
    let mut where_read = WhereItLies::noted_in(context.accounts());
    where_read.read_on_from(ObjectWindow {
        offset: from,
        length: lines.to.saturating_sub(from),
    });
    let kept = production.finished();
    let part = Part {
        bytes: PartBytes::Decoded {
            kept: Rc::clone(&kept),
            from: ReadFrom::TheObject(Box::new(where_read)),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    };
    Ok(FirstBlock {
        handed_on: Some(owed.handed_on_as(part)),
        decoded: Some(kept),
        read,
    })
}

fn holds_no_line_but_one(text: &[u8]) -> bool {
    !without_line_ends(text)
        .iter()
        .any(|byte| matches!(byte, b'\r' | 0))
}

struct LinesDecoded {
    to: u64,
    make_a_whole_block: bool,
}

fn lines_decoded(
    reader: &mut LineReader<'_>,
    production: &mut dyn Production,
) -> Result<LinesDecoded, ModuleError> {
    let mut piece = Vec::new();
    let mut every_line_is_exact = true;
    let (to, ended_by) = loop {
        let to = reader.position();
        let decoded_before = piece.len();
        match next_line_of_a_uuencoded_block(reader, &mut piece)? {
            UuencodedLine::Decoded { exactly } => {
                let decoded = piece.len().saturating_sub(decoded_before);
                let written = reader.position().saturating_sub(to);
                every_line_is_exact &= exactly && written <= most_bytes_written_for(decoded);
            }
            UuencodedLine::EndsTheBlock(ended_by) => break (to, ended_by),
        }
        if piece.len() >= BYTES_WRITTEN_TOGETHER {
            production.write(&piece)?;
            piece.clear();
        }
    };
    production.write(&piece)?;
    let ends_whole = reached_the_end_line(reader, ended_by)?
        && reader.position().saturating_sub(to) <= BYTES_A_BLOCK_ENDS_WITH;
    Ok(LinesDecoded {
        to,
        make_a_whole_block: ends_whole && every_line_is_exact,
    })
}

fn most_bytes_written_for(decoded: usize) -> u64 {
    let characters = decoded.div_ceil(3).saturating_mul(4);
    u64::try_from(characters)
        .unwrap_or(u64::MAX)
        .saturating_add(BYTES_AROUND_THE_DATA_OF_A_LINE)
}
