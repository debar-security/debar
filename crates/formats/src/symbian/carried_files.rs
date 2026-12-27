use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::{Production, released_unfinished, write_within};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::gaps::scanned_by_debar_alone;
use crate::inflated_bytes::charge_inflated;
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const START_OF_A_PACKED_FILE: u64 = 2;
const PIECE_BYTES: usize = 8192;
const READ_FOR_A_UNIT: u64 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    AtItsOwnEnd,
    WithItsData,
    AtTheDamage,
    PastTheMostWritten,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inflated {
    pub stream: ObjectWindow,
    pub end: StreamEnd,
}

pub fn counts_as_read(window: ObjectWindow, context: &ModuleContext) {
    if let Some(accounts) = context.accounts() {
        accounts.scanned_window(window);
    }
}

pub fn inflate(
    object: &Object<'_>,
    data: ObjectWindow,
    most_written: u64,
    production: &mut dyn Production,
) -> Result<Inflated, ModuleError> {
    let end = data.end().min(object.length());
    let mut at = data.offset;
    let mut inflating = DeflateDecoder::zlib(object.work());
    let mut piece = Vec::with_capacity(PIECE_BYTES);
    let mut output = Vec::with_capacity(PIECE_BYTES);
    let ended = |at: u64, end: StreamEnd| Inflated {
        stream: ObjectWindow {
            offset: data.offset,
            length: at.saturating_sub(data.offset),
        },
        end,
    };
    while at < end {
        let length = end
            .saturating_sub(at)
            .min(u64::try_from(PIECE_BYTES).unwrap_or(u64::MAX));
        object
            .work()
            .charge_within_the_budget(length.div_ceil(READ_FOR_A_UNIT))?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        object.read_at(at, &mut piece)?;
        let mut left = piece.as_slice();
        loop {
            output.clear();
            let decoded = inflating.decode(left, &mut output, PIECE_BYTES);
            left = left.get(decoded.used..).unwrap_or_default();
            at = at.saturating_add(u64::try_from(decoded.used).unwrap_or(u64::MAX));
            charge_inflated(object, output.len())?;
            write_within(production, &output, most_written)?;
            match decoded.stop {
                DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
                DeflateStop::Corrupt | DeflateStop::NeedsADictionary => {
                    return Ok(ended(at, StreamEnd::AtTheDamage));
                }
                _ if production.length() >= most_written => {
                    return Ok(ended(at, StreamEnd::PastTheMostWritten));
                }
                DeflateStop::StreamEnd => return Ok(ended(at, StreamEnd::AtItsOwnEnd)),
                DeflateStop::OutputFull => {}
                DeflateStop::InputShort => break,
            }
        }
    }
    Ok(ended(at, StreamEnd::WithItsData))
}

pub fn inflated_part<'o>(
    owed: ContentOwed,
    production: Box<dyn Production>,
    inflated: Inflated,
    found_by: FoundBy,
    context: &ModuleContext,
) -> ModuleOutput<'o> {
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(inflated.stream);
    owed.handed_on_as(Part {
        bytes: PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: if inflated.end == StreamEnd::AtItsOwnEnd {
                DecodingEnd::WhereTheFormatEndsIt
            } else {
                DecodingEnd::BeforeIt
            },
        },
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    })
}

pub fn unpacked_as_the_format_defines<'o>(
    object: &Object<'o>,
    data: ObjectWindow,
    declared_length: Option<u64>,
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    let most_written = most_written(context);
    let owed = context.content_owed();
    let mut production = context.produce()?;
    let inflated = inflate(object, data, most_written, production.as_mut())?;
    let length = production.length();
    if inflated.end == StreamEnd::PastTheMostWritten
        && let Err(limit) = context.admit_a_part(length)
    {
        released_unfinished(production);
        context.left_out_under(limit).settles(owed);
        return Ok(scanned_by_debar_alone(data));
    }
    if inflated.end != StreamEnd::AtItsOwnEnd
        || inflated.stream.length < data.length
        || declared_length.is_some_and(|declared| declared != length)
    {
        context.reached_silently(Limit::DamagedStructure);
    }
    if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
        released_unfinished(production);
        owed.was_never_of_this_format("a file of a few bytes");
        return Ok(scanned_by_debar_alone(data));
    }
    Ok(inflated_part(
        owed,
        production,
        inflated,
        FoundBy::DebarAlone,
        context,
    ))
}

pub fn unread_scanned<'o>(
    object: &Object<'o>,
    gap: ObjectWindow,
    context: &mut ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    let start = read_within(object, gap.offset, START_OF_A_PACKED_FILE)?;
    if start.is_some_and(|start| starts_like_a_packed_file(&start)) {
        unpacked_as_the_format_defines(object, gap, None, context)
    } else {
        Ok(scanned_by_debar_alone(gap))
    }
}

pub fn scanned_and_unpacked_where_whole<'o>(
    object: &Object<'o>,
    window: ObjectWindow,
    context: &ModuleContext,
) -> Result<ModuleOutput<'o>, ModuleError> {
    let start = read_within(object, window.offset, START_OF_A_PACKED_FILE)?;
    if !start.is_some_and(|start| starts_like_a_packed_file(&start)) {
        return Ok(scanned_by_debar_alone(window));
    }
    let owed = context.content_owed();
    let mut production = context.produce()?;
    let inflated = inflate(object, window, most_written(context), production.as_mut())?;
    if inflated.end != StreamEnd::AtItsOwnEnd
        || production.length() <= LARGEST_OBJECT_LEFT_UNSCANNED
    {
        released_unfinished(production);
        owed.was_never_of_this_format("bytes that only start like a packed file");
        return Ok(scanned_by_debar_alone(window));
    }
    Ok(inflated_part(
        owed,
        production,
        inflated,
        FoundBy::DebarAlone,
        context,
    ))
}

fn most_written(context: &ModuleContext) -> u64 {
    context
        .room_to_decode()
        .map_or(u64::MAX, |room| room.saturating_add(1))
}

fn starts_like_a_packed_file(start: &[u8]) -> bool {
    matches!(start, [method, check, ..]
        if method & 0x0f == 8 && u16::from_be_bytes([*method, *check]).is_multiple_of(31))
}
