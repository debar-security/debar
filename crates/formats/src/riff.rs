use debar_image::{EngineFeature, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::facts::Fact;
use crate::formats::Format;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, PartSource, Stage,
    nothing_left_unopened,
};
use crate::object::Object;
use crate::read_ahead::ReadAhead;
use crate::where_it_ends::WhereItEnds;

pub struct RiffFiles;

pub static RIFF_FILES: RiffFiles = RiffFiles;

pub const FORMAT: Format = Format {
    name: "riff",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&RIFF_FILES],
    ends: WhereItEnds::NotTold {
        because: "nothing in a RIFF file is opened, and what follows one is matched with it",
    },
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Riff];
const READ_AT_ONCE: u64 = 4096;
const FILE_HEADER_BYTES: u64 = 12;
const CHUNK_HEADER_BYTES: u64 = 8;
const GROUP_HEADER_BYTES: u64 = 12;
const GROUP_NAME_BYTES: usize = 4;
const BYTES_LOOKED_AT: usize = 12;
const MOST_GROUPS_IN_A_ROW: u32 = 999;
const CURSOR_HEADER_BYTES: u32 = 36;
const UNITS_FOR_A_CHUNK: u64 = 2;

impl FormatModule for RiffFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet { listed_as: "RIFF" }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::OtherRiff,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(AnimatedCursor {
            unread: Some(object),
        }))
    }
}

struct AnimatedCursor<'o> {
    unread: Option<Object<'o>>,
}

impl<'o> PartSource<'o> for AnimatedCursor<'o> {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(object) = self.unread.take() else {
            return Ok(None);
        };
        Ok(holds_a_cursor_header_of_another_size(object)?
            .then_some(ModuleOutput::Fact(Fact::CursorHeaderOfAnotherSize)))
    }
}

#[derive(Clone, Copy)]
enum SizesStated {
    LowestByteFirst,
    HighestByteFirst,
}

impl SizesStated {
    const fn size(self, stored: [u8; 4]) -> u32 {
        match self {
            Self::LowestByteFirst => u32::from_le_bytes(stored),
            Self::HighestByteFirst => u32::from_be_bytes(stored),
        }
    }
}

fn holds_a_cursor_header_of_another_size(object: Object<'_>) -> Result<bool, InputError> {
    let length = object.length();
    let mut file = ReadAhead::of(object, READ_AT_ONCE);
    file.refill(0)?;
    let sizes = match file.as_much_as_is_held(0) {
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'A',
            b'C',
            b'O',
            b'N',
            ..,
        ] => SizesStated::LowestByteFirst,
        [
            b'R',
            b'I',
            b'F',
            b'X',
            _,
            _,
            _,
            _,
            b'A',
            b'C',
            b'O',
            b'N',
            ..,
        ] => SizesStated::HighestByteFirst,
        _ => return Ok(false),
    };
    let mut at = FILE_HEADER_BYTES;
    let mut groups_in_a_row = 0_u32;
    while at.saturating_add(CHUNK_HEADER_BYTES) <= length {
        file.charge(UNITS_FOR_A_CHUNK)?;
        if file.as_much_as_is_held(at).len() < BYTES_LOOKED_AT {
            file.refill(at)?;
        }
        let Some((header, behind)) = file.as_much_as_is_held(at).split_first_chunk() else {
            return Ok(false);
        };
        let [tag @ .., a, b, c, d]: [u8; 8] = *header;
        let size = sizes.size([a, b, c, d]);
        match &tag {
            b"anih" if size != CURSOR_HEADER_BYTES => return Ok(true),
            b"RIFF" | b"RIFX" => return Ok(false),
            b"LIST" | b"PROP" | b"FORM" | b"CAT " => {
                groups_in_a_row = groups_in_a_row.saturating_add(1);
                if behind.len() < GROUP_NAME_BYTES || groups_in_a_row > MOST_GROUPS_IN_A_ROW {
                    return Ok(false);
                }
                at = at.saturating_add(GROUP_HEADER_BYTES);
            }
            _ => {
                groups_in_a_row = 0;
                at = at
                    .saturating_add(CHUNK_HEADER_BYTES)
                    .saturating_add(u64::from(size))
                    .saturating_add(u64::from(size & 1));
            }
        }
    }
    Ok(false)
}
