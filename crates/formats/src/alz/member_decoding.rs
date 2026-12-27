use std::rc::Rc;

use debar_matching::SetupWork;
use debar_platform::input::ObjectBytes;

use crate::accounts::{DecodingEnd, WhereItLies};
use crate::alz::decoded_output::DecodedOutput;
use crate::alz::records::{BZIP2, DEFLATE, Member};
use crate::alz::{bzip2_member, deflate_member};
use crate::context::ModuleContext;
use crate::kept_output::KeptOutput;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    AsTheReferenceReads,
    AsTheFormatStates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    Whole,
    Broken,
    BeyondTheRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamRead {
    pub read: u64,
    pub end: StreamEnd,
}

pub struct MemberDecoded {
    pub kept: Option<Rc<dyn ObjectBytes>>,
    pub lies: WhereItLies,
    pub length: u64,
    pub wanted: u64,
    pub end: StreamEnd,
    pub is_proved: bool,
    pub refused: Option<Limit>,
}

impl MemberDecoded {
    pub const fn ended(&self) -> DecodingEnd {
        if self.is_proved {
            DecodingEnd::WhereTheFormatEndsIt
        } else {
            DecodingEnd::BeforeIt
        }
    }
}

pub fn decoded(
    archive: &Object<'_>,
    member: &Member,
    reading: Reading,
    room: u64,
    context: &ModuleContext,
) -> Result<MemberDecoded, ModuleError> {
    archive
        .work()
        .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    let data = member.data_in(archive);
    let kept = KeptOutput::into(match reading {
        Reading::AsTheReferenceReads => context.produce(),
        Reading::AsTheFormatStates => context.produce_beyond_the_reference(),
    })?;
    let mut output = DecodedOutput::within(room, kept);
    let packed = archive.window(data.offset, data.length);
    let stream = match (packed, member.method) {
        (Some(packed), DEFLATE) => deflate_member::decoded(&packed, reading, &mut output)?,
        (Some(packed), BZIP2) => bzip2_member::decoded(&packed, reading, &mut output)?,
        (Some(_) | None, _) => StreamRead {
            read: 0,
            end: StreamEnd::Broken,
        },
    };
    let is_proved = stream.end == StreamEnd::Whole
        && data.length == member.packed
        && output.gives(member.unpacked, member.crc);
    let wanted = output.wanted();
    let kept = output.into_kept();
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(ObjectWindow {
        offset: data.offset,
        length: stream.read.min(data.length),
    });
    Ok(MemberDecoded {
        length: kept.length(),
        refused: kept.refused(),
        wanted,
        lies,
        end: stream.end,
        is_proved,
        kept: if kept.length() == 0 {
            kept.dropped();
            None
        } else {
            kept.finished()
        },
    })
}
