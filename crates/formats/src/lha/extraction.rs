use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::SetupWork;
use debar_platform::input::ObjectBytes;

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::context::ModuleContext;
use crate::lha::bit_input::{BitInput, PastTheEnd};
use crate::lha::crc16::Crc16;
use crate::lha::headers::Header;
use crate::lha::methods::Packed;
use crate::lha::sliding_output::SlidingOutput;
use crate::lha::stopped::Stopped;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow, PartBytes};
use crate::object::Object;

const BYTES_DIGESTED_AT_ONCE: u64 = 16 * 1024;
const BYTES_DIGESTED_FOR_A_UNIT: u64 = 4;
const WINDOW_BYTES_FOR_A_UNIT: u64 = 256;
const ORDINARY_BYTES_LEFT_OVER: u64 = 2;

pub struct Unpacked {
    kept: Rc<dyn ObjectBytes>,
    read: ObjectWindow,
    left_over: ObjectWindow,
    pub ended: Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    WholeAndProved,
    WholeButUnproved,
    WhereTheInputEnds,
    AtDamage,
}

pub enum Extraction {
    Unpacked(Unpacked),
    LeftOutUnder(Limit),
}

pub fn unpacked(
    archive: &Object<'_>,
    header: &Header,
    packed: Packed,
    past_the_end: PastTheEnd,
    found_by: FoundBy,
    context: &ModuleContext,
) -> Result<Extraction, ModuleError> {
    let work = archive.work();
    let window_bytes = 1usize.checked_shl(packed.window_bits()).unwrap_or(0);
    work.charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    work.charge_within_the_budget(
        u64::try_from(window_bytes).unwrap_or(u64::MAX) / WINDOW_BYTES_FOR_A_UNIT,
    )?;
    let mut history = match context.history(window_bytes) {
        Ok(history) => history,
        Err(limit) => return Ok(Extraction::LeftOutUnder(limit)),
    };
    let Some(window) = history.bytes_mut(0..window_bytes) else {
        return Ok(Extraction::LeftOutUnder(Limit::LargestDecoderHistory));
    };
    let data = header.data_in(archive);
    let Some(compressed) = archive.window(data.offset, data.length) else {
        return Ok(Extraction::LeftOutUnder(Limit::DamagedStructure));
    };
    let mut production = match found_by {
        FoundBy::TheReference => context.produce(),
        FoundBy::DebarAlone => context.produce_beyond_the_reference(),
    }?;
    let mut crc = Crc16::default();
    let mut take = |bytes: &[u8]| -> Result<(), ModuleError> {
        crc.update(bytes);
        Ok(production.write(bytes)?)
    };
    let mut input = BitInput::over(compressed, past_the_end);
    let mut output = SlidingOutput::of(
        header.size,
        window,
        packed.units_for_a_command(),
        &mut take,
        work.clone(),
    );
    let decoded = packed
        .decode(&mut input, &mut output, &work)
        .and_then(|()| output.last_bytes_handed_on());
    let ended = match decoded {
        Ok(()) if crc.value() == header.crc => Ended::WholeAndProved,
        Ok(()) => Ended::WholeButUnproved,
        Err(Stopped::AtTheEndOfTheInput) => Ended::WhereTheInputEnds,
        Err(Stopped::AtDamage) => Ended::AtDamage,
        Err(Stopped::By(failure)) => return Err(failure),
    };
    let taken = input.bytes_taken().min(data.length);
    Ok(Extraction::Unpacked(Unpacked {
        kept: production.finished(),
        read: ObjectWindow {
            offset: data.offset,
            length: taken,
        },
        left_over: ObjectWindow {
            offset: data.offset.saturating_add(taken),
            length: data.length.saturating_sub(taken),
        },
        ended,
    }))
}

impl Unpacked {
    pub fn length(&self) -> u64 {
        self.kept.length()
    }

    pub fn lies(&self, context: &ModuleContext) -> WhereItLies {
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(self.read);
        if self.left_over.length <= ORDINARY_BYTES_LEFT_OVER {
            lies.ends_beside(self.left_over);
        }
        lies
    }

    pub fn into_bytes<'o>(self, context: &ModuleContext) -> PartBytes<'o> {
        PartBytes::Decoded {
            from: ReadFrom::TheObject(Box::new(self.lies(context))),
            kept: self.kept,
            ended: match self.ended {
                Ended::WholeAndProved | Ended::WholeButUnproved => {
                    DecodingEnd::WhereTheFormatEndsIt
                }
                Ended::WhereTheInputEnds | Ended::AtDamage => DecodingEnd::BeforeIt,
            },
        }
    }
}

pub fn crc_of(archive: &Object<'_>, window: ObjectWindow) -> Result<u16, ModuleError> {
    let mut crc = Crc16::default();
    let mut piece = Vec::new();
    let mut at = window.offset;
    while at < window.end() {
        let length = window.end().saturating_sub(at).min(BYTES_DIGESTED_AT_ONCE);
        archive
            .work()
            .charge_within_the_budget(length.div_ceil(BYTES_DIGESTED_FOR_A_UNIT))?;
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        archive.read_at(at, &mut piece)?;
        crc.update(&piece);
        at = at.saturating_add(length);
    }
    Ok(crc.value())
}
