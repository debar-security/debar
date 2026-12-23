use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::{ByteWork, SetupWork};
use debar_platform::input::ObjectBytes;
use flate2::Crc;

use crate::arj::bit_window::BitWindow;
use crate::arj::decoding::{Decoding, Ended};
use crate::arj::headers::Member;
use crate::arj::sliding_output::{SlidingOutput, WINDOW_BYTES};
use crate::arj::{fastest_decoder, huffman_decoder};
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;

const UNITS_FOR_THE_WINDOW_AND_TABLES: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Stored,
    Huffman,
    Fastest,
    Unknown,
}

impl Method {
    pub const fn of(member: &Member) -> Self {
        match member.method {
            0 => Self::Stored,
            1..=3 => Self::Huffman,
            4 => Self::Fastest,
            _ => Self::Unknown,
        }
    }
}

pub struct Extracted {
    pub kept: Rc<dyn ObjectBytes>,
    pub decoding: Decoding,
    pub holds_the_listed_file: bool,
}

pub enum Extraction {
    Done(Extracted),
    LeftOutUnder(Limit),
}

pub fn extracted(
    archive: &Object<'_>,
    member: &Member,
    method: Method,
    found_by: FoundBy,
    context: &ModuleContext,
) -> Result<Extraction, ModuleError> {
    let work = archive.work();
    work.charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    work.charge_within_the_budget(UNITS_FOR_THE_WINDOW_AND_TABLES)?;
    let mut history = match context.history(WINDOW_BYTES) {
        Ok(history) => history,
        Err(limit) => return Ok(Extraction::LeftOutUnder(limit)),
    };
    let Some(window) = history.bytes_mut(0..WINDOW_BYTES) else {
        return Ok(Extraction::LeftOutUnder(Limit::LargestDecoderHistory));
    };
    let present = archive
        .length()
        .saturating_sub(member.data_at)
        .min(member.packed_size);
    let Some(packed) = archive.window(member.data_at.min(archive.length()), present) else {
        return Ok(Extraction::LeftOutUnder(Limit::DamagedStructure));
    };
    let mut production = match found_by {
        FoundBy::TheReference => context.produce(),
        FoundBy::DebarAlone => context.produce_beyond_the_reference(),
    }?;
    let mut crc = Crc::new();
    let mut left_to_digest = member.size;
    let mut take = |bytes: &[u8]| -> Result<(), ModuleError> {
        let digested = usize::try_from(left_to_digest)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let digested = bytes.get(..digested).unwrap_or_default();
        work.charge_bytes_within_the_budget(ByteWork::Digested, digested.length())?;
        crc.update(digested);
        left_to_digest = left_to_digest.saturating_sub(digested.length());
        Ok(production.write(bytes)?)
    };
    let bits = BitWindow::over(packed, present, member.packed_size)?;
    let output = SlidingOutput::into(window);
    let decoded = match method {
        Method::Fastest => fastest_decoder::decode(bits, archive, member.size, output, &mut take),
        Method::Huffman | Method::Stored | Method::Unknown => {
            huffman_decoder::decode(bits, archive, member.size, output, &mut take)
        }
    };
    let decoding = match decoded {
        Ok(decoding) => decoding,
        Err(ModuleError::Store(StoreError::Refused(limit))) => {
            return Ok(Extraction::LeftOutUnder(limit));
        }
        Err(failure) => return Err(failure),
    };
    Ok(Extraction::Done(Extracted {
        holds_the_listed_file: decoding.ended == Ended::WhereDeclared
            && left_to_digest == 0
            && crc.sum() == member.crc,
        kept: production.finished(),
        decoding,
    }))
}
