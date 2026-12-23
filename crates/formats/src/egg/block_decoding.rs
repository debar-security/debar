use debar_matching::{ByteWork, SetupWork};
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Crc;

use crate::context::ModuleContext;
use crate::egg::decoder_calls::{BunzipCalls, InflateCalls, called};
use crate::egg::lzma_block;
use crate::egg::records::Block;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

pub const STORED: u8 = 0;
pub const DEFLATE: u8 = 1;
pub const BZIP2: u8 = 2;
pub const LZMA: u8 = 4;
pub const PIECE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    AsTheReferenceReads,
    AsTheFormatStates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEnd {
    WhereItsStreamEnds,
    WithoutItsLastBytes,
    Broken,
    RefusedAtItsStart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockDecoded {
    pub read: ObjectWindow,
    pub produced: u64,
    pub end: BlockEnd,
    pub gives_its_listed_bytes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockOutcome {
    Decoded(BlockDecoded),
    LeftOutUnder(Limit),
}

pub type Take<'t> = &'t mut dyn FnMut(&[u8]) -> Result<(), ModuleError>;

pub struct Produced<'t> {
    take: Take<'t>,
    crc: Crc,
    length: u64,
    most: u64,
}

impl Produced<'_> {
    pub fn more(&mut self, archive: &Object<'_>, bytes: &[u8]) -> Result<(), ModuleError> {
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, bytes.length())?;
        self.crc.update(bytes);
        self.length = self.length.saturating_add(bytes.length());
        (self.take)(bytes)
    }

    pub const fn is_more_than_listed(&self) -> bool {
        self.length > self.most
    }

    pub const fn length(&self) -> u64 {
        self.length
    }
}

pub fn decoded(
    archive: &Object<'_>,
    block: &Block,
    reading: Reading,
    context: &ModuleContext,
    take: Take<'_>,
) -> Result<BlockOutcome, ModuleError> {
    archive
        .work()
        .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    let present = block.data_present_in(archive);
    let Some(packed) = archive.window(present.offset, present.length) else {
        return Ok(BlockOutcome::LeftOutUnder(Limit::DamagedStructure));
    };
    let mut produced = Produced {
        take,
        crc: Crc::new(),
        length: 0,
        most: match reading {
            Reading::AsTheReferenceReads => u64::MAX,
            Reading::AsTheFormatStates => block.unpacked,
        },
    };
    let (taken, end) = match block.method {
        STORED => stored(&packed, &mut produced)?,
        DEFLATE => called(
            &mut InflateCalls::of(&packed),
            &packed,
            reading,
            &mut produced,
        )?,
        BZIP2 => called(
            &mut BunzipCalls::of(&packed),
            &packed,
            reading,
            &mut produced,
        )?,
        LZMA => match lzma_block::decoded(&packed, block.unpacked, context, &mut produced)? {
            Ok(decoded) => decoded,
            Err(limit) => return Ok(BlockOutcome::LeftOutUnder(limit)),
        },
        _ => return Ok(BlockOutcome::LeftOutUnder(Limit::UndecodedCompression)),
    };
    Ok(BlockOutcome::Decoded(BlockDecoded {
        read: ObjectWindow {
            offset: present.offset,
            length: taken,
        },
        produced: produced.length,
        end,
        gives_its_listed_bytes: end == BlockEnd::WhereItsStreamEnds
            && present.length == block.packed
            && produced.length == block.unpacked
            && produced.crc.sum() == block.crc,
    }))
}

fn stored(
    packed: &Object<'_>,
    produced: &mut Produced<'_>,
) -> Result<(u64, BlockEnd), ModuleError> {
    let mut piece = Vec::new();
    let mut at = 0u64;
    while at < packed.length() {
        next_piece(packed, at, &mut piece)?;
        packed.charge_decoded(piece.len())?;
        produced.more(packed, &piece)?;
        at = at.saturating_add(piece.as_slice().length());
    }
    Ok((at, BlockEnd::WhereItsStreamEnds))
}

pub fn next_piece(packed: &Object<'_>, at: u64, piece: &mut Vec<u8>) -> Result<(), InputError> {
    let left = usize::try_from(packed.length().saturating_sub(at)).unwrap_or(usize::MAX);
    piece.resize(left.min(PIECE_BYTES), 0);
    packed.read_at(at, piece)
}
