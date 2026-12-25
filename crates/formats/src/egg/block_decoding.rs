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
const DEFLATE: u8 = 1;
const BZIP2: u8 = 2;
const LZMA: u8 = 4;
pub const PIECE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodOfTheReference {
    Stored,
    Deflate,
    Bzip2,
}

impl MethodOfTheReference {
    pub const fn of(block: &Block) -> Option<Self> {
        match block.method {
            STORED => Some(Self::Stored),
            DEFLATE => Some(Self::Deflate),
            BZIP2 => Some(Self::Bzip2),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MethodOfTheFormat {
    TheReferenceHasToo(MethodOfTheReference),
    Lzma,
}

impl MethodOfTheFormat {
    fn of(block: &Block) -> Option<Self> {
        match block.method {
            LZMA => Some(Self::Lzma),
            _ => MethodOfTheReference::of(block).map(Self::TheReferenceHasToo),
        }
    }
}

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

impl<'t> Produced<'t> {
    fn at_most(most: u64, take: Take<'t>) -> Self {
        Self {
            take,
            crc: Crc::new(),
            length: 0,
            most,
        }
    }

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

pub fn as_the_reference_decodes_it(
    archive: &Object<'_>,
    block: &Block,
    method: MethodOfTheReference,
    take: Take<'_>,
) -> Result<Option<BlockDecoded>, ModuleError> {
    archive
        .work()
        .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    let Some(packed) = PackedBytes::of(block, archive) else {
        return Ok(None);
    };
    let mut produced = Produced::at_most(u64::MAX, take);
    let (taken, end) = by_a_method_of_the_reference(
        &packed.bytes,
        method,
        Reading::AsTheReferenceReads,
        &mut produced,
    )?;
    Ok(Some(packed.gave(block, taken, end, &produced)))
}

pub fn as_the_format_states_it(
    archive: &Object<'_>,
    block: &Block,
    context: &ModuleContext,
    take: Take<'_>,
) -> Result<BlockOutcome, ModuleError> {
    let Some(method) = MethodOfTheFormat::of(block) else {
        return Ok(BlockOutcome::LeftOutUnder(Limit::UndecodedCompression));
    };
    archive
        .work()
        .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
    let Some(packed) = PackedBytes::of(block, archive) else {
        return Ok(BlockOutcome::LeftOutUnder(Limit::DamagedStructure));
    };
    let mut produced = Produced::at_most(block.unpacked, take);
    let (taken, end) = match method {
        MethodOfTheFormat::TheReferenceHasToo(method) => by_a_method_of_the_reference(
            &packed.bytes,
            method,
            Reading::AsTheFormatStates,
            &mut produced,
        )?,
        MethodOfTheFormat::Lzma => {
            match lzma_block::decoded(&packed.bytes, block.unpacked, context, &mut produced)? {
                Ok(decoded) => decoded,
                Err(limit) => return Ok(BlockOutcome::LeftOutUnder(limit)),
            }
        }
    };
    Ok(BlockOutcome::Decoded(
        packed.gave(block, taken, end, &produced),
    ))
}

struct PackedBytes<'o> {
    lie_at: ObjectWindow,
    bytes: Object<'o>,
}

impl<'o> PackedBytes<'o> {
    fn of(block: &Block, archive: &Object<'o>) -> Option<Self> {
        let lie_at = block.data_present_in(archive);
        archive
            .window(lie_at.offset, lie_at.length)
            .map(|bytes| Self { lie_at, bytes })
    }

    fn gave(
        &self,
        block: &Block,
        taken: u64,
        end: BlockEnd,
        produced: &Produced<'_>,
    ) -> BlockDecoded {
        BlockDecoded {
            read: ObjectWindow {
                offset: self.lie_at.offset,
                length: taken,
            },
            produced: produced.length,
            end,
            gives_its_listed_bytes: end == BlockEnd::WhereItsStreamEnds
                && self.lie_at.length == block.packed
                && produced.length == block.unpacked
                && produced.crc.sum() == block.crc,
        }
    }
}

fn by_a_method_of_the_reference(
    packed: &Object<'_>,
    method: MethodOfTheReference,
    reading: Reading,
    produced: &mut Produced<'_>,
) -> Result<(u64, BlockEnd), ModuleError> {
    match method {
        MethodOfTheReference::Stored => stored(packed, produced),
        MethodOfTheReference::Deflate => {
            called(&mut InflateCalls::of(packed), packed, reading, produced)
        }
        MethodOfTheReference::Bzip2 => called(
            &mut BunzipCalls::of(packed, reading),
            packed,
            reading,
            produced,
        ),
    }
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
