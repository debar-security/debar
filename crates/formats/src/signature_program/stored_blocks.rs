use crate::limits::Limit;
use crate::program_buffers::ProgramBuffer;

use super::{ByteWork, ProgramLimit, Run, RunStop, malformed, stopped_by_the_store};

const SMALLEST_BLOCK_SHIFT: u32 = 4;
const PAGE_SHIFT: u32 = 12;
const LARGEST_BLOCK_SHIFT: u32 = 31;
const BLOCK_SIZES: usize = 32;
const LINK_BYTES: usize = 8;
const BLOCK_WORK: u64 = 4;
const HALVING_WORK: u64 = 2;
const ZERO_PIECE: usize = 4_096;
static ZEROS: [u8; ZERO_PIECE] = [0; ZERO_PIECE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub buffer: ProgramBuffer,
    pub at: u32,
}

impl Block {
    pub fn moved(self, by: u64) -> Result<Self, RunStop> {
        let by = u32::try_from(by).map_err(|_| malformed())?;
        Ok(Self {
            buffer: self.buffer,
            at: self.at.checked_add(by).ok_or_else(malformed)?,
        })
    }

    pub fn read(self, run: &Run<'_>, into: &mut [u8]) -> Result<(), RunStop> {
        run.memory
            .store()
            .read(self.buffer, self.at, into)
            .map_err(stopped_by_the_store)
    }

    pub fn write(self, run: &Run<'_>, bytes: &[u8]) -> Result<(), RunStop> {
        run.memory
            .store()
            .write(self.buffer, self.at, bytes)
            .map_err(stopped_by_the_store)
    }

    pub fn zero(self, run: &mut Run<'_>, bytes: u64) -> Result<(), RunStop> {
        run.charge_bytes(ByteWork::TableWrite, bytes)?;
        let mut done = 0u64;
        while done < bytes {
            let left = usize::try_from(bytes.saturating_sub(done)).unwrap_or(ZERO_PIECE);
            let piece = ZEROS.get(..left.min(ZERO_PIECE)).ok_or_else(malformed)?;
            self.moved(done)?.write(run, piece)?;
            done = done.saturating_add(u64::try_from(piece.len()).map_err(|_| malformed())?);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSize(u32);

impl BlockSize {
    pub fn holding(bytes: u64) -> Result<Self, RunStop> {
        let shift = bytes
            .checked_next_power_of_two()
            .map_or(u32::MAX, u64::trailing_zeros)
            .max(SMALLEST_BLOCK_SHIFT);
        if shift > LARGEST_BLOCK_SHIFT {
            return Err(RunStop::Limit(ProgramLimit::Buffers(Limit::ProgramBuffers)));
        }
        Ok(Self(shift))
    }

    pub fn from_shift(shift: u32) -> Self {
        Self(shift)
    }

    pub fn shift(self) -> u32 {
        self.0
    }

    pub fn bytes(self) -> u64 {
        1u64.checked_shl(self.0).unwrap_or(0)
    }

    fn index(self) -> usize {
        usize::try_from(self.0).unwrap_or(usize::MAX)
    }
}

#[derive(Default)]
pub struct StoredBlocks {
    free: [Option<Block>; BLOCK_SIZES],
}

impl StoredBlocks {
    pub fn take(&mut self, run: &mut Run<'_>, wanted: BlockSize) -> Result<Block, RunStop> {
        run.charge_work(BLOCK_WORK)?;
        let free = self
            .free
            .iter()
            .enumerate()
            .skip(wanted.index())
            .find_map(|(shift, block)| block.map(|block| (shift, block)));
        let (mut held, block) = if let Some((shift, block)) = free {
            let next = linked_from(run, block)?;
            *self.free.get_mut(shift).ok_or_else(malformed)? = next;
            (u32::try_from(shift).map_err(|_| malformed())?, block)
        } else {
            let shift = wanted.shift().max(PAGE_SHIFT);
            let length = u32::try_from(BlockSize(shift).bytes()).map_err(|_| malformed())?;
            let buffer = run.memory.take_store_buffer(length)?;
            (shift, Block { buffer, at: 0 })
        };
        while held > wanted.shift() {
            run.charge_work(HALVING_WORK)?;
            held = held.saturating_sub(1);
            let half = BlockSize(held);
            self.put_back(run, block.moved(half.bytes())?, half)?;
        }
        Ok(block)
    }

    pub fn give_back(
        &mut self,
        run: &mut Run<'_>,
        block: Block,
        size: BlockSize,
    ) -> Result<(), RunStop> {
        run.charge_work(BLOCK_WORK)?;
        self.put_back(run, block, size)
    }

    fn put_back(&mut self, run: &Run<'_>, block: Block, size: BlockSize) -> Result<(), RunStop> {
        let first = self.free.get_mut(size.index()).ok_or_else(malformed)?;
        let link = first.map_or(0, |next| {
            (u64::from(next.buffer.0).saturating_add(1) << 32) | u64::from(next.at)
        });
        block.write(run, &link.to_le_bytes())?;
        *first = Some(block);
        Ok(())
    }
}

fn linked_from(run: &Run<'_>, block: Block) -> Result<Option<Block>, RunStop> {
    let mut link = [0u8; LINK_BYTES];
    block.read(run, &mut link)?;
    let link = u64::from_le_bytes(link);
    let Some(buffer) = (link >> 32).checked_sub(1) else {
        return Ok(None);
    };
    Ok(Some(Block {
        buffer: ProgramBuffer(u32::try_from(buffer).map_err(|_| malformed())?),
        at: u32::try_from(link & u64::from(u32::MAX)).map_err(|_| malformed())?,
    }))
}
