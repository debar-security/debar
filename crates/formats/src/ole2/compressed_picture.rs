use std::cell::RefCell;

use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, WhereItLies};
use crate::byte_store::{StoreError, released_unfinished};
use crate::context::ModuleContext;
use crate::decoding::{Decoding, Filled};
use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::{Object, Regenerable};
use crate::zlib_stream::ZlibStream;

const PIECE_BYTES: usize = 16 * 1024;
const HELD_BESIDE_A_PICTURE: u64 = 256;
const SHARE_OF_THE_ROOM_ONE_PICTURE_MAY_FILL: u64 = 4;

pub struct Inflated {
    pub length: u64,
    pub compressed_length: u64,
    pub is_whole: bool,
}

pub struct CompressedPicture<'o> {
    compressed: Object<'o>,
    read_through: Option<Object<'o>>,
    length: u64,
    reading: RefCell<Option<Reading<'o>>>,
    memory: BoundedMemory,
    accounts: Option<Accounts>,
    _held: ChargedRoom,
}

enum Reading<'o> {
    Inflating(Box<Inflating<'o>>),
    Whole { bytes: Vec<u8>, _held: ChargedRoom },
}

struct Inflating<'o> {
    stream: ZlibStream<'o>,
    at: u64,
}

pub fn inflated_to_its_end(
    compressed: &Object<'_>,
    context: &mut ModuleContext,
) -> Result<Result<Inflated, Limit>, InputError> {
    let largest = context.room_to_decode().unwrap_or(u64::MAX);
    let mut stream = ZlibStream::new(compressed.clone());
    let mut piece = vec![0u8; PIECE_BYTES];
    let mut length = 0u64;
    loop {
        let filled = filled_and_charged(&mut stream, compressed, &mut piece)?;
        length = length.saturating_add(u64::try_from(filled.written).unwrap_or(u64::MAX));
        if length > largest
            && let Err(limit) = context.admit_a_declared_size(Some(length))
        {
            return Ok(Err(limit));
        }
        if filled.decoding != Decoding::Going {
            return Ok(Ok(Inflated {
                length,
                compressed_length: stream.bytes_taken(),
                is_whole: filled.decoding == Decoding::Ended,
            }));
        }
    }
}

fn filled_and_charged(
    stream: &mut ZlibStream<'_>,
    compressed: &Object<'_>,
    into: &mut [u8],
) -> Result<Filled, InputError> {
    let filled = stream.fill(into)?;
    compressed.charge_decoded(filled.written)?;
    Ok(filled)
}

impl<'o> CompressedPicture<'o> {
    pub fn of(
        holder: &Object<'o>,
        data_at: u64,
        inflated: &Inflated,
        context: &ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        let Some(lies_in_its_holder) = holder.window(data_at, inflated.compressed_length) else {
            return Ok(None);
        };
        let (compressed, read_through) = if holder.waits_holding_only_its_place() {
            (lies_in_its_holder, Some(holder.clone()))
        } else {
            (copied(&lies_in_its_holder, context)?, None)
        };
        let memory = context.regenerated_reading();
        let held = memory
            .room_for(HELD_BESIDE_A_PICTURE)
            .ok_or(ModuleError::Store(StoreError::Refused(
                Limit::RegeneratedReadingMemory,
            )))?;
        Ok(Some(Self {
            compressed,
            read_through,
            length: inflated.length,
            reading: RefCell::new(None),
            memory: memory.clone(),
            accounts: context.accounts().cloned(),
            _held: held,
        }))
    }
}

fn copied<'o>(compressed: &Object<'_>, context: &ModuleContext) -> Result<Object<'o>, ModuleError> {
    let mut production = context.produce()?;
    let mut piece = vec![0u8; PIECE_BYTES];
    let mut at = 0u64;
    while at < compressed.length() {
        let left = compressed.length().saturating_sub(at);
        let now = usize::try_from(left).unwrap_or(usize::MAX).min(PIECE_BYTES);
        let fresh = piece.get_mut(..now).unwrap_or_default();
        let written = compressed
            .read_again_at(at, fresh)
            .map_err(ModuleError::Input)
            .and_then(|()| production.write(fresh).map_err(ModuleError::Store));
        if let Err(error) = written {
            released_unfinished(production);
            return Err(error);
        }
        at = at.saturating_add(fresh.length());
    }
    Ok(Object::kept(production.finished(), compressed.work()))
}

impl ObjectBytes for CompressedPicture<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        let beyond_the_end = InputError::BeyondTheEnd {
            offset,
            wanted,
            length: self.length,
        };
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond_the_end);
        }
        let mut kept = self.reading.borrow_mut();
        let reading = match kept.take() {
            Some(Reading::Inflating(inflating)) if inflating.at > offset => {
                self.whole_or_started_over()?
            }
            Some(reading) => reading,
            None => Reading::Inflating(self.started_over()),
        };
        let is_filled = match kept.insert(reading) {
            Reading::Whole { bytes, .. } => return bytes.as_slice().read_at(offset, into),
            Reading::Inflating(inflating) => {
                inflating.has_passed_over_all_before(offset, &self.compressed)?
                    && inflating.fills(into, &self.compressed)?
            }
        };
        if is_filled {
            Ok(())
        } else {
            Err(beyond_the_end)
        }
    }
}

impl<'o> CompressedPicture<'o> {
    fn started_over(&self) -> Box<Inflating<'o>> {
        Box::new(Inflating {
            stream: ZlibStream::new(self.compressed.clone()),
            at: 0,
        })
    }

    fn whole_or_started_over(&self) -> Result<Reading<'o>, InputError> {
        let mut inflating = self.started_over();
        let most_held =
            self.memory.most().unwrap_or(u64::MAX) / SHARE_OF_THE_ROOM_ONE_PICTURE_MAY_FILL;
        let room = usize::try_from(self.length)
            .ok()
            .filter(|_| self.length <= most_held)
            .zip(self.memory.room_for(self.length));
        let Some((length, held)) = room else {
            return Ok(Reading::Inflating(inflating));
        };
        let mut bytes = vec![0u8; length];
        if inflating.fills(&mut bytes, &self.compressed)? {
            Ok(Reading::Whole { bytes, _held: held })
        } else {
            Ok(Reading::Inflating(self.started_over()))
        }
    }
}

impl Inflating<'_> {
    fn has_passed_over_all_before(
        &mut self,
        offset: u64,
        compressed: &Object<'_>,
    ) -> Result<bool, InputError> {
        let mut passed_over = Vec::new();
        while self.at < offset {
            let left = usize::try_from(offset.saturating_sub(self.at))
                .unwrap_or(usize::MAX)
                .min(PIECE_BYTES);
            passed_over.resize(left, 0);
            if !self.fills(&mut passed_over, compressed)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn fills(&mut self, into: &mut [u8], compressed: &Object<'_>) -> Result<bool, InputError> {
        let filled = filled_and_charged(&mut self.stream, compressed, into)?;
        self.at = self
            .at
            .saturating_add(u64::try_from(filled.written).unwrap_or(u64::MAX));
        Ok(filled.written == into.len())
    }
}

impl Regenerable for CompressedPicture<'_> {
    fn release_reading_state(&self) {
        *self.reading.borrow_mut() = None;
        if let Some(holder) = &self.read_through {
            holder.release_reading_state();
        }
    }

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn where_it_lies(&self) -> Option<Box<WhereItLies>> {
        let accounts = self.accounts.as_ref()?;
        Some(Box::new(WhereItLies::noted_in(Some(accounts))))
    }
}

#[cfg(test)]
mod tests;
