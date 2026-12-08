use std::fmt;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::decoded_child::LARGEST_WRITE_PAST_A_LIMIT;
use crate::module::ModuleError;

#[derive(Debug, Default)]
pub struct ProductionBudget {
    stored_and_not_yet_given: u64,
}

pub struct Writer<'b, 'c> {
    budget: &'b mut ProductionBudget,
    context: &'b mut ModuleContext<'c>,
}

#[derive(Default)]
pub struct StoredNative {
    pieces: Vec<Rc<dyn ObjectBytes>>,
    open: Option<Box<dyn Production>>,
    stored: u64,
    written: u64,
}

pub enum ChildBytes {
    Kept(Rc<dyn ObjectBytes>),
    NotKept { length: u64 },
    Empty,
}

impl ProductionBudget {
    pub fn writer<'b, 'c>(&'b mut self, context: &'b mut ModuleContext<'c>) -> Writer<'b, 'c> {
        Writer {
            budget: self,
            context,
        }
    }

    pub fn released(&mut self, stored: u64) {
        self.stored_and_not_yet_given = self.stored_and_not_yet_given.saturating_sub(stored);
    }
}

impl Writer<'_, '_> {
    fn room(&self) -> u64 {
        self.context
            .room_to_decode()
            .map_or(u64::MAX, |room| {
                room.saturating_add(LARGEST_WRITE_PAST_A_LIMIT)
            })
            .saturating_sub(self.budget.stored_and_not_yet_given)
    }
}

impl fmt::Debug for StoredNative {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredNative")
            .field("pieces", &self.pieces.len())
            .field("stored", &self.stored)
            .field("written", &self.written)
            .finish_non_exhaustive()
    }
}

impl StoredNative {
    pub fn write(&mut self, bytes: &[u8], writer: &mut Writer<'_, '_>) -> Result<(), ModuleError> {
        let length = bytes.length();
        let kept_whole_so_far = self.stored == self.written;
        self.written = self.written.saturating_add(length);
        if !kept_whole_so_far || bytes.is_empty() {
            return Ok(());
        }
        let room = usize::try_from(writer.room()).unwrap_or(usize::MAX);
        let kept = bytes.get(..room.min(bytes.len())).unwrap_or_default();
        if kept.is_empty() {
            return Ok(());
        }
        let production = match &mut self.open {
            Some(production) => production,
            None => self.open.insert(writer.context.produce()?),
        };
        production.write(kept)?;
        let kept_length = kept.length();
        self.stored = self.stored.saturating_add(kept_length);
        writer.budget.stored_and_not_yet_given = writer
            .budget
            .stored_and_not_yet_given
            .saturating_add(kept_length);
        Ok(())
    }

    pub fn pause(&mut self) {
        if let Some(production) = self.open.take() {
            self.pieces.push(production.finished());
        }
    }

    pub const fn written(&self) -> u64 {
        self.written
    }

    pub const fn stored(&self) -> u64 {
        self.stored
    }

    pub fn kept_bytes(&self) -> KeptNative<'_> {
        KeptNative { stored: self }
    }

    pub fn child(mut self, start: u64, length: u64) -> ChildBytes {
        self.pause();
        if length == 0 {
            return ChildBytes::Empty;
        }
        if start
            .checked_add(length)
            .is_none_or(|end| end > self.stored)
        {
            return ChildBytes::NotKept { length };
        }
        if let [whole] = self.pieces.as_slice()
            && start == 0
            && length == whole.length()
        {
            return ChildBytes::Kept(Rc::clone(whole));
        }
        ChildBytes::Kept(Rc::new(PiecesWindow {
            pieces: self.pieces,
            start,
            length,
        }))
    }
}

pub struct KeptNative<'s> {
    stored: &'s StoredNative,
}

impl KeptNative<'_> {
    pub fn all_written(&self) -> bool {
        self.stored.stored == self.stored.written
    }
}

impl ObjectBytes for KeptNative<'_> {
    fn length(&self) -> u64 {
        self.stored.stored
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        read_across(&self.stored.pieces, offset, into)
    }
}

struct PiecesWindow {
    pieces: Vec<Rc<dyn ObjectBytes>>,
    start: u64,
    length: u64,
}

impl ObjectBytes for PiecesWindow {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        read_across(&self.pieces, self.start.saturating_add(offset), into)
    }

    fn start_over(&self) {
        for piece in &self.pieces {
            piece.start_over();
        }
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        let [whole] = self.pieces.as_slice() else {
            return None;
        };
        let start = usize::try_from(self.start).ok()?;
        let end = start.checked_add(usize::try_from(self.length).ok()?)?;
        whole.bytes_in_memory()?.get(start..end)
    }
}

fn read_across(
    pieces: &[Rc<dyn ObjectBytes>],
    offset: u64,
    into: &mut [u8],
) -> Result<(), InputError> {
    let wanted = into.length();
    let mut piece_start = 0u64;
    let mut at = offset;
    let mut rest = into;
    for piece in pieces {
        let piece_end = piece_start.saturating_add(piece.length());
        if !rest.is_empty() && at < piece_end {
            let within = at.saturating_sub(piece_start);
            let here = usize::try_from(piece_end.saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let (now, later) = rest.split_at_mut(here);
            piece.read_at(within, now)?;
            at = at.saturating_add(now.length());
            rest = later;
        }
        piece_start = piece_end;
    }
    if rest.is_empty() {
        Ok(())
    } else {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted,
            length: piece_start,
        })
    }
}
