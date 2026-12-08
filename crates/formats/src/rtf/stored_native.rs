use std::fmt;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::decoded_child::LARGEST_WRITE_PAST_A_LIMIT;
use crate::limits::Limit;
use crate::module::ModuleError;

const PIECE_BOOKKEEPING_BYTES: u64 = 128;
const GROUP_RECORD_BYTES: u64 = 128;

#[derive(Debug, Default)]
pub struct ProductionBudget {
    stored_and_not_yet_given: u64,
    group_records: u64,
}

pub struct Writer<'b, 'c> {
    budget: &'b mut ProductionBudget,
    context: &'b mut ModuleContext<'c>,
    other_holder: Option<&'b mut StoredNative>,
}

#[derive(Default)]
pub struct StoredNative {
    pieces: Pieces,
    open: Option<Box<dyn Production>>,
    stored: u64,
    bookkeeping: u64,
    written: u64,
}

#[derive(Default)]
struct Pieces {
    bytes: Vec<Rc<dyn ObjectBytes>>,
    starts: Vec<u64>,
    length: u64,
}

pub enum ChildBytes {
    Kept(Rc<dyn ObjectBytes>),
    NotKept { length: u64 },
    Empty,
}

impl ProductionBudget {
    pub fn writer<'b, 'c>(
        &'b mut self,
        context: &'b mut ModuleContext<'c>,
        other_holder: Option<&'b mut StoredNative>,
    ) -> Writer<'b, 'c> {
        Writer {
            budget: self,
            context,
            other_holder,
        }
    }

    pub fn released(&mut self, stored: u64, context: &mut ModuleContext) {
        self.stored_and_not_yet_given = self.stored_and_not_yet_given.saturating_sub(stored);
        context.hold_scan_room(self.held());
    }

    pub fn has_room_for_a_group_record(&self, context: &ModuleContext) -> bool {
        self.room(context) >= GROUP_RECORD_BYTES
    }

    pub fn hold_group_records(&mut self, open: u64, context: &mut ModuleContext) {
        self.group_records = open.saturating_mul(GROUP_RECORD_BYTES);
        context.hold_scan_room(self.held());
    }

    const fn held(&self) -> u64 {
        self.stored_and_not_yet_given
            .saturating_add(self.group_records)
    }

    fn room(&self, context: &ModuleContext) -> u64 {
        let held = self.held();
        let within_the_scan = context.room_to_hold();
        let within_a_file = context.largest_file().map(|largest| {
            largest
                .saturating_add(LARGEST_WRITE_PAST_A_LIMIT)
                .saturating_sub(held)
        });
        within_the_scan
            .into_iter()
            .chain(within_a_file)
            .min()
            .unwrap_or(u64::MAX)
    }
}

impl Writer<'_, '_> {
    fn room(&self) -> u64 {
        self.budget.room(self.context)
    }

    pub fn content_dropped(&mut self) {
        self.context.reached_silently(Limit::DamagedStructure);
    }
}

impl fmt::Debug for StoredNative {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredNative")
            .field("pieces", &self.pieces.bytes.len())
            .field("open", &self.open.is_some())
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
        let opening_a_piece = self.open.is_none();
        let bookkeeping = if opening_a_piece {
            PIECE_BOOKKEEPING_BYTES
        } else {
            0
        };
        let room = usize::try_from(writer.room().saturating_sub(bookkeeping)).unwrap_or(usize::MAX);
        let kept = bytes.get(..room.min(bytes.len())).unwrap_or_default();
        if kept.len() < bytes.len() {
            writer.context.reached_silently(Limit::LargestScan);
        }
        if kept.is_empty() {
            return Ok(());
        }
        if opening_a_piece {
            if let Some(other) = writer.other_holder.take() {
                other.close_the_open_piece();
            }
            self.open = Some(writer.context.produce()?);
            self.bookkeeping = self.bookkeeping.saturating_add(bookkeeping);
        }
        if let Some(production) = &mut self.open {
            production.write(kept)?;
        }
        let kept_length = kept.length();
        self.stored = self.stored.saturating_add(kept_length);
        writer.budget.stored_and_not_yet_given = writer
            .budget
            .stored_and_not_yet_given
            .saturating_add(kept_length)
            .saturating_add(bookkeeping);
        let held = writer.budget.held();
        writer.context.hold_scan_room(held);
        Ok(())
    }

    pub const fn holds_the_open_production(&self) -> bool {
        self.open.is_some()
    }

    pub fn close_the_open_piece(&mut self) {
        if let Some(production) = self.open.take() {
            self.pieces.add(production.finished());
        }
    }

    pub const fn written(&self) -> u64 {
        self.written
    }

    pub const fn held(&self) -> u64 {
        self.stored.saturating_add(self.bookkeeping)
    }

    pub fn kept_bytes(&self) -> KeptNative<'_> {
        KeptNative { stored: self }
    }

    pub fn child(mut self, start: u64, length: u64) -> ChildBytes {
        self.close_the_open_piece();
        if length == 0 {
            return ChildBytes::Empty;
        }
        if start
            .checked_add(length)
            .is_none_or(|end| end > self.stored)
        {
            return ChildBytes::NotKept { length };
        }
        if let [whole] = self.pieces.bytes.as_slice()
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
    pub const fn all_written(&self) -> bool {
        self.stored.stored == self.stored.written
    }
}

impl ObjectBytes for KeptNative<'_> {
    fn length(&self) -> u64 {
        self.stored.pieces.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.stored.pieces.read_at(offset, into)
    }
}

impl Pieces {
    fn add(&mut self, piece: Rc<dyn ObjectBytes>) {
        let length = piece.length();
        if length == 0 {
            return;
        }
        self.starts.push(self.length);
        self.bytes.push(piece);
        self.length = self.length.saturating_add(length);
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        let beyond_the_end = || InputError::BeyondTheEnd {
            offset,
            wanted,
            length: self.length,
        };
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond_the_end());
        }
        let first = self
            .starts
            .partition_point(|&start| start <= offset)
            .saturating_sub(1);
        let mut at = offset;
        let mut rest = into;
        for (piece, &start) in self.bytes.iter().zip(&self.starts).skip(first) {
            if rest.is_empty() {
                break;
            }
            let end = start.saturating_add(piece.length());
            let here = usize::try_from(end.saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let (now, later) = rest.split_at_mut(here);
            piece.read_at(at.saturating_sub(start), now)?;
            at = at.saturating_add(now.length());
            rest = later;
        }
        if rest.is_empty() {
            Ok(())
        } else {
            Err(beyond_the_end())
        }
    }
}

struct PiecesWindow {
    pieces: Pieces,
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
        self.pieces.read_at(self.start.saturating_add(offset), into)
    }

    fn start_over(&self) {
        for piece in &self.pieces.bytes {
            piece.start_over();
        }
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        let [whole] = self.pieces.bytes.as_slice() else {
            return None;
        };
        let start = usize::try_from(self.start).ok()?;
        let end = start.checked_add(usize::try_from(self.length).ok()?)?;
        whole.bytes_in_memory()?.get(start..end)
    }
}
