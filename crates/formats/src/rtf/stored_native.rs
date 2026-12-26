use std::fmt;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::decoded_child::LARGEST_WRITE_PAST_A_LIMIT;
use crate::limits::Limit;
use crate::module::ModuleError;

const KEPT_UNIT_BYTES: u64 = 160;

#[derive(Debug, Default)]
pub struct ProductionBudget {
    stored_and_not_yet_given: u64,
}

pub struct Writer<'b, 'c> {
    budget: &'b mut ProductionBudget,
    context: &'b mut ModuleContext<'c>,
    other_holder: Option<&'b mut StoredNative>,
}

pub struct StoredNative {
    pieces: Pieces,
    open: Option<Box<dyn Production>>,
    stored: u64,
    written: u64,
    cut_by: Option<Limit>,
}

struct Pieces {
    kept: ChargedList<Piece>,
    length: u64,
}

struct Piece {
    bytes: Rc<dyn ObjectBytes>,
    start: u64,
}

pub enum ChildBytes {
    Kept {
        bytes: Rc<dyn ObjectBytes>,
        kept_beyond_the_window: u64,
    },
    NotKept {
        length: u64,
    },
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
        context.hold_scan_room(self.stored_and_not_yet_given);
    }

    fn room(&self, context: &ModuleContext) -> RoomToKeep {
        let held = self.stored_and_not_yet_given;
        let within_the_scan = context.room_to_hold().map(|bytes| RoomToKeep::Within {
            bytes,
            bound: Limit::LargestScan,
        });
        let within_a_file = context.largest_file().map(|largest| RoomToKeep::Within {
            bytes: largest
                .saturating_add(LARGEST_WRITE_PAST_A_LIMIT)
                .saturating_sub(held),
            bound: Limit::LargestFile,
        });
        within_the_scan
            .into_iter()
            .chain(within_a_file)
            .min_by_key(RoomToKeep::bytes)
            .unwrap_or(RoomToKeep::Unbounded)
    }
}

#[derive(Debug, Clone, Copy)]
enum RoomToKeep {
    Within { bytes: u64, bound: Limit },
    Unbounded,
}

impl RoomToKeep {
    const fn bytes(&self) -> u64 {
        match self {
            Self::Within { bytes, .. } => *bytes,
            Self::Unbounded => u64::MAX,
        }
    }
}

impl Writer<'_, '_> {
    fn room(&self) -> RoomToKeep {
        self.budget.room(self.context)
    }

    pub fn an_empty_native(&self) -> StoredNative {
        StoredNative {
            pieces: Pieces {
                kept: ChargedList::within(self.context.regenerated_reading()),
                length: 0,
            },
            open: None,
            stored: 0,
            written: 0,
            cut_by: None,
        }
    }

    pub fn content_dropped(&mut self) {
        self.context.reached_silently(Limit::DamagedStructure);
    }
}

impl fmt::Debug for StoredNative {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredNative")
            .field("pieces", &self.pieces.kept.len())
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
        let room_to_keep = writer.room();
        let room = usize::try_from(room_to_keep.bytes()).unwrap_or(usize::MAX);
        let kept = bytes.get(..room.min(bytes.len())).unwrap_or_default();
        if kept.len() < bytes.len()
            && let RoomToKeep::Within { bound, .. } = room_to_keep
        {
            self.cut_by_the_bound(bound, writer);
        }
        if kept.is_empty() {
            return Ok(());
        }
        if self.open.is_none() {
            if !self.pieces.room_for_one_more() {
                self.cut_by_the_bound(Limit::RegeneratedReadingMemory, writer);
                return Ok(());
            }
            if let Some(other) = writer.other_holder.take() {
                other.close_the_open_piece();
            }
            self.open = Some(writer.context.produce()?);
        }
        if let Some(production) = &mut self.open {
            production.write(kept)?;
        }
        let kept_length = kept.length();
        self.stored = self.stored.saturating_add(kept_length);
        writer.budget.stored_and_not_yet_given = writer
            .budget
            .stored_and_not_yet_given
            .saturating_add(kept_length);
        let held = writer.budget.stored_and_not_yet_given;
        writer.context.hold_scan_room(held);
        Ok(())
    }

    fn cut_by_the_bound(&mut self, bound: Limit, writer: &mut Writer<'_, '_>) {
        writer.context.reached_silently(bound);
        self.cut_by = Some(bound);
    }

    pub const fn holds_the_open_production(&self) -> bool {
        self.open.is_some()
    }

    pub fn close_the_open_piece(&mut self) {
        if let Some(production) = self.open.take() {
            self.pieces.add(production.finished());
        }
    }

    pub const fn cut_by(&self) -> Option<Limit> {
        self.cut_by
    }

    pub const fn written(&self) -> u64 {
        self.written
    }

    pub const fn held(&self) -> u64 {
        self.stored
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
        if let [whole] = self.pieces.kept.as_slice()
            && start == 0
            && length == whole.bytes.length()
        {
            return ChildBytes::Kept {
                bytes: Rc::clone(&whole.bytes),
                kept_beyond_the_window: 0,
            };
        }
        let kept_beyond_the_window = self.stored.saturating_sub(length);
        ChildBytes::Kept {
            bytes: Rc::new(PiecesWindow {
                pieces: self.pieces,
                start,
                length,
            }),
            kept_beyond_the_window,
        }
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
    fn room_for_one_more(&mut self) -> bool {
        self.kept.room_for_one_more() && self.kept.holds_beside_its_items(KEPT_UNIT_BYTES)
    }

    fn add(&mut self, piece: Rc<dyn ObjectBytes>) {
        let length = piece.length();
        if length == 0 {
            return;
        }
        let start = self.length;
        if self.kept.pushed(Piece {
            bytes: piece,
            start,
        }) {
            self.length = start.saturating_add(length);
        }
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
        let kept = self.kept.as_slice();
        let first = kept
            .partition_point(|piece| piece.start <= offset)
            .saturating_sub(1);
        let mut at = offset;
        let mut rest = into;
        for Piece { bytes, start } in kept.iter().skip(first) {
            if rest.is_empty() {
                break;
            }
            let end = start.saturating_add(bytes.length());
            let here = usize::try_from(end.saturating_sub(at))
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let (now, later) = rest.split_at_mut(here);
            bytes.read_at(at.saturating_sub(*start), now)?;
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
        for piece in self.pieces.kept.as_slice() {
            piece.bytes.start_over();
        }
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        let [Piece { bytes: whole, .. }] = self.pieces.kept.as_slice() else {
            return None;
        };
        let start = usize::try_from(self.start).ok()?;
        let end = start.checked_add(usize::try_from(self.length).ok()?)?;
        whole.bytes_in_memory()?.get(start..end)
    }
}
