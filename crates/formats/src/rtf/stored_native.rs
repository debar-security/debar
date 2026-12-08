use std::fmt;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::decoded_child::LARGEST_WRITE_PAST_A_LIMIT;
use crate::limits::Limit;
use crate::module::ModuleError;

const PIECE_BOOKKEEPING_BYTES: u64 = 128;

#[derive(Debug, Default)]
pub struct ProductionBudget {
    stored_and_not_yet_given: u64,
    group_records: u64,
    handed_on_beyond_its_window: u64,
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
    cut_by: Option<Limit>,
}

#[derive(Default)]
struct Pieces {
    bytes: Vec<Rc<dyn ObjectBytes>>,
    starts: Vec<u64>,
    length: u64,
}

pub enum ChildBytes {
    Kept {
        bytes: Rc<dyn ObjectBytes>,
        held_beyond_the_window: u64,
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
        context.hold_scan_room(self.held());
    }

    pub fn hold_what_a_handed_on_window_keeps_beyond_it(
        &mut self,
        bytes: u64,
        context: &mut ModuleContext,
    ) {
        if self.handed_on_beyond_its_window != bytes {
            self.handed_on_beyond_its_window = bytes;
            context.hold_scan_room(self.held());
        }
    }

    pub fn room_for_group_records(&self, bytes: u64, context: &ModuleContext) -> Result<(), Limit> {
        let needed = bytes.saturating_sub(self.group_records);
        match self.room(context) {
            RoomToKeep::Within { bytes, bound } if bytes < needed => Err(bound),
            RoomToKeep::Within { .. } | RoomToKeep::Unbounded => Ok(()),
        }
    }

    pub fn hold_group_records(&mut self, bytes: u64, context: &mut ModuleContext) {
        self.group_records = bytes;
        context.hold_scan_room(self.held());
    }

    const fn held(&self) -> u64 {
        self.stored_and_not_yet_given
            .saturating_add(self.group_records)
            .saturating_add(self.handed_on_beyond_its_window)
    }

    fn room(&self, context: &ModuleContext) -> RoomToKeep {
        let held = self.held();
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
        let room_to_keep = writer.room();
        let room =
            usize::try_from(room_to_keep.bytes().saturating_sub(bookkeeping)).unwrap_or(usize::MAX);
        let kept = bytes.get(..room.min(bytes.len())).unwrap_or_default();
        if kept.len() < bytes.len()
            && let RoomToKeep::Within { bound, .. } = room_to_keep
        {
            writer.context.reached_silently(bound);
            self.cut_by = Some(bound);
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

    pub const fn cut_by(&self) -> Option<Limit> {
        self.cut_by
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

    pub fn child(
        mut self,
        start: u64,
        length: u64,
        context: &ModuleContext,
    ) -> Result<ChildBytes, ModuleError> {
        self.close_the_open_piece();
        if length == 0 {
            return Ok(ChildBytes::Empty);
        }
        if start
            .checked_add(length)
            .is_none_or(|end| end > self.stored)
        {
            return Ok(ChildBytes::NotKept { length });
        }
        if let [whole] = self.pieces.bytes.as_slice()
            && start == 0
            && length == whole.length()
        {
            return Ok(ChildBytes::Kept {
                bytes: Rc::clone(whole),
                held_beyond_the_window: 0,
            });
        }
        let (pieces, start) = self.pieces.overlapping(start, length);
        let covers_its_pieces = pieces.length == length;
        let held_beyond_the_window = pieces.bookkeeping();
        let window = PiecesWindow {
            pieces,
            start,
            length,
        };
        if covers_its_pieces {
            return Ok(ChildBytes::Kept {
                bytes: Rc::new(window),
                held_beyond_the_window,
            });
        }
        Ok(ChildBytes::Kept {
            bytes: copied_on_its_own(&window, context)?,
            held_beyond_the_window: 0,
        })
    }
}

const COPIED_AT_ONCE: usize = 64 * 1024;

fn copied_on_its_own(
    window: &PiecesWindow,
    context: &ModuleContext,
) -> Result<Rc<dyn ObjectBytes>, ModuleError> {
    let mut production = context.produce()?;
    let mut chunk = vec![0u8; COPIED_AT_ONCE];
    let mut at = 0;
    while at < window.length {
        let wanted = usize::try_from(window.length.saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(COPIED_AT_ONCE);
        let into = chunk.get_mut(..wanted).unwrap_or_default();
        window.read_at(at, into)?;
        production.write(into)?;
        at = at.saturating_add(into.length());
    }
    Ok(production.finished())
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
    fn overlapping(self, start: u64, length: u64) -> (Self, u64) {
        let end = start.saturating_add(length);
        let mut kept = Self::default();
        let mut kept_from = None;
        for (piece, piece_start) in self.bytes.into_iter().zip(self.starts) {
            let piece_end = piece_start.saturating_add(piece.length());
            if piece_end <= start || piece_start >= end {
                continue;
            }
            kept_from.get_or_insert(piece_start);
            kept.add(piece);
        }
        let start_in_kept = start.saturating_sub(kept_from.unwrap_or(start));
        (kept, start_in_kept)
    }

    fn bookkeeping(&self) -> u64 {
        u64::try_from(self.bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(PIECE_BOOKKEEPING_BYTES)
    }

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
