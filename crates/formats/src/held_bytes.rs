use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, StoreError, write_within};

const PIECE_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProducedBytesHeld(Rc<HeldCounts>);

#[derive(Debug, Default, PartialEq, Eq)]
struct HeldCounts {
    now: Cell<u64>,
    most: Cell<u64>,
    refusals_unanswered: Cell<u64>,
    refused_ever: Cell<bool>,
}

impl ProducedBytesHeld {
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0.now.get()
    }

    #[must_use]
    pub fn most_bytes(&self) -> u64 {
        self.0.most.get()
    }

    pub fn refuses_room(&self) {
        self.0.refused_ever.set(true);
        self.refuse(1);
    }

    #[must_use]
    pub fn take_any_refusal_unanswered(&self) -> bool {
        self.0.refusals_unanswered.take() > 0
    }

    pub(crate) fn refused_ever(&self) -> bool {
        self.0.refused_ever.get()
    }

    pub(crate) fn a_refusal_is_answered(&self) {
        let unanswered = self.0.refusals_unanswered.get();
        self.0.refusals_unanswered.set(unanswered.saturating_sub(1));
    }

    fn refuse(&self, times: u64) {
        let unanswered = self.0.refusals_unanswered.get();
        self.0
            .refusals_unanswered
            .set(unanswered.saturating_add(times));
    }

    fn charge(&self, bytes: u64) {
        let now = self.0.now.get().saturating_add(bytes);
        self.0.now.set(now);
        self.0.most.set(self.0.most.get().max(now));
    }

    fn release(&self, bytes: u64) {
        self.0.now.set(self.0.now.get().saturating_sub(bytes));
    }
}

#[must_use]
pub fn bytes_held_by(buffer: &Vec<u8>) -> u64 {
    u64::try_from(buffer.capacity()).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Default)]
pub struct BoundedMemory {
    held: ProducedBytesHeld,
    bound: Bound,
}

#[derive(Debug, Clone, Copy, Default)]
enum Bound {
    #[default]
    None,
    AtMost(u64),
    AtMostToReadFaster(u64),
}

impl BoundedMemory {
    #[must_use]
    pub fn bounded_by(most: Option<u64>) -> Self {
        Self {
            held: ProducedBytesHeld::default(),
            bound: most.map_or(Bound::None, Bound::AtMost),
        }
    }

    #[must_use]
    pub fn sharing(held: &ProducedBytesHeld, most: u64) -> Self {
        Self {
            held: held.clone(),
            bound: Bound::AtMost(most),
        }
    }

    #[must_use]
    pub fn to_read_faster(&self) -> Self {
        Self {
            held: self.held.clone(),
            bound: self.most().map_or(Bound::None, Bound::AtMostToReadFaster),
        }
    }

    pub(crate) const fn counts(&self) -> &ProducedBytesHeld {
        &self.held
    }

    pub(crate) const fn most(&self) -> Option<u64> {
        match self.bound {
            Bound::None => None,
            Bound::AtMost(most) | Bound::AtMostToReadFaster(most) => Some(most),
        }
    }

    pub(crate) fn a_refusal_is_answered(&self) {
        self.held.a_refusal_is_answered();
    }

    pub(crate) fn tried_before_another_way<T>(
        &self,
        attempt: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        let unanswered_before = self.held.0.refusals_unanswered.get();
        let made = attempt();
        if made.is_none() {
            self.held.0.refusals_unanswered.set(unanswered_before);
        }
        made
    }

    fn admits(&self, bytes: u64) -> bool {
        let fits = self
            .held
            .bytes()
            .checked_add(bytes)
            .is_some_and(|held_with_it| self.most().is_none_or(|most| held_with_it <= most));
        match self.bound {
            Bound::None | Bound::AtMost(_) if !fits => self.held.refuses_room(),
            Bound::None | Bound::AtMost(_) | Bound::AtMostToReadFaster(_) => {}
        }
        fits
    }

    #[must_use]
    pub fn held(&self) -> u64 {
        self.held.bytes()
    }

    #[must_use]
    pub fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        self.admits(bytes)
            .then(|| ChargedRoom::charged_to(&self.held, bytes))
    }

    #[must_use]
    pub fn growing_room(&self) -> GrowingRoom {
        GrowingRoom {
            memory: self.clone(),
            charged: 0,
        }
    }
}

#[derive(Debug)]
pub struct GrowingRoom {
    memory: BoundedMemory,
    charged: u64,
}

impl GrowingRoom {
    pub(crate) const fn memory(&self) -> &BoundedMemory {
        &self.memory
    }

    #[must_use]
    pub fn grown_by(&mut self, bytes: u64) -> bool {
        if !self.memory.admits(bytes) {
            return false;
        }
        self.memory.held.charge(bytes);
        self.charged = self.charged.saturating_add(bytes);
        true
    }

    pub fn shrunk_to(&mut self, bytes: u64) {
        let given_back = self.charged.saturating_sub(bytes);
        self.memory.held.release(given_back);
        self.charged = self.charged.saturating_sub(given_back);
    }

    #[must_use]
    pub const fn charged(&self) -> u64 {
        self.charged
    }
}

impl Drop for GrowingRoom {
    fn drop(&mut self) {
        self.memory.held.release(self.charged);
    }
}

pub struct RefusalsToAnswer {
    held: ProducedBytesHeld,
    count: u64,
}

impl RefusalsToAnswer {
    pub fn of(memory: &BoundedMemory) -> Self {
        Self {
            held: memory.held.clone(),
            count: 0,
        }
    }

    pub fn take_on_the_last(&mut self) {
        self.held.a_refusal_is_answered();
        self.count = self.count.saturating_add(1);
    }

    pub const fn are_answered(&mut self) {
        self.count = 0;
    }
}

impl Drop for RefusalsToAnswer {
    fn drop(&mut self) {
        self.held.refuse(self.count);
    }
}

#[derive(Debug)]
pub struct HeldBytes {
    bytes: Vec<u8>,
    charged: u64,
    held: ProducedBytesHeld,
}

impl HeldBytes {
    pub(crate) fn charged_to(held: &ProducedBytesHeld, mut bytes: Vec<u8>) -> Self {
        bytes.shrink_to_fit();
        let charged = ObjectBytes::length(bytes.as_slice());
        held.charge(charged);
        Self {
            bytes,
            charged,
            held: held.clone(),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }
}

#[derive(Debug, Default)]
pub struct Pieces {
    pieces: VecDeque<Vec<u8>>,
    length: u64,
}

impl Pieces {
    pub fn extend_from_slice(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self
                .pieces
                .back()
                .is_none_or(|last| last.len() >= PIECE_BYTES)
            {
                self.pieces.push_back(Vec::with_capacity(PIECE_BYTES));
            }
            let Some(last) = self.pieces.back_mut() else {
                return;
            };
            let room = PIECE_BYTES.saturating_sub(last.len()).min(bytes.len());
            let (now, rest) = bytes.split_at(room);
            last.extend_from_slice(now);
            self.length = self.length.saturating_add(now.length());
            bytes = rest;
        }
    }

    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    #[must_use]
    pub fn capacity(&self) -> u64 {
        widened(self.pieces.len()).saturating_mul(widened(PIECE_BYTES))
    }

    #[must_use]
    pub fn capacity_with(&self, more: u64) -> u64 {
        let piece = widened(PIECE_BYTES);
        self.length
            .saturating_add(more)
            .div_ceil(piece)
            .saturating_mul(piece)
            .max(self.capacity())
    }

    #[must_use]
    pub fn into_contiguous(mut self) -> Vec<u8> {
        let mut whole = Vec::with_capacity(usize::try_from(self.length).unwrap_or(0));
        while let Some(piece) = self.pieces.pop_front() {
            whole.extend_from_slice(&piece);
        }
        whole
    }
}

#[derive(Debug)]
pub struct HeldPieces {
    pieces: Pieces,
    charged: u64,
    held: ProducedBytesHeld,
}

impl HeldPieces {
    pub(crate) fn charged_to(held: &ProducedBytesHeld, pieces: Pieces) -> Self {
        let charged = pieces.capacity();
        held.charge(charged);
        Self {
            pieces,
            charged,
            held: held.clone(),
        }
    }

    #[must_use]
    pub const fn length(&self) -> u64 {
        self.pieces.length()
    }

    pub(crate) fn moved_into(
        mut self,
        production: &mut dyn Production,
        most_written: u64,
    ) -> Result<(), StoreError> {
        while let Some(piece) = self.pieces.pieces.pop_front() {
            write_within(production, &piece, most_written)?;
            let freed = widened(piece.capacity()).min(self.charged);
            drop(piece);
            self.held.release(freed);
            self.charged = self.charged.saturating_sub(freed);
        }
        Ok(())
    }
}

impl Drop for HeldPieces {
    fn drop(&mut self) {
        self.held.release(self.charged);
    }
}

fn widened(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

impl Drop for HeldBytes {
    fn drop(&mut self) {
        self.held.release(self.charged);
    }
}

#[derive(Debug)]
pub struct ChargedRoom {
    charged: u64,
    held: ProducedBytesHeld,
}

impl ChargedRoom {
    #[must_use]
    pub fn charged_to(held: &ProducedBytesHeld, bytes: u64) -> Self {
        held.charge(bytes);
        Self {
            charged: bytes,
            held: held.clone(),
        }
    }
}

impl Drop for ChargedRoom {
    fn drop(&mut self) {
        self.held.release(self.charged);
    }
}

impl ObjectBytes for HeldBytes {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        Some(self.bytes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use debar_platform::input::{InputError, ObjectBytes};

    use super::{
        BoundedMemory, HeldBytes, HeldPieces, PIECE_BYTES, Pieces, ProducedBytesHeld,
        RefusalsToAnswer,
    };
    use crate::byte_store::{Production, StoreError, StoreFault};

    struct ChargedLikeTheStore {
        written: Vec<u8>,
        held: ProducedBytesHeld,
        most_held: Rc<Cell<u64>>,
    }

    impl Production for ChargedLikeTheStore {
        fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
            self.written.extend_from_slice(bytes);
            self.held.charge(bytes.length());
            self.most_held
                .set(self.most_held.get().max(self.held.bytes()));
            Ok(())
        }

        fn length(&self) -> u64 {
            self.written.as_slice().length()
        }

        fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.written.as_slice().read_at(offset, into)
        }

        fn kept_whole(&self) -> Result<(), &StoreFault> {
            Ok(())
        }

        fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
            Rc::new(HeldBytes::charged_to(
                &ProducedBytesHeld::default(),
                self.written.clone(),
            ))
        }
    }

    #[test]
    fn held_pieces_moved_into_the_store_are_never_charged_twice_and_are_freed_as_they_move() {
        const PIECES: usize = 32;
        let held = ProducedBytesHeld::default();
        let contents: Vec<u8> = (0..PIECES * PIECE_BYTES)
            .map(|at| u8::try_from(at % 251).unwrap_or(0))
            .collect();
        let mut pieces = Pieces::default();
        pieces.extend_from_slice(&contents);
        let moved = HeldPieces::charged_to(&held, pieces);
        let most_held = Rc::new(Cell::new(held.bytes()));
        let mut store = ChargedLikeTheStore {
            written: Vec::new(),
            held: held.clone(),
            most_held: Rc::clone(&most_held),
        };

        moved.moved_into(&mut store, u64::MAX).unwrap_or_default();

        let whole = contents.as_slice().length();
        let one_piece = u64::try_from(PIECE_BYTES).unwrap_or(u64::MAX);
        assert_eq!(store.written, contents);
        assert!(
            most_held.get() <= whole.saturating_add(one_piece),
            "{} bytes charged at once while moving {whole}",
            most_held.get()
        );
        assert_eq!(held.bytes(), whole, "only the store's copy stays charged");
    }

    #[test]
    fn room_refused_stays_unanswered_until_told_of_once_unless_it_only_made_reading_faster() {
        let memory = BoundedMemory::bounded_by(Some(10));
        let held = memory.counts();
        assert!(memory.to_read_faster().room_for(11).is_none());
        assert!(!memory.to_read_faster().growing_room().grown_by(11));
        assert!(!held.take_any_refusal_unanswered());

        assert!(memory.room_for(11).is_none());
        assert!(held.take_any_refusal_unanswered());
        assert!(!held.take_any_refusal_unanswered());

        assert!(!memory.growing_room().grown_by(11));
        assert!(held.take_any_refusal_unanswered());
    }

    #[test]
    fn an_attempt_made_another_way_answers_for_its_own_refusals_alone() {
        let memory = BoundedMemory::bounded_by(Some(10));
        let tried = |bytes| {
            memory
                .tried_before_another_way(|| memory.room_for(bytes))
                .is_some()
        };
        assert!(!tried(11));
        assert!(!memory.counts().take_any_refusal_unanswered());

        assert!(memory.room_for(12).is_none());
        assert!(!tried(11));
        assert!(tried(10));
        assert!(memory.counts().take_any_refusal_unanswered());
    }

    #[test]
    fn a_refusal_taken_on_is_told_of_when_dropped_unless_it_was_answered() {
        let memory = BoundedMemory::bounded_by(Some(10));
        for is_answered in [false, true] {
            assert!(memory.room_for(11).is_none());
            let mut taken_on = RefusalsToAnswer::of(&memory);
            taken_on.take_on_the_last();
            assert!(!memory.counts().take_any_refusal_unanswered());
            if is_answered {
                taken_on.are_answered();
            }
            drop(taken_on);
            assert_eq!(memory.counts().take_any_refusal_unanswered(), !is_answered);
        }
    }

    #[test]
    fn bytes_held_count_until_they_are_dropped_or_handed_on() {
        let held = ProducedBytesHeld::default();

        let first = HeldBytes::charged_to(&held, vec![0; 10]);
        let second = HeldBytes::charged_to(&held, vec![0; 5]);
        let charged_while_both_live = held.bytes();
        drop(first);
        let charged_after_one_dropped = held.bytes();
        let handed_on = second.into_vec();

        assert_eq!(charged_while_both_live, 15);
        assert_eq!(charged_after_one_dropped, 5);
        assert_eq!(held.bytes(), 0);
        assert_eq!(handed_on.len(), 5);
    }

    #[test]
    fn signature_trust_memory_fits_its_whole_bound_and_refuses_a_sum_it_cannot_count() {
        let memory = BoundedMemory::bounded_by(Some(u64::MAX));

        let whole = memory.room_for(u64::MAX);
        assert!(whole.is_some(), "the whole bound fits");
        assert!(
            memory.room_for(1).is_none(),
            "a byte past a full u64 bound is refused"
        );
        drop(whole);
        assert_eq!(memory.held(), 0);

        let unbounded = BoundedMemory::bounded_by(None);
        let _everything = unbounded.room_for(u64::MAX).unwrap();
        assert!(
            unbounded.room_for(1).is_none(),
            "a sum past u64 is refused even without a bound"
        );
    }
}
