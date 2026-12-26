use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::limits::Limit;
use crate::ole2::chunks_as_the_format_defines::{ChunkHeader, chunk_bytes_of};
use crate::ole2::source_decompression::{Ending, SourceDecompression, SourceReading};
use crate::pulled::Reading;

const CONTAINER_SIGNATURE: u8 = 0x01;
const WINDOW_BYTES: u64 = 4096;
const RING_BYTES: usize = 4096;
const RING_MASK: u64 = 4095;
const POSITION_COUNTER_MASK: u64 = 0xffff_ffff;
const SKIPPED_BEFORE_THE_FIRST_FLAG: u64 = 3;
const CONTAINER_SIGNATURE_BYTES: u64 = 1;
const CHUNK_HEADER_BYTES: u64 = 2;
pub const TEXT_BYTES_BEFORE_A_WINDOW_STAYS_OPEN: u64 = POSITION_COUNTER_MASK;
const COPY_TOKEN_BYTES: u64 = 2;
const SHORTEST_COPY: u64 = 3;
const SHORT_COPY: u64 = 32;
const MOST_LENGTH_BITS: u32 = 12;
const LENGTH_BIT_THRESHOLDS: [u64; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];
const CONTAINER_BYTES_READ_AT_ONCE: usize = 64 * 1024;
const PARTS_OF_A_WORK_UNIT: u64 = 512;
const PARTS_FOR_A_POSITION: u64 = 1;
const PARTS_FOR_A_TOKEN: u64 = 768;
const PARTS_CHARGED_AT_ONCE: u64 = PARTS_OF_A_WORK_UNIT * 4096;
const PARTS_FOR_STARTING: u64 = PARTS_OF_A_WORK_UNIT;
const PARTS_FOR_A_CHUNK_TAKEN_UP: u64 = PARTS_OF_A_WORK_UNIT;

#[derive(Debug, PartialEq, Eq)]
pub struct RecordsRead {
    pub records: Records,
    pub are_read_otherwise: bool,
    pub are_damaged: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Records {
    Written(Vec<u8>),
    Unreadable,
    LeftOutUnder(Limit),
}

pub fn decompressed(
    reading: SourceReading,
    container: &mut dyn ContainerBytes,
    work: WorkMeter,
    room_for: &mut dyn FnMut(u64) -> Result<(), Limit>,
) -> Result<RecordsRead, InputError> {
    let mut decompression = SourceDecompression::from(reading, 0, work);
    let mut output = Vec::new();
    let records = loop {
        let (piece, ended) = match decompression.next(container)? {
            Decompressed::Chunk(chunk) => (chunk, false),
            Decompressed::End(tail) => (tail, true),
            Decompressed::Damaged => break Records::Unreadable,
        };
        if let Err(limit) = room_for(piece.length()) {
            break Records::LeftOutUnder(limit);
        }
        output.extend_from_slice(piece);
        if ended {
            break if output.is_empty() {
                Records::Unreadable
            } else {
                Records::Written(output)
            };
        }
    };
    Ok(RecordsRead {
        records,
        are_read_otherwise: decompression.took_a_chunk_otherwise(),
        are_damaged: decompression.ending(u64::MAX) == Ending::Damaged,
    })
}

pub fn starts_as_a_container(container: &mut dyn ContainerBytes) -> Result<bool, InputError> {
    Ok(container.byte(0)? == Some(CONTAINER_SIGNATURE))
}

pub trait ContainerBytes {
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError>;
}

#[cfg(test)]
pub struct HeldContainer<'c>(pub &'c [u8]);

#[cfg(test)]
impl ContainerBytes for HeldContainer<'_> {
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        Ok(usize::try_from(at)
            .ok()
            .and_then(|at| self.0.get(at))
            .copied())
    }
}

pub struct StreamedContainer<S> {
    stream: S,
    reading: Reading,
    read: Vec<u8>,
    read_from: u64,
}

impl<S: ObjectBytes> StreamedContainer<S> {
    pub fn new(stream: S, reading: Reading) -> Self {
        Self {
            stream,
            reading,
            read: Vec::new(),
            read_from: 0,
        }
    }
}

impl<S: ObjectBytes> ContainerBytes for StreamedContainer<S> {
    fn byte(&mut self, at: u64) -> Result<Option<u8>, InputError> {
        let within = at
            .checked_sub(self.read_from)
            .and_then(|within| usize::try_from(within).ok())
            .filter(|within| *within < self.read.len());
        if let Some(within) = within {
            return Ok(self.read.get(within).copied());
        }
        let left = self.stream.length().saturating_sub(at);
        if left == 0 {
            return Ok(None);
        }
        let wanted = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(CONTAINER_BYTES_READ_AT_ONCE);
        self.read.resize(wanted, 0);
        match self.reading {
            Reading::First => self.stream.read_at(at, &mut self.read)?,
            Reading::Again => self.stream.read_again_at(at, &mut self.read)?,
        }
        self.read_from = at;
        Ok(self.read.first().copied())
    }
}

pub struct TokenCharge {
    parts_not_yet_charged: u64,
    work: WorkMeter,
}

impl TokenCharge {
    pub const fn to_start(work: WorkMeter) -> Self {
        Self {
            parts_not_yet_charged: PARTS_FOR_STARTING,
            work,
        }
    }

    pub fn tokens_read(&mut self, tokens: u64, positions: u64) -> Result<(), InputError> {
        self.parts_read(
            positions
                .saturating_mul(PARTS_FOR_A_POSITION)
                .saturating_add(tokens.saturating_mul(PARTS_FOR_A_TOKEN)),
        )
    }

    pub fn a_chunk_taken_up(&mut self) -> Result<(), InputError> {
        self.parts_read(PARTS_FOR_A_CHUNK_TAKEN_UP)
    }

    fn parts_read(&mut self, parts: u64) -> Result<(), InputError> {
        self.parts_not_yet_charged = self.parts_not_yet_charged.saturating_add(parts);
        if self.parts_not_yet_charged >= PARTS_CHARGED_AT_ONCE {
            self.work
                .charge(self.parts_not_yet_charged / PARTS_OF_A_WORK_UNIT);
            self.parts_not_yet_charged %= PARTS_OF_A_WORK_UNIT;
            self.stop_if_the_work_ran_out()?;
        }
        Ok(())
    }

    pub fn charge_what_is_not_yet_charged(&mut self) -> Result<(), InputError> {
        self.work
            .charge(self.parts_not_yet_charged.div_ceil(PARTS_OF_A_WORK_UNIT));
        self.parts_not_yet_charged = 0;
        self.stop_if_the_work_ran_out()
    }

    pub fn stop_if_the_work_ran_out(&self) -> Result<(), InputError> {
        if self.work.ran_out() {
            return Err(InputError::WorkSpent);
        }
        Ok(())
    }
}

impl Drop for TokenCharge {
    fn drop(&mut self) {
        self.work
            .charge(self.parts_not_yet_charged.div_ceil(PARTS_OF_A_WORK_UNIT));
    }
}

pub struct Decompression {
    at: u64,
    ring: [u8; RING_BYTES],
    produced: u64,
    charge: TokenCharge,
    after_a_token: bool,
    copied_from_before_its_start: bool,
    chunk: ChunkBeingRead,
    took_a_chunk_otherwise: bool,
    output: Output,
}

#[derive(Debug, Clone, Copy)]
struct ChunkBeingRead {
    header_at: u64,
    header: HeaderField,
    produced_before_it: u64,
}

#[derive(Debug, Clone, Copy)]
enum HeaderField {
    NotYetRead,
    Read(u16),
    PastTheEnd,
}

impl ChunkBeingRead {
    fn read_header(&mut self, container: &mut dyn ContainerBytes) -> Result<(), InputError> {
        if let HeaderField::NotYetRead = self.header {
            self.header = match (
                container.byte(self.header_at)?,
                container.byte(self.header_at.saturating_add(1))?,
            ) {
                (Some(low), Some(high)) => HeaderField::Read(u16::from_le_bytes([low, high])),
                _ => HeaderField::PastTheEnd,
            };
        }
        Ok(())
    }

    fn ends_at(&self) -> Option<u64> {
        match self.header {
            HeaderField::Read(field) => Some(self.header_at.saturating_add(chunk_bytes_of(field))),
            HeaderField::NotYetRead | HeaderField::PastTheEnd => None,
        }
    }

    fn is_compressed_up_to(&self, at: u64) -> bool {
        let HeaderField::Read(field) = self.header else {
            return false;
        };
        matches!(ChunkHeader::of(field), ChunkHeader::Compressed { .. })
            && self.ends_at() == Some(at)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Output {
    Bytes,
    PositionsOnly,
}

pub enum Decompressed<'d> {
    Chunk(&'d [u8]),
    End(&'d [u8]),
    Damaged,
}

impl Decompression {
    pub fn from(from: u64, work: WorkMeter) -> Self {
        Self {
            at: from.saturating_add(SKIPPED_BEFORE_THE_FIRST_FLAG),
            ring: [0u8; RING_BYTES],
            produced: 0,
            charge: TokenCharge::to_start(work),
            after_a_token: true,
            copied_from_before_its_start: false,
            chunk: ChunkBeingRead {
                header_at: from.saturating_add(CONTAINER_SIGNATURE_BYTES),
                header: HeaderField::NotYetRead,
                produced_before_it: 0,
            },
            took_a_chunk_otherwise: false,
            output: Output::Bytes,
        }
    }

    pub const BYTES_COMPARED: u64 = WINDOW_BYTES;

    pub const fn position(&self) -> u64 {
        self.at
    }

    pub const fn keep_positions_only(&mut self) {
        self.output = Output::PositionsOnly;
    }

    pub const fn copied_from_before_its_start(&self) -> bool {
        self.copied_from_before_its_start
    }

    pub const fn took_a_chunk_otherwise(&self) -> bool {
        self.took_a_chunk_otherwise
    }

    pub const fn forget_the_chunks_taken_otherwise(&mut self) {
        self.took_a_chunk_otherwise = false;
    }

    pub fn last_chunk_is_cut(&self, stream_ends_at: u64) -> bool {
        self.chunk.ends_at().is_none_or(|end| end > stream_ends_at)
    }

    pub fn goes_on_as(&self, other: &Self) -> bool {
        self.at == other.at
            && self.closes_no_window_again()
            && other.closes_no_window_again()
            && (self.output == Output::PositionsOnly
                || other.output == Output::PositionsOnly
                || self.ring == other.ring)
    }

    pub const fn began_after(&self, other: &Self) -> bool {
        self.produced < other.produced
    }

    const fn closes_no_window_again(&self) -> bool {
        self.produced & RING_MASK == 0 && !self.after_a_token
    }

    pub fn next(
        &mut self,
        container: &mut dyn ContainerBytes,
    ) -> Result<Decompressed<'_>, InputError> {
        self.charge.stop_if_the_work_ran_out()?;
        self.chunk.read_header(container)?;
        while let Some(flags) = container.byte(self.at)? {
            self.at = self.at.saturating_add(1);
            for bit in 0..8 {
                let in_ring = self.produced & RING_MASK;
                if (flags >> bit) & 1 == 1 {
                    let (Some(low), Some(high)) = (
                        container.byte(self.at)?,
                        container.byte(self.at.saturating_add(1))?,
                    ) else {
                        self.took_a_chunk_otherwise = true;
                        return Ok(Decompressed::Damaged);
                    };
                    self.at = self.at.saturating_add(COPY_TOKEN_BYTES);
                    let length = self.copy(u16::from_le_bytes([low, high]), in_ring);
                    self.tokens_produced(1, length)?;
                } else {
                    if self.closes_a_window(in_ring) {
                        let mut next = ChunkBeingRead {
                            header_at: self.at,
                            header: HeaderField::NotYetRead,
                            produced_before_it: self.produced,
                        };
                        next.read_header(container)?;
                        if matches!(next.header, HeaderField::PastTheEnd) {
                            self.took_a_chunk_otherwise = true;
                            return Ok(Decompressed::Damaged);
                        }
                        self.took_a_chunk_otherwise |=
                            self.produced_in_this_chunk() != WINDOW_BYTES || self.ends_elsewhere();
                        self.chunk = next;
                        self.at = self.at.saturating_add(CHUNK_HEADER_BYTES);
                        self.after_a_token = false;
                        return Ok(Decompressed::Chunk(&self.ring));
                    }
                    if let Some(byte) = container.byte(self.at)? {
                        self.at = self.at.saturating_add(1);
                        if self.output == Output::Bytes
                            && let Some(slot) = self.ring.get_mut(ring_slot(self.produced))
                        {
                            *slot = byte;
                        }
                        self.tokens_produced(1, 1)?;
                    }
                }
                self.after_a_token = true;
            }
        }
        self.took_a_chunk_otherwise |=
            self.produced_in_this_chunk() >= WINDOW_BYTES || self.ends_elsewhere();
        self.charge.charge_what_is_not_yet_charged()?;
        let tail = ring_slot(self.produced);
        Ok(Decompressed::End(self.ring.get(..tail).unwrap_or_default()))
    }

    const fn closes_a_window(&self, in_ring: u64) -> bool {
        self.produced & POSITION_COUNTER_MASK != 0 && in_ring == 0 && self.after_a_token
    }

    const fn produced_in_this_chunk(&self) -> u64 {
        self.produced.saturating_sub(self.chunk.produced_before_it)
    }

    fn ends_elsewhere(&self) -> bool {
        !self.chunk.is_compressed_up_to(self.at)
    }

    fn tokens_produced(&mut self, tokens: u64, positions: u64) -> Result<(), InputError> {
        self.produced = self.produced.saturating_add(positions);
        self.charge.tokens_read(tokens, positions)
    }

    fn copy(&mut self, token: u16, in_ring: u64) -> u64 {
        let length_bits = length_bits_at(in_ring);
        let length_mask = (1u16 << length_bits).wrapping_sub(1);
        let length = u64::from(token & length_mask).saturating_add(SHORTEST_COPY);
        let distance = u64::from(token.checked_shr(length_bits).unwrap_or(0)).saturating_add(1);
        self.copied_from_before_its_start |= distance > self.produced;
        self.took_a_chunk_otherwise |= distance > self.produced_in_this_chunk();
        if self.output == Output::Bytes {
            self.copy_in_ring(length, distance);
        }
        length
    }

    fn copy_in_ring(&mut self, length: u64, distance: u64) {
        if length <= SHORT_COPY {
            for at in self.produced..self.produced.saturating_add(length) {
                let byte = self
                    .ring
                    .get(ring_slot(at.wrapping_sub(distance)))
                    .copied()
                    .unwrap_or(0);
                if let Some(slot) = self.ring.get_mut(ring_slot(at)) {
                    *slot = byte;
                }
            }
            return;
        }
        let ring_bytes = WINDOW_BYTES;
        let mut left = length;
        let mut at = self.produced;
        let mut repeating_every = distance;
        while left > 0 {
            let from = at.wrapping_sub(repeating_every) & RING_MASK;
            let to = at & RING_MASK;
            let step = left
                .min(repeating_every)
                .min(ring_bytes.saturating_sub(from))
                .min(ring_bytes.saturating_sub(to));
            let (Ok(from), Ok(to), Ok(step_bytes)) = (
                usize::try_from(from),
                usize::try_from(to),
                usize::try_from(step),
            ) else {
                return;
            };
            self.ring
                .copy_within(from..from.saturating_add(step_bytes), to);
            at = at.saturating_add(step);
            left = left.saturating_sub(step);
            let written = at.saturating_sub(self.produced).min(ring_bytes);
            repeating_every = written
                .checked_div(distance)
                .map(|repeats| repeats.saturating_mul(distance))
                .filter(|within_the_copy| *within_the_copy > 0)
                .unwrap_or(distance);
        }
    }
}

pub fn length_bits_at(in_chunk: u64) -> u32 {
    let thresholds_passed = LENGTH_BIT_THRESHOLDS
        .iter()
        .filter(|threshold| in_chunk > **threshold)
        .count();
    MOST_LENGTH_BITS.saturating_sub(u32::try_from(thresholds_passed).unwrap_or(0))
}

fn ring_slot(position: u64) -> usize {
    usize::try_from(position & RING_MASK).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    fn read_by_the_reference(
        container: &mut dyn ContainerBytes,
        work: WorkMeter,
        room_for: &mut dyn FnMut(u64) -> Result<(), Limit>,
    ) -> Result<Records, InputError> {
        decompressed(SourceReading::AsTheReference, container, work, room_for)
            .map(|read| read.records)
    }

    enum Token {
        Literal(u8),
        Copy { length: u64, distance: u64 },
    }

    fn stream_of(tokens: &[Token]) -> Vec<u8> {
        let mut stream = vec![0x01, 0x00, 0x00];
        let mut produced = 0u64;
        for group in tokens.chunks(8) {
            let flag_at = stream.len();
            stream.push(0);
            for (bit, token) in group.iter().enumerate() {
                match token {
                    Token::Literal(byte) => {
                        stream.push(*byte);
                        produced += 1;
                    }
                    Token::Copy { length, distance } => {
                        stream[flag_at] |= 1 << bit;
                        let in_ring = produced & RING_MASK;
                        let length_bits = 12
                            - LENGTH_BIT_THRESHOLDS
                                .iter()
                                .filter(|threshold| in_ring > **threshold)
                                .count();
                        let token = ((distance - 1) << length_bits) | (length - SHORTEST_COPY);
                        stream.extend_from_slice(&u16::try_from(token).unwrap().to_le_bytes());
                        produced += length;
                    }
                }
            }
        }
        stream
    }

    fn windows_of_copies_only(windows: u64) -> Vec<Token> {
        (0..windows)
            .map(|_| Token::Copy {
                length: WINDOW_BYTES,
                distance: 1,
            })
            .collect()
    }

    fn after_windows_of_copies_only(windows: u64, written: &[u8]) -> Vec<u8> {
        let mut tokens = windows_of_copies_only(windows);
        tokens.push(Token::Copy {
            length: WINDOW_BYTES - 3,
            distance: 1,
        });
        tokens.extend(written[..3].iter().map(|byte| Token::Literal(*byte)));
        tokens.push(Token::Copy {
            length: 3,
            distance: 3,
        });
        tokens.extend(written[3..].iter().map(|byte| Token::Literal(*byte)));
        stream_of(&tokens)
    }

    const WRITTEN: &[u8] = b"the bytes written out after the cycling";

    #[test]
    fn the_bytes_written_out_are_bounded_not_the_positions_decompressed() {
        let windows = (16 << 20) / WINDOW_BYTES + 1;
        let stream = after_windows_of_copies_only(windows, WRITTEN);
        assert!(stream.len() < 10_000);

        let within = |most: u64| {
            let mut left = most;
            read_by_the_reference(
                &mut HeldContainer(&stream),
                WorkMeter::unlimited(),
                &mut |bytes| {
                    left = left
                        .checked_sub(bytes)
                        .ok_or(Limit::MostProducedBytesHeld)?;
                    Ok(())
                },
            )
            .unwrap()
        };
        let whole = within(WRITTEN.length());
        let one_byte_less = within(WRITTEN.length() - 1);

        assert_eq!(whole, Records::Written(WRITTEN.to_vec()));
        assert_eq!(
            one_byte_less,
            Records::LeftOutUnder(Limit::MostProducedBytesHeld)
        );
    }

    #[test]
    fn decompression_charges_a_unit_to_start_one_and_a_half_a_token_and_a_unit_for_each_512_positions()
     {
        let windows = 4096;
        let stream = after_windows_of_copies_only(windows, WRITTEN);
        let written = u64::try_from(WRITTEN.len()).unwrap();
        let positions = (windows + 1) * WINDOW_BYTES + written;
        let tokens = windows + 1 + 1 + written;
        let work = WorkMeter::unlimited();

        read_by_the_reference(&mut HeldContainer(&stream), work.clone(), &mut |_| Ok(())).unwrap();

        assert_eq!(work.spent(), 1 + (positions + tokens * 768).div_ceil(512));
    }

    #[test]
    fn decompression_stops_when_the_work_budget_runs_out() {
        let stream = after_windows_of_copies_only(1 << 17, WRITTEN);
        let work = WorkMeter::allowing(1 << 20);

        let stopped =
            read_by_the_reference(&mut HeldContainer(&stream), work.clone(), &mut |_| Ok(()));

        assert!(matches!(stopped, Err(InputError::WorkSpent)));
        assert!(work.spent() <= (1 << 20) + PARTS_CHARGED_AT_ONCE / PARTS_OF_A_WORK_UNIT);
    }

    const COPY_ACROSS_A_WINDOW: u64 = WINDOW_BYTES;
    const COPIES_UNDER_ONE_BATCH: u64 = 239;
    const UNITS_FOR_THE_COPIES: u64 = (COPIES_UNDER_ONE_BATCH
        * (PARTS_FOR_A_TOKEN + COPY_ACROSS_A_WINDOW * PARTS_FOR_A_POSITION))
        .div_ceil(PARTS_OF_A_WORK_UNIT);

    fn longest_copies_under_one_batch() -> Vec<Token> {
        let mut tokens = vec![Token::Literal(b'a')];
        tokens.extend((0..COPIES_UNDER_ONE_BATCH).map(|_| Token::Copy {
            length: COPY_ACROSS_A_WINDOW,
            distance: 1,
        }));
        tokens
    }

    fn ending_in_a_copy_flag_with_no_token(tokens: &[Token]) -> Vec<u8> {
        let mut stream = stream_of(tokens);
        stream.push(0x01);
        stream
    }

    fn copies_then_a_closed_window() -> Vec<Token> {
        let mut tokens = longest_copies_under_one_batch();
        tokens.push(Token::Copy {
            length: WINDOW_BYTES - 1,
            distance: 1,
        });
        tokens.extend([Token::Literal(b'b'), Token::Literal(b'c')]);
        tokens
    }

    #[test]
    fn a_stream_ending_in_a_copy_flag_with_no_token_is_charged_for_what_it_decompressed() {
        let stream = ending_in_a_copy_flag_with_no_token(&longest_copies_under_one_batch());
        let work = WorkMeter::unlimited();

        let damaged =
            read_by_the_reference(&mut HeldContainer(&stream), work.clone(), &mut |_| Ok(()))
                .unwrap();

        assert_eq!(damaged, Records::Unreadable);
        assert!(
            work.spent() >= UNITS_FOR_THE_COPIES,
            "{} units charged for {UNITS_FOR_THE_COPIES} decompressed",
            work.spent()
        );
    }

    #[test]
    fn a_stream_ending_before_a_chunk_header_is_charged_for_what_it_decompressed() {
        let mut tokens = longest_copies_under_one_batch();
        tokens.push(Token::Copy {
            length: WINDOW_BYTES - 1,
            distance: 1,
        });
        tokens.push(Token::Literal(b'b'));
        let mut stream = stream_of(&tokens);
        stream.pop();
        let work = WorkMeter::unlimited();

        let damaged =
            read_by_the_reference(&mut HeldContainer(&stream), work.clone(), &mut |_| Ok(()))
                .unwrap();

        assert_eq!(damaged, Records::Unreadable);
        assert!(
            work.spent() >= UNITS_FOR_THE_COPIES,
            "{} units charged for {UNITS_FOR_THE_COPIES} decompressed",
            work.spent()
        );
    }

    #[test]
    fn a_stream_writing_past_the_most_written_is_charged_for_what_it_decompressed() {
        let stream = stream_of(&copies_then_a_closed_window());
        let work = WorkMeter::unlimited();

        let refused = read_by_the_reference(&mut HeldContainer(&stream), work.clone(), &mut |_| {
            Err(Limit::MostProducedBytesHeld)
        })
        .unwrap();

        assert_eq!(refused, Records::LeftOutUnder(Limit::MostProducedBytesHeld));
        assert!(
            work.spent() >= UNITS_FOR_THE_COPIES,
            "{} units charged for {UNITS_FOR_THE_COPIES} decompressed",
            work.spent()
        );
    }

    #[test]
    fn a_decompression_left_after_a_window_is_charged_for_what_it_decompressed() {
        let stream = stream_of(&copies_then_a_closed_window());
        let work = WorkMeter::unlimited();
        let mut decompression = Decompression::from(0, work.clone());

        let first = decompression.next(&mut HeldContainer(&stream)).unwrap();
        assert!(matches!(first, Decompressed::Chunk(_)));
        drop(decompression);

        assert!(
            work.spent() >= UNITS_FOR_THE_COPIES,
            "{} units charged for {UNITS_FOR_THE_COPIES} decompressed",
            work.spent()
        );
    }

    #[test]
    fn damaged_streams_each_under_one_batch_run_out_the_work_budget() {
        let stream = ending_in_a_copy_flag_with_no_token(&longest_copies_under_one_batch());
        let allowed = 100 * UNITS_FOR_THE_COPIES;
        let work = WorkMeter::allowing(allowed);

        let ran_out_after = (0..1000).position(|_| {
            matches!(
                read_by_the_reference(&mut HeldContainer(&stream), work.clone(), &mut |_| Ok(())),
                Err(InputError::WorkSpent)
            )
        });

        assert!(
            matches!(ran_out_after, Some(99..=101)),
            "ran out after {ran_out_after:?} decompressions, {} units spent",
            work.spent()
        );
    }

    fn cycling_positions_then_a_literal(windows_and_one_byte: u64) -> Vec<u8> {
        let mut tokens = vec![Token::Literal(b'a')];
        tokens.extend((1..windows_and_one_byte).map(|_| Token::Copy {
            length: WINDOW_BYTES,
            distance: 1,
        }));
        tokens.push(Token::Copy {
            length: WINDOW_BYTES - 1,
            distance: 1,
        });
        tokens.push(Token::Literal(b'X'));
        stream_of(&tokens)
    }

    #[test]
    fn a_window_closes_on_the_position_counted_modulo_two_to_the_thirty_two() {
        let at_two_to_the_thirty_two = cycling_positions_then_a_literal(1 << 20);
        let at_one_window = cycling_positions_then_a_literal(1);
        assert!(at_two_to_the_thirty_two.len() < 3 << 20);

        let wrapped = read_by_the_reference(
            &mut HeldContainer(&at_two_to_the_thirty_two),
            WorkMeter::unlimited(),
            &mut |_| Ok(()),
        )
        .unwrap();
        let closed = read_by_the_reference(
            &mut HeldContainer(&at_one_window),
            WorkMeter::unlimited(),
            &mut |_| Ok(()),
        )
        .unwrap();

        assert_eq!(wrapped, Records::Written(b"X".to_vec()));
        assert_eq!(closed, Records::Unreadable);
    }

    fn copied_byte_by_byte(decompression: &mut Decompression, length: u64, distance: u64) {
        for _ in 0..length {
            let from_slot = ring_slot(decompression.produced.wrapping_sub(distance));
            let byte = decompression.ring[from_slot];
            decompression.ring[ring_slot(decompression.produced)] = byte;
            decompression.produced += 1;
        }
    }

    #[test]
    fn a_copy_in_the_ring_equals_the_copy_made_byte_by_byte() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let mut whole = Decompression::from(0, WorkMeter::unlimited());
            for slot in &mut whole.ring {
                *slot = u8::try_from(next() & 0xff).unwrap();
            }
            whole.produced = next() % 100_000;
            let length = SHORTEST_COPY + next() % 4096;
            let distance = 1 + next() % 4096;
            let mut by_byte = Decompression::from(0, WorkMeter::unlimited());
            by_byte.ring = whole.ring;
            by_byte.produced = whole.produced;

            whole.copy_in_ring(length, distance);
            whole.produced += length;
            copied_byte_by_byte(&mut by_byte, length, distance);

            assert_eq!(
                whole.ring, by_byte.ring,
                "length {length}, distance {distance}"
            );
        }
    }
}
