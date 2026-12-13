use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;
use flate2::Crc;

use crate::byte_stream::ByteStream;
use crate::compressed_bits::CompressedBytes;
use crate::decoded_child::DecodedStream;
use crate::gzip::member_header::{MemberHeader, read_member_header};
use crate::inflater::{Inflated, InflatedFormat, Inflater};
use crate::object::Object;

const TRAILER_BYTES: usize = 8;
const LIMITS_CHECKED_EVERY: u64 = 8192;

pub struct Decompressed<'o> {
    input: CompressedBytes<'o>,
    inflater: Inflater,
    check: Crc,
    members_started: u64,
    phase: Phase,
    damaged_at: Option<u64>,
    work: WorkMeter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterAMember {
    Nothing,
    AnotherMember,
    PaddingThenOtherBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Header,
    Inflating,
    Trailer,
    Ended,
}

impl<'o> ByteStream<'o> for Decompressed<'o> {
    fn from_the_start(source: &Object<'o>, _largest_history: u64) -> Self {
        Self {
            input: CompressedBytes::new(source.clone()),
            inflater: Inflater::new(InflatedFormat::Raw, source.work()),
            check: Crc::new(),
            members_started: 0,
            phase: Phase::Header,
            damaged_at: None,
            work: source.work(),
        }
    }

    fn next_bytes(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        let mut written = 0usize;
        while written < into.len() {
            match self.phase {
                Phase::Ended => break,
                Phase::Header => self.member_header()?,
                Phase::Trailer => self.trailer()?,
                Phase::Inflating => {
                    let rest = into.get_mut(written..).unwrap_or_default();
                    written = written.saturating_add(self.inflate(rest)?);
                }
            }
        }
        Ok(written)
    }
}

impl<'o> DecodedStream<'o> for Decompressed<'o> {
    const LIMITS_CHECKED_EVERY: u64 = LIMITS_CHECKED_EVERY;

    fn damaged_at(&self) -> Option<u64> {
        self.damaged_at
    }
}

impl Decompressed<'_> {
    fn member_header(&mut self) -> Result<(), InputError> {
        let at = self.input.taken();
        if self.members_started > 0 {
            match self.after_the_last_member()? {
                AfterAMember::Nothing => {
                    self.phase = Phase::Ended;
                    return Ok(());
                }
                AfterAMember::PaddingThenOtherBytes => {
                    self.damaged(at);
                    return Ok(());
                }
                AfterAMember::AnotherMember => {}
            }
        }
        match read_member_header(&mut self.input)? {
            MemberHeader::Read => {
                self.work
                    .charge_setup_within_the_budget(SetupWork::CompressedMember)?;
                self.members_started = self.members_started.saturating_add(1);
                self.inflater.reset(InflatedFormat::Raw);
                self.check.reset();
                self.phase = Phase::Inflating;
            }
            MemberHeader::Damaged | MemberHeader::InputEnded => self.damaged(at),
        }
        Ok(())
    }

    fn after_the_last_member(&mut self) -> Result<AfterAMember, InputError> {
        let mut padded = false;
        loop {
            let unused = self.input.unused()?;
            if unused.is_empty() {
                return Ok(AfterAMember::Nothing);
            }
            let zeros = unused.iter().take_while(|byte| **byte == 0).count();
            if zeros < unused.len() {
                self.input.consume(zeros);
                return Ok(if padded || zeros > 0 {
                    AfterAMember::PaddingThenOtherBytes
                } else {
                    AfterAMember::AnotherMember
                });
            }
            self.input.consume(zeros);
            padded = true;
        }
    }

    fn inflate(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        let at = self.input.taken();
        let input = self.input.unused()?;
        if input.is_empty() {
            self.damaged(at);
            return Ok(0);
        }
        let in_before = self.inflater.total_in();
        let out_before = self.inflater.total_out();
        let outcome = self.inflater.inflate(input, into);
        if outcome == Inflated::WorkSpent {
            return Err(InputError::WorkSpent);
        }
        let consumed = self.inflater.total_in().saturating_sub(in_before);
        let made = usize::try_from(self.inflater.total_out().saturating_sub(out_before))
            .unwrap_or(usize::MAX);
        self.input
            .consume(usize::try_from(consumed).unwrap_or(usize::MAX));
        self.check.update(into.get(..made).unwrap_or_default());
        self.work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            u64::try_from(made).unwrap_or(u64::MAX),
        )?;
        match outcome {
            Inflated::Ended => self.phase = Phase::Trailer,
            Inflated::Progressed | Inflated::Stalled if consumed > 0 || made > 0 => {}
            Inflated::Progressed | Inflated::Stalled | Inflated::Corrupt | Inflated::WorkSpent => {
                self.damaged(self.input.taken());
            }
        }
        Ok(made)
    }

    fn trailer(&mut self) -> Result<(), InputError> {
        let at = self.input.taken();
        let mut trailer = [0u8; TRAILER_BYTES];
        for slot in &mut trailer {
            let Some(byte) = self.input.next_byte()? else {
                self.damaged(at);
                return Ok(());
            };
            *slot = byte;
        }
        let [c0, c1, c2, c3, l0, l1, l2, l3] = trailer;
        let holds = u32::from_le_bytes([c0, c1, c2, c3]) == self.check.sum()
            && u32::from_le_bytes([l0, l1, l2, l3]) == self.check.amount();
        if holds {
            self.phase = Phase::Header;
        } else {
            self.damaged(at);
        }
        Ok(())
    }

    fn damaged(&mut self, at: u64) {
        self.damaged_at = Some(at);
        self.phase = Phase::Ended;
    }
}
