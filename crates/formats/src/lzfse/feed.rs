use debar_matching::{ByteWork, LzfseWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::compressed_bits::CompressedBytes;
use crate::lzfse::Stop;
use crate::object::Object;

const COMMANDS_PAID_AT_ONCE: u32 = 16;
const OUTPUT_BYTES_PAID_AT_ONCE: usize = 4096;

pub struct Feed<'o> {
    compressed: CompressedBytes<'o>,
    work: WorkMeter,
    commands_paid: u32,
    output_bytes_paid: usize,
}

impl<'o> Feed<'o> {
    pub fn new(compressed: Object<'o>) -> Self {
        Self {
            work: compressed.work(),
            compressed: CompressedBytes::new(compressed),
            commands_paid: 0,
            output_bytes_paid: 0,
        }
    }

    pub fn bytes_taken(&self) -> u64 {
        self.compressed.taken()
    }

    pub fn pay(&self, setup: SetupWork) -> Result<(), InputError> {
        self.work.charge_setup_within_the_budget(setup)
    }

    pub fn pay_for_a_command(&mut self) -> Result<(), InputError> {
        if self.commands_paid == 0 {
            self.pay(SetupWork::Lzfse(LzfseWork::Commands {
                commands: COMMANDS_PAID_AT_ONCE,
            }))?;
            self.commands_paid = COMMANDS_PAID_AT_ONCE;
        }
        self.commands_paid = self.commands_paid.saturating_sub(1);
        Ok(())
    }

    pub fn pay_for_output(&mut self, bytes: usize) -> Result<(), InputError> {
        while self.output_bytes_paid < bytes {
            self.work.charge_bytes_within_the_budget(
                ByteWork::Decoded,
                u64::try_from(OUTPUT_BYTES_PAID_AT_ONCE).unwrap_or(u64::MAX),
            )?;
            self.output_bytes_paid = self
                .output_bytes_paid
                .saturating_add(OUTPUT_BYTES_PAID_AT_ONCE);
        }
        self.output_bytes_paid = self.output_bytes_paid.saturating_sub(bytes);
        Ok(())
    }

    pub fn byte(&mut self) -> Result<u8, Stop> {
        self.compressed.next_byte()?.ok_or(Stop::CutShort)
    }

    pub fn array<const BYTES: usize>(&mut self) -> Result<[u8; BYTES], Stop> {
        let mut bytes = [0u8; BYTES];
        self.read_whole(&mut bytes)?;
        Ok(bytes)
    }

    pub fn read_whole(&mut self, into: &mut [u8]) -> Result<(), Stop> {
        let mut read = 0usize;
        while let Some(rest) = into.get_mut(read..).filter(|rest| !rest.is_empty()) {
            read = read.saturating_add(self.read_some(rest)?);
        }
        Ok(())
    }

    pub fn read_some(&mut self, into: &mut [u8]) -> Result<usize, Stop> {
        let unused = self.compressed.unused()?;
        if unused.is_empty() {
            return Err(Stop::CutShort);
        }
        let count = unused.len().min(into.len());
        if let (Some(slots), Some(bytes)) = (into.get_mut(..count), unused.get(..count)) {
            slots.copy_from_slice(bytes);
        }
        self.compressed.consume(count);
        Ok(count)
    }

    pub fn skip(&mut self, count: usize) -> Result<(), Stop> {
        let mut left = count;
        while left > 0 {
            let unused = self.compressed.unused()?.len();
            if unused == 0 {
                return Err(Stop::CutShort);
            }
            let now = unused.min(left);
            self.compressed.consume(now);
            left = left.saturating_sub(now);
        }
        Ok(())
    }
}
