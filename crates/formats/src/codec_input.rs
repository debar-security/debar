use debar_matching::{ByteWork, Codec, SetupWork, WorkMeter};
use debar_platform::input::InputError;

const BYTES_PRODUCED_HANDED_IN_AT_ONCE: u64 = 4096;

#[derive(Clone)]
pub struct CodecInput {
    codec: Codec,
    work: WorkMeter,
}

impl CodecInput {
    #[must_use]
    pub const fn new(codec: Codec, work: WorkMeter) -> Self {
        Self { codec, work }
    }

    pub fn taken(&self, bytes: u64) -> Result<(), InputError> {
        if bytes == 0 {
            return Ok(());
        }
        self.work
            .charge_bytes_within_the_budget(ByteWork::TakenBy(self.codec), bytes)
    }

    pub fn produced(&self, bytes: u64) -> Result<(), InputError> {
        let mut left = bytes;
        while left > 0 {
            let piece = left.min(BYTES_PRODUCED_HANDED_IN_AT_ONCE);
            self.work
                .charge_bytes_within_the_budget(ByteWork::ProducedBy(self.codec), piece)?;
            left = left.saturating_sub(piece);
        }
        Ok(())
    }

    pub fn stream_started(&self) -> Result<(), InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::CompressedMember)
    }

    pub fn block_started(&self) -> Result<(), InputError> {
        let block = match self.codec {
            Codec::Deflate | Codec::Deflate64 => SetupWork::DeflateBlock,
            Codec::ThirdPartyDeflate => SetupWork::InflatedBlock,
        };
        self.work.charge_setup_within_the_budget(block)
    }

    pub fn lookup_tables_built(&self, lengths: usize) -> Result<(), InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::DeflateLookupTables { lengths })
    }

    #[must_use]
    pub const fn work(&self) -> &WorkMeter {
        &self.work
    }
}
