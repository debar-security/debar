use debar_matching::WorkMeter;

use crate::inflater::{Inflated, InflatedFormat, Inflater as BlockMeteredInflater};

use crate::pdf::filters::first_attempt::{FirstAttempt, Inflater, Inflation, LoneReturn};

const OUTPUT_STEP_BYTES: usize = 32 * 1024;
const INFLATE_STATE_BYTES: u64 = 44 * 1024;

pub type Flate = FirstAttempt<ZlibInflater>;

pub fn flate(limit: Option<u64>, work: &WorkMeter) -> Flate {
    FirstAttempt::new(ZlibInflater::new(work), LoneReturn::KeptAsDecoded, limit)
}

pub struct ZlibInflater {
    decompress: BlockMeteredInflater,
    step: Vec<u8>,
}

impl ZlibInflater {
    fn new(work: &WorkMeter) -> Self {
        Self {
            decompress: BlockMeteredInflater::new(InflatedFormat::Zlib, work.clone()),
            step: vec![0; OUTPUT_STEP_BYTES],
        }
    }
}

impl Inflater for ZlibInflater {
    fn restart(&mut self) {
        self.decompress.reset(InflatedFormat::Zlib);
    }

    fn kept_bytes(&self) -> u64 {
        u64::try_from(self.step.capacity())
            .unwrap_or(u64::MAX)
            .saturating_add(INFLATE_STATE_BYTES)
    }

    fn inflate(&mut self, input: &[u8], output: &mut Vec<u8>) -> (usize, Inflation) {
        let read_before = self.decompress.total_in();
        let written_before = self.decompress.total_out();
        let result = self.decompress.inflate(input, &mut self.step);
        let consumed = usize::try_from(self.decompress.total_in().saturating_sub(read_before))
            .unwrap_or(usize::MAX)
            .min(input.len());
        let produced = usize::try_from(self.decompress.total_out().saturating_sub(written_before))
            .unwrap_or(usize::MAX);
        output.extend_from_slice(self.step.get(..produced).unwrap_or_default());
        let inflation = match result {
            Inflated::Ended => Inflation::Ended,
            Inflated::Corrupt => Inflation::Broken,
            Inflated::Progressed | Inflated::Stalled if consumed == 0 && produced == 0 => {
                Inflation::WantsInput
            }
            Inflated::WorkSpent => Inflation::WantsInput,
            Inflated::Progressed | Inflated::Stalled => Inflation::Producing,
        };
        (consumed, inflation)
    }
}
