use debar_matching::WorkMeter;

use crate::inflater::{self, DataWhenItRanOut, Inflated, InflatedFormat};

use crate::pdf::filters::first_attempt::{FirstAttempt, Inflater, Inflation, LoneReturn, RanOut};

const OUTPUT_STEP_BYTES: usize = 32 * 1024;

pub type Flate = FirstAttempt<ZlibInflater>;

pub fn flate(limit: Option<u64>, work: &WorkMeter) -> Flate {
    FirstAttempt::new(ZlibInflater::new(work), LoneReturn::KeptAsDecoded, limit)
}

pub struct ZlibInflater {
    decompress: inflater::Inflater,
    step: Vec<u8>,
}

impl ZlibInflater {
    fn new(work: &WorkMeter) -> Self {
        Self {
            decompress: inflater::Inflater::new(InflatedFormat::Zlib, work.clone()),
            step: vec![0; OUTPUT_STEP_BYTES],
        }
    }
}

impl Inflater for ZlibInflater {
    fn restart(&mut self) {
        self.decompress.reset(InflatedFormat::Zlib);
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
            Inflated::Corrupt if self.decompress.made_everything_before_failing() => {
                Inflation::Broken
            }
            Inflated::Corrupt => Inflation::Damaged,
            Inflated::Stalled => Inflation::WantsInput,
            Inflated::WorkSpent => Inflation::WorkSpent,
            Inflated::Progressed => Inflation::Producing,
        };
        (consumed, inflation)
    }

    fn ran_out(&mut self) -> RanOut {
        match self.decompress.data_when_it_ran_out() {
            DataWhenItRanOut::Cut => RanOut::InsideItsData,
            DataWhenItRanOut::WholeAfterABlock => RanOut::WhereMoreDataMayFollow,
            DataWhenItRanOut::WholeButForItsChecksum => RanOut::AfterItsLastData,
        }
    }
}
