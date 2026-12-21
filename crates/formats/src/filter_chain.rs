use debar_matching::{Codec, WorkMeter};
use debar_platform::input::InputError;
use lzma_rust2::filter::StreamFilter;

use crate::codec_input::CodecInput;

pub struct FilterChain {
    stages: Vec<Stage>,
    conversion: CodecInput,
}

struct Stage {
    filter: StreamFilter,
    held_back: Vec<u8>,
}

impl FilterChain {
    pub fn decoding_in_order(filters: Vec<StreamFilter>, work: WorkMeter) -> Self {
        Self {
            stages: filters
                .into_iter()
                .map(|filter| Stage {
                    filter,
                    held_back: Vec::new(),
                })
                .collect(),
            conversion: CodecInput::new(Codec::BranchConversion, work),
        }
    }

    pub fn push(&mut self, decoded: &[u8], settled: &mut Vec<u8>) -> Result<(), InputError> {
        let mut carried = decoded.to_vec();
        for stage in &mut self.stages {
            self.conversion.produced(byte_count(&carried))?;
            stage.held_back.append(&mut carried);
            let done = stage.filter.decode(&mut stage.held_back);
            carried = stage.held_back.drain(..done).collect();
        }
        settled.append(&mut carried);
        Ok(())
    }

    pub fn finish(&mut self, settled: &mut Vec<u8>) -> Result<(), InputError> {
        let mut carried = Vec::new();
        for stage in &mut self.stages {
            self.conversion.produced(byte_count(&carried))?;
            stage.held_back.append(&mut carried);
            stage.filter.decode(&mut stage.held_back);
            stage.filter.finish();
            carried = std::mem::take(&mut stage.held_back);
        }
        settled.append(&mut carried);
        Ok(())
    }
}

fn byte_count(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}
