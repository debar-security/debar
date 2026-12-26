use debar_matching::DecodingWork;
use lzma_rust2::filter::StreamFilter;

pub struct FilterChain {
    stages: Vec<Stage>,
}

struct Stage {
    filter: StreamFilter,
    held_back: Vec<u8>,
}

impl FilterChain {
    pub fn decoding_in_order(filters: Vec<StreamFilter>) -> Self {
        Self {
            stages: filters
                .into_iter()
                .map(|filter| Stage {
                    filter,
                    held_back: Vec::new(),
                })
                .collect(),
        }
    }

    pub fn work_to_undo_in(&self, bytes: usize) -> DecodingWork {
        DecodingWork::FiltersUndone {
            filters: u64::try_from(self.stages.len()).unwrap_or(u64::MAX),
            bytes: u64::try_from(bytes).unwrap_or(u64::MAX),
        }
    }

    pub fn push(&mut self, decoded: &[u8], settled: &mut Vec<u8>) {
        let mut carried = decoded.to_vec();
        for stage in &mut self.stages {
            stage.held_back.append(&mut carried);
            let done = stage.filter.decode(&mut stage.held_back);
            carried = stage.held_back.drain(..done).collect();
        }
        settled.append(&mut carried);
    }

    pub fn finish(&mut self, settled: &mut Vec<u8>) {
        let mut carried = Vec::new();
        for stage in &mut self.stages {
            stage.held_back.append(&mut carried);
            stage.filter.decode(&mut stage.held_back);
            stage.filter.finish();
            carried = std::mem::take(&mut stage.held_back);
        }
        settled.append(&mut carried);
    }
}
