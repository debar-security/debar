use crate::cabinet::data_blocks::{BlockLayout, DataBlocks};
use crate::decoder_history::DecoderHistory;
use crate::lzx::{LzxFrames, LzxWindow, StartsAnLzxFolder};
use crate::object::Object;

pub struct LzxFolderOfACabinet {
    pub layout: BlockLayout,
    pub window: LzxWindow,
}

impl StartsAnLzxFolder for LzxFolderOfACabinet {
    type Compressed = DataBlocks;

    fn window_bytes(&self) -> usize {
        self.window.bytes()
    }

    fn frames<'o>(
        &self,
        cabinet: &Object<'o>,
        read_before_up_to: u64,
        whole_window: DecoderHistory,
    ) -> Option<LzxFrames<'o, DataBlocks>> {
        let blocks = DataBlocks::opened(cabinet, self.layout, read_before_up_to)?;
        Some(LzxFrames::new(
            cabinet.clone(),
            blocks,
            self.window,
            whole_window,
        ))
    }
}
