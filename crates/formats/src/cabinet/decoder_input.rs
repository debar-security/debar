use debar_platform::input::InputError;

use crate::cabinet::data_blocks::DataBlocks;
use crate::compressed_input::{self, CompressedBytes};
use crate::object::Object;

pub use crate::compressed_input::InputHalt;

pub type DecoderInput<'o> = compressed_input::DecoderInput<'o, DataBlocks>;

impl CompressedBytes for DataBlocks {
    fn read_into(
        &mut self,
        cabinet: &Object<'_>,
        wanted: u64,
        into: &mut Vec<u8>,
    ) -> Result<bool, InputError> {
        self.read_into(cabinet, wanted, into)
    }

    fn read_up_to(&self) -> u64 {
        self.read_up_to()
    }

    fn declared_decoded_length(&self) -> Option<u64> {
        self.declared_decoded_length()
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::{Codec, WorkMeter};

    use super::DecoderInput;
    use crate::cabinet::data_blocks::{BlockLayout, DataBlocks};
    use crate::object::Object;

    const BLOCK_BYTES: u16 = 6_000;
    const BLOCK_HEADER_BYTES: usize = 8;

    fn spent_on_taking(bytes: usize) -> u64 {
        let [low, high] = BLOCK_BYTES.to_le_bytes();
        let mut block = vec![0, 0, 0, 0, low, high, low, high];
        block.resize(BLOCK_HEADER_BYTES + usize::from(BLOCK_BYTES), b'a');
        let work = WorkMeter::unlimited();
        let cabinet = Object::held(block, WorkMeter::unlimited());
        let layout = BlockLayout {
            data_at: 0,
            blocks: 1,
            reserve: 0,
        };
        let blocks = DataBlocks::opened(&cabinet, layout, 0).unwrap();
        let mut input = DecoderInput::new(
            cabinet.read_again_and_metered_by(work.clone()),
            blocks,
            Codec::Mszip,
        );
        for _ in 0..bytes {
            assert!(matches!(input.byte(), Ok(b'a')));
        }
        drop(input);
        work.spent()
    }

    #[test]
    fn the_bytes_handed_out_are_paid_for_and_those_only_read_ahead_are_not() {
        let one = spent_on_taking(1);
        let whole_block = spent_on_taking(usize::from(BLOCK_BYTES));
        assert!(one < 50, "{one}");
        assert!(whole_block > u64::from(BLOCK_BYTES), "{whole_block}");
    }
}
