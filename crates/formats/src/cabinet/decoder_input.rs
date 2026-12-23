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
