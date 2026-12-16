use debar_platform::input::InputError;

use crate::byte_store::Production;
use crate::decoder_history::DecoderMemory;
use crate::object::Object;

pub trait ByteStream<'o>: Sized {
    fn from_the_start(source: &Object<'o>, decoder_memory: DecoderMemory) -> Self;

    fn next_bytes(
        &mut self,
        into: &mut [u8],
        kept_so_far: &dyn Production,
    ) -> Result<usize, InputError>;
}
