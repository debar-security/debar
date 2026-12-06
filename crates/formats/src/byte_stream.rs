use debar_platform::input::InputError;

use crate::object::Object;

pub trait ByteStream<'o>: Sized {
    fn from_the_start(source: &Object<'o>, largest_history: u64) -> Self;

    fn next_bytes(&mut self, into: &mut [u8]) -> Result<usize, InputError>;
}
