use debar_platform::input::InputError;

use crate::object::Object;
use crate::rar::headers::{Format, Read};
use crate::rar::{rar4_headers, rar5_headers, rar14_headers};

pub fn block_at(
    format: Format,
    archive: &Object<'_>,
    at: u64,
    before_the_main_header: bool,
) -> Result<Read, InputError> {
    match format {
        Format::Rar14 => rar14_headers::block_at(archive, at, before_the_main_header),
        Format::Rar4 => rar4_headers::block_at(archive, at),
        Format::Rar5 => rar5_headers::block_at(archive, at),
    }
}
