use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

pub const LONGEST_PATH: u64 = 4095;
const LONGEST_NAME_IN_A_PATH: usize = 255;

pub fn names_a_path(object: &Object<'_>, window: ObjectWindow) -> Result<bool, InputError> {
    if window.length > LONGEST_PATH {
        return Ok(false);
    }
    let mut path = vec![0; usize::try_from(window.length).unwrap_or(0)];
    object.read_at(window.offset, &mut path)?;
    Ok(is_a_path_a_reader_can_open(&path))
}

pub fn is_a_path_a_reader_can_open(path: &[u8]) -> bool {
    u64::try_from(path.len()).is_ok_and(|length| length <= LONGEST_PATH)
        && path.split(|byte| *byte == b'/').all(|name| {
            name.len() <= LONGEST_NAME_IN_A_PATH && !name.iter().any(u8::is_ascii_control)
        })
}
