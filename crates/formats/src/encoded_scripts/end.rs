use debar_platform::input::InputError;

use crate::encoded_scripts::block_of_a_text::HighBytes;
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::held_bytes::BoundedMemory;
use crate::module::ModuleError;
use crate::object::Object;

pub fn end_of_a_file(file: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut marks = MarksInAText::from(file.clone(), 0);
    let mut end = None;
    while let Some((_, block)) = marks.next_block()? {
        for high_bytes in [HighBytes::StandAlone, HighBytes::LeadPairs] {
            let read = match block.decode(marks.characters(), high_bytes, None) {
                Ok(read) => read,
                Err(ModuleError::Input(error)) => return Err(error),
                Err(_) => return Ok(Vec::new()),
            };
            marks.go_on_from(read.ends_at);
            if read.is_whole {
                end = Some(read.ends_at);
            }
            if read.is_whole || !read.held_a_high_byte {
                break;
            }
        }
    }
    Ok(end.into_iter().collect())
}
