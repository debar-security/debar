use debar_platform::input::InputError;

use crate::encoded_scripts::block_of_a_text::{Block, HighBytes};
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::encoded_scripts::readings_of_a_block::{ReadInPairs, read_in_pairs};
use crate::held_bytes::BoundedMemory;
use crate::module::ModuleError;
use crate::object::Object;

pub fn end_of_a_file(file: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut marks = MarksInAText::from(file.clone(), 0);
    let mut ends = Vec::new();
    while let Some((_, block)) = marks.next_block()? {
        let read = match whole_readings_of(block, &mut marks) {
            Ok(read) => read,
            Err(ModuleError::Input(error)) => return Err(error),
            Err(_) => return Ok(Vec::new()),
        };
        marks.go_on_from(read.goes_on_at);
        if !read.ends.is_empty() {
            ends = read.ends;
        }
    }
    Ok(ends)
}

struct WholeReadings {
    ends: Vec<u64>,
    goes_on_at: u64,
}

fn whole_readings_of(
    block: Block,
    marks: &mut MarksInAText<'_>,
) -> Result<WholeReadings, ModuleError> {
    let standing_alone = block.decode(marks.characters(), HighBytes::StandAlone, None)?;
    let in_pairs = match read_in_pairs(block, standing_alone, marks)? {
        ReadInPairs::No => None,
        ReadInPairs::Instead(block) | ReadInPairs::AsWell(block) => {
            Some(block.decode(marks.characters(), HighBytes::LeadPairs, None)?)
        }
    };
    let ends: Vec<u64> = [Some(standing_alone), in_pairs]
        .into_iter()
        .flatten()
        .filter(|read| read.is_whole)
        .map(|read| read.ends_at)
        .collect();
    Ok(WholeReadings {
        goes_on_at: ends.first().copied().unwrap_or(standing_alone.ends_at),
        ends,
    })
}
