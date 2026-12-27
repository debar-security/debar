use debar_platform::input::InputError;

use crate::encoded_scripts::block_of_a_text::Block;
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::encoded_scripts::readings_of_a_block::readings_of;
use crate::encoded_scripts::script_of_a_block::script_of;
use crate::encoded_scripts::splitting_rule::SplittingRule;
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
    let text = marks.characters();
    let each_byte_alone = script_of(block, text, SplittingRule::EachByteAlone, None)?;
    let readings = readings_of(block, each_byte_alone, text)?;
    let mut ends: Vec<u64> = readings
        .whole
        .iter()
        .map(|reading| reading.ends_at)
        .collect();
    ends.sort_unstable();
    ends.dedup();
    Ok(WholeReadings {
        goes_on_at: readings.go_on_at(each_byte_alone),
        ends,
    })
}
