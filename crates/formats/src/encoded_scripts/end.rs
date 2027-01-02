use debar_platform::input::InputError;

use crate::encoded_scripts::block_of_a_text::Block;
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::encoded_scripts::readings_of_a_block::whole_readings_of;
use crate::encoded_scripts::script_of_a_block::script_of;
use crate::encoded_scripts::splitting_rule::SplittingRule;
use crate::held_bytes::BoundedMemory;
use crate::module::ModuleError;
use crate::object::Object;

pub fn end_of_a_file(file: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut marks = MarksInAText::from(file.clone(), 0);
    let mut ends = Vec::new();
    while let Some((_, block)) = marks.next_block()? {
        let ends_of_the_block = match ends_of(block, &mut marks) {
            Ok(ends_of_the_block) => ends_of_the_block,
            Err(ModuleError::Input(error)) => return Err(error),
            Err(_) => return Ok(Vec::new()),
        };
        if !ends_of_the_block.is_empty() {
            ends = ends_of_the_block;
        }
    }
    Ok(ends)
}

fn ends_of(block: Block, marks: &mut MarksInAText<'_>) -> Result<Vec<u64>, ModuleError> {
    let text = marks.characters();
    let each_byte_alone = script_of(block, text, SplittingRule::EachByteAlone, None)?;
    let mut ends: Vec<u64> = whole_readings_of(block, each_byte_alone, text)?
        .iter()
        .map(|reading| reading.ends_at)
        .collect();
    marks.go_on_from(each_byte_alone.ends_at);
    ends.sort_unstable();
    ends.dedup();
    Ok(ends)
}
