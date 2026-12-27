use crate::encoded_scripts::alphabet::escaped;
use crate::encoded_scripts::block_of_a_text::{Block, BlockRead, HighBytes};
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::module::ModuleError;

#[derive(Debug, Clone, Copy)]
pub enum ReadInPairs {
    No,
    Instead(Block),
    AsWell(Block),
}

pub fn read_in_pairs(
    block: Block,
    standing_alone: BlockRead,
    marks: &mut MarksInAText<'_>,
) -> Result<ReadInPairs, ModuleError> {
    if !standing_alone.held_a_high_byte || !block.is_in_one_byte_characters() {
        return Ok(ReadInPairs::No);
    }
    let stretch = marks.stretch_up_to_the_next_block(standing_alone.ends_at)?;
    let block = block.cut_at(stretch.ends_at);
    if standing_alone.is_whole {
        let its_last_character_opens_an_escape = marks
            .characters()
            .byte(standing_alone.ends_at)?
            .is_some_and(|follows| escaped(follows).is_some());
        let may_go_on = its_last_character_opens_an_escape || stretch.holds_the_end_of_a_block;
        return Ok(if may_go_on {
            ReadInPairs::AsWell(block)
        } else {
            ReadInPairs::No
        });
    }
    let read = block.decode(marks.characters(), HighBytes::LeadPairs, None)?;
    Ok(if read.is_whole {
        ReadInPairs::Instead(block)
    } else {
        ReadInPairs::No
    })
}
