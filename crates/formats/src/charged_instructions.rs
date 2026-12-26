use debar_matching::{INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, WorkMeter};
use debar_platform::input::InputError;

pub fn charge_instructions(work: &WorkMeter, instructions: u64) -> Result<(), InputError> {
    work.charge_within_the_budget(instructions.div_ceil(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS))
}
