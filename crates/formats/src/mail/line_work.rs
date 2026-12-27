use debar_matching::ByteWork;
use debar_platform::input::InputError;

use crate::object::Object;

const WORK_OF_A_PART_IN_BYTES: usize = 3_600;

pub fn charge_a_header_line(object: &Object<'_>, length: usize) -> Result<(), InputError> {
    charge(object, length)
}

pub fn charge_a_part(object: &Object<'_>) -> Result<(), InputError> {
    charge(object, WORK_OF_A_PART_IN_BYTES)
}

fn charge(object: &Object<'_>, bytes: usize) -> Result<(), InputError> {
    let mut left = u64::try_from(bytes).unwrap_or(u64::MAX);
    while left > 0 {
        let charged = left.min(ByteWork::ConvertedAgain.most_bytes_charged_at_once());
        object
            .work()
            .charge_bytes_within_the_budget(ByteWork::ConvertedAgain, charged)?;
        left = left.saturating_sub(charged);
    }
    Ok(())
}
