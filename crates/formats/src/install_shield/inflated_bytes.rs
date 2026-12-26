use debar_platform::input::InputError;

use crate::object::Object;

const INFLATED_FOR_A_UNIT: usize = 8;

pub fn charge_inflated(object: &Object<'_>, bytes: usize) -> Result<(), InputError> {
    let units = u64::try_from(bytes.div_ceil(INFLATED_FOR_A_UNIT)).unwrap_or(u64::MAX);
    object.work().charge_within_the_budget(units)?;
    object.charge_decoded(bytes)
}
