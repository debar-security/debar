use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

const UNITS_FOR_THE_HEADER: u64 = 20;
const HEADER_BYTES: usize = 128;
const PADDED_TO: u64 = 128;
const LONG_NAME: u8 = 64;
const SAID_AT: u64 = 10;

pub struct Forks {
    pub data: ObjectWindow,
    pub resources: ObjectWindow,
}

pub fn is_said_to_be_of_a_macintosh(
    rendering: ObjectWindow,
    file: &Object<'_>,
) -> Result<bool, InputError> {
    let mut how_it_is_kept = [0; 4];
    if rendering.length < SAID_AT.saturating_add(how_it_is_kept.length()) {
        return Ok(false);
    }
    file.work().charge_within_the_budget(UNITS_FOR_THE_HEADER)?;
    file.read_at(
        rendering.offset.saturating_add(SAID_AT),
        &mut how_it_is_kept,
    )?;
    Ok(u32::from_le_bytes(how_it_is_kept) & 1 != 0)
}

pub fn forks_of(attached: ObjectWindow, file: &Object<'_>) -> Result<Option<Forks>, InputError> {
    let mut header = [0; HEADER_BYTES];
    if attached.length < header.length() {
        return Ok(None);
    }
    file.work().charge_within_the_budget(UNITS_FOR_THE_HEADER)?;
    file.read_at(attached.offset, &mut header)?;
    let [0, 1..LONG_NAME, named @ ..] = &header else {
        return Ok(None);
    };
    let Some(&[0, _, _, _, _, _, _, _, 0, d0, d1, d2, d3, r0, r1, r2, r3]) = named.get(72..89)
    else {
        return Ok(None);
    };
    let Some(&[s0, s1]) = header.get(120..122) else {
        return Ok(None);
    };
    let data = ObjectWindow {
        offset: attached
            .offset
            .saturating_add(header.length())
            .saturating_add(u64::from(u16::from_be_bytes([s0, s1])).next_multiple_of(PADDED_TO)),
        length: u64::from(u32::from_be_bytes([d0, d1, d2, d3])),
    };
    let resources = ObjectWindow {
        offset: data
            .offset
            .saturating_add(data.length.next_multiple_of(PADDED_TO)),
        length: u64::from(u32::from_be_bytes([r0, r1, r2, r3])),
    };
    let fit = data.end() <= attached.end()
        && (resources.length == 0 || resources.end() <= attached.end());
    Ok(fit.then_some(Forks { data, resources }))
}
