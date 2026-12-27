use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

const UNITS_FOR_THE_HEADER: u64 = 20;
const UNITS_FOR_THE_PADDING: u64 = 20;
const HEADER_BYTES: usize = 128;
const PADDED_TO: u64 = 128;
const LONG_NAME: u8 = 64;
const SAID_AT: u64 = 10;

pub struct Forks {
    pub data: ObjectWindow,
    pub resources: ObjectWindow,
    pub are_all_the_file_holds: bool,
}

struct PaddedLengths {
    second_header: u64,
    comment: u64,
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
    let (Some(&[c0, c1]), Some(&[s0, s1])) = (header.get(99..101), header.get(120..122)) else {
        return Ok(None);
    };
    let padded = PaddedLengths {
        second_header: u64::from(u16::from_be_bytes([s0, s1])).next_multiple_of(PADDED_TO),
        comment: u64::from(u16::from_be_bytes([c0, c1])).next_multiple_of(PADDED_TO),
    };
    let data = ObjectWindow {
        offset: attached
            .offset
            .saturating_add(header.length())
            .saturating_add(padded.second_header),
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
    if !fit {
        return Ok(None);
    }
    let after_the_comment = resources
        .offset
        .saturating_add(resources.length.next_multiple_of(PADDED_TO))
        .saturating_add(padded.comment);
    let are_all_the_file_holds = attached.end() <= after_the_comment
        && is_followed_by_padding(data, attached, file)?
        && is_followed_by_padding(resources, attached, file)?;
    Ok(Some(Forks {
        data,
        resources,
        are_all_the_file_holds,
    }))
}

fn is_followed_by_padding(
    fork: ObjectWindow,
    attached: ObjectWindow,
    file: &Object<'_>,
) -> Result<bool, InputError> {
    let padded_to = fork
        .offset
        .saturating_add(fork.length.next_multiple_of(PADDED_TO))
        .min(attached.end());
    let length = usize::try_from(padded_to.saturating_sub(fork.end())).unwrap_or(usize::MAX);
    let mut padding = [0; HEADER_BYTES];
    let Some(padding) = padding.get_mut(..length) else {
        return Ok(false);
    };
    if padding.is_empty() {
        return Ok(true);
    }
    file.work()
        .charge_within_the_budget(UNITS_FOR_THE_PADDING)?;
    file.read_at(fork.end(), padding)?;
    Ok(padding.iter().all(|byte| *byte == 0))
}
