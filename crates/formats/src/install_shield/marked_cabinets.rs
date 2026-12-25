use debar_platform::input::InputError;

use crate::accounts::everything_in;
use crate::install_shield::cabinet_tables::{CabinetTables, Listed};
use crate::install_shield::cabinet_volumes::{FIRST_VOLUME, Volume};
use crate::module::HeaderCheck;
use crate::object::Object;

const UNITS_FOR_TABLES_LOOKED_AT: u64 = 64;

pub fn check_of_a_cabinet(from: &Object<'_>) -> Result<HeaderCheck, InputError> {
    let window = everything_in(from);
    let Some(volume) = Volume::read_from(from, FIRST_VOLUME, window)? else {
        return Ok(HeaderCheck::Fails);
    };
    if !volume.is_headed_as_written() {
        return Ok(HeaderCheck::Fails);
    }
    if volume.states_no_tables() {
        return Ok(HeaderCheck::HoldsToTheEnd);
    }
    from.work()
        .charge_within_the_budget(UNITS_FOR_TABLES_LOOKED_AT)?;
    let Some(mut tables) = CabinetTables::listed_in(from, window)? else {
        return Ok(HeaderCheck::Fails);
    };
    let mut ends_at = volume.where_its_tables_end();
    let mut one_was_listed = false;
    for index in 0..tables.count {
        match tables.file(index)? {
            Listed::File(file) => {
                ends_at = ends_at.max(volume.where_its_piece_ends(&file));
            }
            Listed::WithoutDataOfItsOwn => {}
            Listed::BeyondTheTables if one_was_listed => return Ok(HeaderCheck::HoldsToTheEnd),
            Listed::BeyondTheTables => return Ok(HeaderCheck::Fails),
        }
        one_was_listed = true;
    }
    Ok(if ends_at > window.length {
        HeaderCheck::HoldsToTheEnd
    } else if one_was_listed {
        HeaderCheck::Holds { length: ends_at }
    } else {
        HeaderCheck::Fails
    })
}
