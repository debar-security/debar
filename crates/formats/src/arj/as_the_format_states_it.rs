use debar_platform::input::{InputError, ObjectBytes};

use crate::arj::header_search::{a_header_stands_whatever_its_check, a_header_that_holds_is};
use crate::arj::headers::{
    Read, Stated, a_header_without_its_size_stands_at, read_as_the_format_states_it,
};
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    AnArchive,
    AMember,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub at: u64,
    pub expected: Expected,
}

impl Place {
    pub const THE_START: Self = Self {
        at: 0,
        expected: Expected::AnArchive,
    };
}

pub enum Stands {
    AnArchive(Stated),
    AMember(Stated),
    TheEnd { ends_at: u64 },
    Damage,
}

pub struct Step {
    pub stands: Stands,
    pub next: Option<Place>,
}

pub fn step_at(archive: &Object<'_>, place: Place) -> Result<Step, InputError> {
    let damage = Step {
        stands: Stands::Damage,
        next: None,
    };
    let stated = match read_as_the_format_states_it(archive, place.at)? {
        Read::Header(stated) => stated,
        Read::Broken { .. } => return Ok(damage),
        Read::EndOfTheArchive { ends_at } => {
            let next = another_archive_at(archive, ends_at)?;
            if next.is_none()
                && (a_header_without_its_size_stands_at(archive, ends_at)?
                    || a_header_holds_from(archive, ends_at)?)
            {
                return Ok(damage);
            }
            return Ok(Step {
                stands: Stands::TheEnd { ends_at },
                next,
            });
        }
    };
    Ok(match place.expected {
        Expected::AnArchive => Step {
            next: Some(Place {
                at: stated.member.data_at,
                expected: Expected::AMember,
            }),
            stands: Stands::AnArchive(stated),
        },
        Expected::AMember => Step {
            next: Some(Place {
                at: stated.member.ends_at(),
                expected: Expected::AMember,
            })
            .filter(|next| next.at <= archive.length()),
            stands: Stands::AMember(stated),
        },
    })
}

pub fn end_of_an_archive(archive: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut place = Place::THE_START;
    loop {
        let step = step_at(archive, place)?;
        match (step.stands, step.next) {
            (Stands::Damage, _) | (Stands::AnArchive(_) | Stands::AMember(_), None) => {
                return Ok(Vec::new());
            }
            (Stands::TheEnd { ends_at }, None) => return Ok(vec![ends_at]),
            (_, Some(next)) => place = next,
        }
    }
}

pub fn a_header_may_stand_from(archive: &Object<'_>, from: u64) -> Result<bool, InputError> {
    let the_rest = ObjectWindow {
        offset: from,
        length: archive.length().saturating_sub(from),
    };
    Ok(a_header_without_its_size_stands_at(archive, from)?
        || a_header_stands_whatever_its_check(archive, the_rest)?)
}

fn a_header_holds_from(archive: &Object<'_>, from: u64) -> Result<bool, InputError> {
    let the_rest = ObjectWindow {
        offset: from,
        length: archive.length().saturating_sub(from),
    };
    a_header_that_holds_is(archive, the_rest, |_| Ok(true))
}

fn another_archive_at(archive: &Object<'_>, at: u64) -> Result<Option<Place>, InputError> {
    Ok(match read_as_the_format_states_it(archive, at)? {
        Read::Header(stated) if stated.check_holds => Some(Place {
            at,
            expected: if stated.member.describes_an_archive() {
                Expected::AnArchive
            } else {
                Expected::AMember
            },
        }),
        Read::Header(_) | Read::EndOfTheArchive { .. } | Read::Broken { .. } => None,
    })
}
