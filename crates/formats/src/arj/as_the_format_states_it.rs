use debar_platform::input::{InputError, ObjectBytes};

use crate::arj::headers::{
    HeaderFound, Read, Stated, a_header_without_its_size_stands_at, first_header_that_holds_near,
    read_as_the_format_states_it,
};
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
    TheEnd,
    Damage,
    DamageBefore(HeaderFound),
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
            if a_header_without_its_size_stands_at(archive, ends_at)? {
                return Ok(damage);
            }
            let next = another_archive_at(archive, ends_at)?;
            if next.is_none()
                && let Some(found) = first_header_that_holds_near(archive, ends_at)?
            {
                return Ok(Step {
                    stands: Stands::DamageBefore(found),
                    next: None,
                });
            }
            return Ok(Step {
                stands: Stands::TheEnd,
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
