mod kriz;
mod magistr;
mod parite;
mod polipos;

use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::context::{InfectorLookedFor, InfectorsLookedFor};
use crate::facts::FileInfector;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::signature_program::{ExecutableFacts, ExecutableHeaders, ExecutableSectionFacts};

const CHARACTERISTICS_AT: usize = 22;
const IS_A_LIBRARY: u16 = 0x2000;

pub fn infectors_marking(
    object: &Object<'_>,
    executable: &ExecutableFacts,
    looked_for: InfectorsLookedFor,
) -> Result<Vec<FileInfector>, InputError> {
    let (Some(headers), Some(last)) = (&executable.headers, executable.sections.last()) else {
        return Ok(Vec::new());
    };
    let suspect = Suspect {
        object,
        work: object.work(),
        executable,
        headers,
        last,
    };
    let mut found = Vec::new();
    let is_a_program = !suspect.is_a_library();
    if is_a_program && looked_for.looks_for(InfectorLookedFor::Parite) && parite::marks(&suspect)? {
        found.push(FileInfector::Parite);
    }
    if looked_for.looks_for(InfectorLookedFor::Kriz) && kriz::marks(&suspect)? {
        found.push(FileInfector::Kriz);
    }
    if is_a_program && looked_for.looks_for(InfectorLookedFor::Magistr) {
        found.extend(magistr::marks(&suspect)?);
    }
    if is_a_program && looked_for.looks_for(InfectorLookedFor::Polipos) && polipos::marks(&suspect)?
    {
        found.push(FileInfector::Polipos);
    }
    Ok(found)
}

struct Suspect<'s, 'o> {
    object: &'s Object<'o>,
    work: WorkMeter,
    executable: &'s ExecutableFacts,
    headers: &'s ExecutableHeaders,
    last: &'s ExecutableSectionFacts,
}

impl Suspect<'_, '_> {
    fn is_a_library(&self) -> bool {
        Fields::of(&self.headers.file_header).u16_at(CHARACTERISTICS_AT) & IS_A_LIBRARY != 0
    }
}

fn lies_in(section: &ExecutableSectionFacts, at: u32, length: u32) -> bool {
    let end = |start: u32, length: u32| u64::from(start).saturating_add(u64::from(length));
    at >= section.start && end(at, length) <= end(section.start, section.length)
}
