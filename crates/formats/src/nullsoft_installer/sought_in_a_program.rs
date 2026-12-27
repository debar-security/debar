use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes as _};
use memchr::memmem;

use crate::nullsoft_installer::first_header::{FIRST_HEADER_BYTES, FLAGS_BYTES, FirstHeader, MARK};
use crate::nullsoft_installer::is_an_installer;
use crate::object::Object;

const STARTS_SOUGHT_AT_ONCE: u64 = 64 * 1024;
const UNITS_FOR_A_PROGRAM: u64 = 160;
const UNITS_FOR_A_MARK: u64 = 64;

pub fn a_program_holds_an_unopened_installer(
    program: &Object<'_>,
    mut is_opened_at: impl FnMut(u64) -> bool,
) -> Result<bool, InputError> {
    let work = program.work();
    work.charge_within_the_budget(UNITS_FOR_A_PROGRAM)?;
    let mark = memmem::Finder::new(MARK);
    let mark_less_a_byte = u64::try_from(MARK.len())
        .unwrap_or(u64::MAX)
        .saturating_sub(1);
    let mut held = Vec::new();
    let mut at = FLAGS_BYTES;
    while at < program.length() {
        let length = program
            .length()
            .saturating_sub(at)
            .min(STARTS_SOUGHT_AT_ONCE.saturating_add(mark_less_a_byte));
        work.charge_bytes_within_the_budget(ByteWork::Searched, length)?;
        held.resize(usize::try_from(length).unwrap_or(0), 0);
        program.read_at(at, &mut held)?;
        for found in mark.find_iter(&held) {
            work.charge_within_the_budget(UNITS_FOR_A_MARK)?;
            let starts_at = at
                .saturating_add(u64::try_from(found).unwrap_or(u64::MAX))
                .saturating_sub(FLAGS_BYTES);
            if an_installer_starts_at(program, starts_at)? && !is_opened_at(starts_at) {
                return Ok(true);
            }
        }
        at = at.saturating_add(STARTS_SOUGHT_AT_ONCE);
    }
    Ok(false)
}

fn an_installer_starts_at(program: &Object<'_>, starts_at: u64) -> Result<bool, InputError> {
    let length = program.length().saturating_sub(starts_at);
    if length < FIRST_HEADER_BYTES {
        return Ok(false);
    }
    let Some(installer) = program.window(starts_at, length) else {
        return Ok(false);
    };
    let Some(header) = FirstHeader::read(&installer)? else {
        return Ok(false);
    };
    Ok(header.has_only_known_flags() || is_an_installer(&installer, &header)?)
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const NOTHING_IS_OPENED: fn(u64) -> bool = |_| false;

    fn first_header(flags: u32) -> Vec<u8> {
        let mut header = flags.to_le_bytes().to_vec();
        header.extend(MARK);
        header.extend(100u32.to_le_bytes());
        header.extend(200u32.to_le_bytes());
        header
    }

    fn program(length: usize, headers: &[(usize, u32)]) -> Object<'static> {
        let mut bytes = vec![0; length];
        for (at, flags) in headers {
            let header = first_header(*flags);
            bytes[*at..][..header.len()].copy_from_slice(&header);
        }
        Object::held(bytes, WorkMeter::unlimited())
    }

    #[test]
    fn an_installer_is_found_wherever_it_starts() {
        let at_once = usize::try_from(STARTS_SOUGHT_AT_ONCE).unwrap();
        let length = at_once * 2 + 100;
        let around_the_seam = at_once - 40..at_once + 40;
        for starts_at in [0, 1, 512, length - 28].into_iter().chain(around_the_seam) {
            let program = program(length, &[(starts_at, 0)]);
            assert!(
                a_program_holds_an_unopened_installer(&program, NOTHING_IS_OPENED).unwrap(),
                "{starts_at}"
            );
        }
        let without = program(length, &[]);
        assert!(!a_program_holds_an_unopened_installer(&without, NOTHING_IS_OPENED).unwrap());
    }

    #[test]
    fn a_mark_with_no_first_header_around_it_is_no_installer() {
        let only_a_mark = program(4_000, &[(512, 0x4141_4141)]);
        assert!(!a_program_holds_an_unopened_installer(&only_a_mark, NOTHING_IS_OPENED).unwrap());
        let mut cut = vec![0; 4_000];
        cut.extend(&first_header(0)[..27]);
        let cut = Object::held(cut, WorkMeter::unlimited());
        assert!(!a_program_holds_an_unopened_installer(&cut, NOTHING_IS_OPENED).unwrap());
    }

    #[test]
    fn an_installer_opened_already_is_passed_over_for_the_next() {
        let program = program(4_000, &[(512, 0), (1_024, 0)]);
        let holds_one = |opened: &[u64]| {
            a_program_holds_an_unopened_installer(&program, |at| opened.contains(&at)).unwrap()
        };
        assert!(holds_one(&[512]));
        assert!(holds_one(&[1_024]));
        assert!(!holds_one(&[512, 1_024]));
    }

    #[test]
    fn the_search_takes_work_in_step_with_the_size_of_the_program() {
        let work_for = |length: usize| {
            let work = WorkMeter::unlimited();
            let marks: Vec<_> = (0..length / 64 - 1).map(|at| (at * 64, 0)).collect();
            let program = program(length, &marks).read_again_and_metered_by(work.clone());
            a_program_holds_an_unopened_installer(&program, |_| true).unwrap();
            work.spent()
        };
        let mut before = work_for(1 << 18);
        for length in [1 << 19, 1 << 20, 1 << 21] {
            let work = work_for(length);
            assert!(
                work > before && work < before * 9 / 4,
                "{length}: {before}, {work}"
            );
            before = work;
        }
    }
}
