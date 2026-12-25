#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;

use cap::Cap;
use debar_formats::{ExecutableImports, ImportsWanted, executable_imports};
use debar_matching::{DigestNeed, ObjectDigests, WorkMeter};
use debar_platform::input::InputError;

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 16 * 1024 * 1024;
const WORK_ALLOWED: u64 = 200_000;
const WORK_OF_ONE_STEP: u64 = 4_096;
const LONGEST_TEXT_OF_A_FUNCTION: u64 = 256 + 1 + 256 + 1;
const SECTION_AT: usize = 0x200;
const SECTION_ADDRESS: u32 = 0x1000;
const ALL: DigestNeed = DigestNeed {
    md5: true,
    sha1: true,
    sha256: true,
};
const MD5_ALONE: DigestNeed = DigestNeed {
    md5: true,
    sha1: false,
    sha256: false,
};

#[expect(clippy::expect_used)]
fn put(bytes: &mut [u8], at: usize, field: u32) {
    bytes
        .get_mut(at..at.saturating_add(4))
        .expect("the field lies within the header")
        .copy_from_slice(&field.to_le_bytes());
}

#[expect(clippy::unwrap_used)]
fn program_importing(section: &[u8]) -> Vec<u8> {
    let length = u32::try_from(section.len()).unwrap();
    let mut bytes = vec![0u8; SECTION_AT];
    for (at, field) in [
        (0, 0x5a4d),
        (0x3c, 0x80),
        (0x80, 0x4550),
        (0x84, 0x0001_014c),
        (0x94, 0xe0),
        (0x98, 0x10b),
        (0x98 + 16, SECTION_ADDRESS),
        (0x98 + 32, 0x1000),
        (0x98 + 36, 0x200),
        (0x98 + 60, 0x200),
        (0x98 + 92, 16),
        (0x98 + 104, SECTION_ADDRESS),
        (0x98 + 108, length),
        (0x178 + 8, length),
        (0x178 + 12, SECTION_ADDRESS),
        (0x178 + 16, length),
        (0x178 + 20, 0x200),
    ] {
        put(&mut bytes, at, field);
    }
    bytes.extend_from_slice(section);
    bytes
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

#[expect(clippy::panic)]
fn imports_of(
    object: &[u8],
    digests: DigestNeed,
    most_functions: u64,
) -> Option<ExecutableImports> {
    let work = WorkMeter::allowing(WORK_ALLOWED);
    let wanted = ImportsWanted {
        digests,
        most_functions,
    };
    let imports = match executable_imports(&object, &work, wanted) {
        Ok(imports) => Some(imports),
        Err(InputError::WorkSpent) => None,
        Err(error) => panic!("reading bytes in memory fails: {error:?}"),
    };
    assert!(work.spent() <= WORK_ALLOWED.saturating_add(WORK_OF_ONE_STEP));
    imports
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, rest)) = input.split_first() else {
        return;
    };
    let built;
    let object = if chosen & 1 == 0 {
        rest
    } else {
        built = program_importing(rest);
        built.as_slice()
    };
    let most_functions = if chosen & 2 == 0 { 3 } else { u64::MAX };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let every_digest = imports_of(object, ALL, most_functions);
    let md5_alone = imports_of(object, MD5_ALONE, most_functions);
    set_memory_limit(usize::MAX);
    if let Some(ExecutableImports::Digested(imports)) = every_digest {
        assert!(
            most_functions == u64::MAX
                || imports.text_length <= most_functions.saturating_mul(LONGEST_TEXT_OF_A_FUNCTION)
        );
        assert_eq!(
            imports.text_length == 0,
            imports.digests == ObjectDigests::of(b"", ALL)
        );
        if let Some(ExecutableImports::Digested(alone)) = md5_alone {
            assert_eq!(alone.text_length, imports.text_length);
            assert_eq!(alone.digests.md5, imports.digests.md5);
        }
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
