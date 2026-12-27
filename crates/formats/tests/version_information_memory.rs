#![forbid(unsafe_code)]
#![expect(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "../../../acceptance/src/windows_executable.rs"]
#[allow(dead_code)]
mod windows_executable;

use std::alloc::System;

use cap::Cap;
use debar_formats::{BoundedMemory, RoomForVersionInformation, executable_layout};
use debar_image::ObjectKind;
use debar_matching::{VersionInformationNeed, WorkMeter};
use windows_executable::{VersionResource, program_with_versions};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const HELD_FOR_THE_PAGES_AND_THE_LAYOUT: usize = 192 * 1024;
const MOST_ROOM: u64 = 64 * 1024 * 1024;

fn left_some_out(program: &[u8], most: u64) -> bool {
    let mut room = RoomForVersionInformation::within(&BoundedMemory::bounded_by(Some(most)));
    executable_layout(
        ObjectKind::WindowsExecutable,
        &program,
        &WorkMeter::unlimited(),
        VersionInformationNeed::Wanted,
        &mut room,
    )
    .unwrap()
    .unwrap();
    room.left_some_out()
}

fn least_room_that_leaves_nothing_out(program: &[u8]) -> u64 {
    let (mut too_little, mut enough) = (0, MOST_ROOM);
    assert!(!left_some_out(program, enough));
    while enough - too_little > 1 {
        let tried = too_little.midpoint(enough);
        if left_some_out(program, tried) {
            too_little = tried;
        } else {
            enough = tried;
        }
    }
    enough
}

#[test]
fn what_a_walk_over_version_strings_holds_is_held_in_its_room() {
    for (resources, strings, most_for_the_file) in [(80, 3_200, 0.4), (6_000, 32, 0.7)] {
        let listed = vec![("key", ""); strings];
        let each: Vec<VersionResource<'_>> = (0..resources)
            .map(|_| VersionResource::Strings(&listed))
            .collect();
        let program = program_with_versions(&each);

        let room = least_room_that_leaves_nothing_out(&program);
        assert!(
            f64::from(u32::try_from(room).unwrap())
                <= f64::from(u32::try_from(program.len()).unwrap()) * most_for_the_file,
            "{room} bytes for a program of {}",
            program.len()
        );

        for most in [room - 1, room] {
            let within = usize::try_from(most).unwrap() + HELD_FOR_THE_PAGES_AND_THE_LAYOUT;
            ALLOCATOR.set_limit(ALLOCATOR.allocated() + within).unwrap();
            let some_out = left_some_out(&program, most);
            ALLOCATOR.set_limit(usize::MAX).unwrap();
            assert_eq!(some_out, most < room, "{most} bytes");
        }
    }
}
