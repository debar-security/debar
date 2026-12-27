#![forbid(unsafe_code)]

#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/windows_executable.rs"]
#[allow(dead_code)]
mod windows_executable;
#[path = "../../../acceptance/src/windows_executable_hostile.rs"]
mod windows_executable_hostile;

use std::error::Error;

use debar_formats::{
    BoundedMemory, Fact, INSTALLER_PAYLOADS, Limit, ModuleOutput, Reached,
    RoomForVersionInformation, Settlement, Unsupported, executable_icons, executable_layout,
};
use debar_image::ObjectKind;
use debar_matching::{VersionInformationNeed, WorkMeter};
use module_opened_alone::{Meters, each_output_of};
use windows_executable::{program_resources_address, program_with_resources, raw_data_resource};
use windows_executable_hostile::{
    EVERY_WALK, NAME_OF_EVERY_RESOURCE, ResourcesWalked,
    languages_at_every_byte_naming_one_refused_data_entry,
};

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

const ICON_GROUP_ENTRIES: u64 = 100;
const FEWEST_BYTES_OF_LANGUAGES: usize = 1 << 14;
const DOUBLINGS: u32 = 4;
const UNITS_FOR_A_BYTE: u64 = 4;
const UNITS_NOT_IN_STEP: u64 = 32 * 1024;

struct Walked {
    units: u64,
    some_left_out: bool,
    installers: Vec<Unsupported>,
}

fn walked(resources: ResourcesWalked, program: Vec<u8>, most: Option<u64>) -> Outcome<Walked> {
    let work = WorkMeter::unlimited();
    let memory = BoundedMemory::bounded_by(most);
    let mut installers = Vec::new();
    let some_left_out = match resources {
        ResourcesWalked::Versions => {
            let mut room = RoomForVersionInformation::within(&memory);
            executable_layout(
                ObjectKind::WindowsExecutable,
                &program.as_slice(),
                &work,
                VersionInformationNeed::Wanted,
                &mut room,
            )?
            .ok_or("the header parses")?;
            room.left_some_out()
        }
        ResourcesWalked::IconGroups | ResourcesWalked::IconsOfAGroup => {
            executable_icons(&program.as_slice(), &work, ICON_GROUP_ENTRIES, &memory)?
                .some_resources_left_out
        }
        ResourcesWalked::InstallerData => {
            let meters = Meters {
                work: work.clone(),
                most_held: most,
                facts_wanted: true,
                ..Meters::allowing(None, None)
            };
            let opened = each_output_of(
                &INSTALLER_PAYLOADS,
                ObjectKind::WindowsExecutable,
                program,
                &meters,
                &mut |output| {
                    if let ModuleOutput::Fact(Fact::Unsupported(installer)) = output {
                        installers.push(installer);
                    }
                    Ok(())
                },
            )?;
            opened.refusals.iter().any(|reached| {
                matches!(reached, Reached::Silently(Limit::RegeneratedReadingMemory))
            })
        }
    };
    Ok(Walked {
        units: work.spent(),
        some_left_out,
        installers,
    })
}

#[test]
fn a_data_entry_named_by_a_language_at_every_byte_is_examined_once() -> Outcome {
    for resources in EVERY_WALK {
        for doubled in 0..=DOUBLINGS {
            let program = languages_at_every_byte_naming_one_refused_data_entry(
                resources,
                FEWEST_BYTES_OF_LANGUAGES << doubled,
                b"",
            );
            let length = u64::try_from(program.len())?;

            let walked = walked(resources, program, None)?;

            assert!(!walked.some_left_out, "{resources:?}");
            assert!(
                walked.units
                    <= length
                        .saturating_mul(UNITS_FOR_A_BYTE)
                        .saturating_add(UNITS_NOT_IN_STEP),
                "{resources:?}: {} units of work for a {length}-byte program",
                walked.units
            );
        }
    }
    Ok(())
}

#[test]
fn a_walk_that_finds_no_room_to_remember_what_it_examined_tells_so() -> Outcome {
    for resources in EVERY_WALK {
        let program = languages_at_every_byte_naming_one_refused_data_entry(
            resources,
            FEWEST_BYTES_OF_LANGUAGES,
            b"",
        );
        for most in [0, 1_000, 1_400] {
            let walked = walked(resources, program.clone(), Some(most))?;

            assert!(walked.some_left_out, "{resources:?} within {most} bytes");
        }
        let longer = languages_at_every_byte_naming_one_refused_data_entry(
            resources,
            FEWEST_BYTES_OF_LANGUAGES << DOUBLINGS,
            b"",
        );
        assert!(
            !walked(resources, longer, Some(8 * 1024))?.some_left_out,
            "{resources:?}"
        );
    }
    Ok(())
}

#[test]
fn an_installer_found_before_any_room_is_needed_is_told_without_a_limit() -> Outcome {
    let mut table = vec![0; 64];
    table
        .get_mut(..6)
        .ok_or("the table is long enough")?
        .copy_from_slice(b"rDlPtS");
    *table.get_mut(16).ok_or("the table is long enough")? = 1;
    let program = program_with_resources(&raw_data_resource(
        program_resources_address(),
        NAME_OF_EVERY_RESOURCE,
        &table,
    ));

    for most in [None, Some(0)] {
        let walked = walked(ResourcesWalked::InstallerData, program.clone(), most)?;

        assert_eq!(walked.installers, [Unsupported::InnoSetupInstaller]);
        assert!(!walked.some_left_out);
    }
    Ok(())
}
