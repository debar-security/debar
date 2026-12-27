#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;

use debar_formats::{
    BoundedMemory, ModuleOutput, NULLSOFT_INSTALLERS, Object, PartBytes, ReadingCharged,
    Regenerable,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::ObjectBytes;
use module_opened_alone::{Meters, each_output_where_no_extra_content_is_kept};
use nullsoft_installers::{CHECKSUM, Method, block, installer_around};

const HEADER: &[u8] = b"a header block of an installer";
const READ_BY_THE_REFERENCE: &[u8] = b"a file the reference scanner reads";
const DEFLATED: [Method; 3] = [
    Method::Deflate,
    Method::DeflateStoredByLengthsAlone,
    Method::DeflateStoredWithComplements,
];
const MEMORY: u64 = 4 * 1024 * 1024;
const SHARE_PLACES_KEEP_TO: u64 = 4;
const SMALLEST: usize = 1 << 20;
const DOUBLINGS: u32 = 4;
const MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH: u64 = 3;
const BETWEEN_READS: usize = 256 * 1024;
const BYTES_OF_A_READ: usize = 1000;

fn text(length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| {
            format!("line {line} of {}\n", line.wrapping_mul(2_654_435_761)).into_bytes()
        })
        .take(length)
        .collect()
}

fn installer_of_a_file_only_debar_reads(file: &[u8], method: Method) -> Vec<u8> {
    let read_by_the_reference = block(READ_BY_THE_REFERENCE, Method::Bzip2).unwrap();
    let blocks = [
        block(HEADER, Method::Deflate).unwrap(),
        block(file, method).unwrap(),
        read_by_the_reference.repeat(3),
    ]
    .concat();
    installer_around(&blocks, HEADER.len(), 0, CHECKSUM)
}

fn read_in_place(
    file: &[u8],
    method: Method,
    memory: &BoundedMemory,
    meters: &Meters,
    read: &mut dyn FnMut(Box<dyn Regenerable + '_>),
) {
    let mut files_read_in_place = 0;
    each_output_where_no_extra_content_is_kept(
        memory,
        &NULLSOFT_INSTALLERS,
        ObjectKind::NullsoftInstaller,
        installer_of_a_file_only_debar_reads(file, method),
        meters,
        &mut |output| {
            if let ModuleOutput::Part(part) = output
                && let PartBytes::Regenerable(bytes) = part.bytes
                && bytes.length() == file.length()
            {
                files_read_in_place += 1;
                read(bytes);
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(files_read_in_place > 0, "{method:?}");
}

fn read_backwards(bytes: &dyn Regenerable, file: &[u8], each_read: &mut dyn FnMut()) {
    let mut read = [0; BYTES_OF_A_READ];
    for at in (0..file.len() - BYTES_OF_A_READ)
        .step_by(BETWEEN_READS)
        .rev()
    {
        bytes.read_at(at.try_into().unwrap(), &mut read).unwrap();
        assert!(read == file[at..at + BYTES_OF_A_READ], "at {at}");
        each_read();
    }
}

#[test]
fn reading_a_file_in_place_backwards_costs_work_in_step_with_its_length() {
    for method in DEFLATED {
        let mut before = u64::MAX;
        for doubling in 0..DOUBLINGS {
            let file = text(SMALLEST << doubling);
            let meters = Meters::allowing(None, None);
            let memory = BoundedMemory::bounded_by(Some(MEMORY));
            let mut spent = 0;
            read_in_place(&file, method, &memory, &meters, &mut |bytes| {
                let spent_before = meters.spent();
                read_backwards(&*bytes, &file, &mut || {});
                spent += meters.spent() - spent_before;
            });
            println!("{method:?}: {spent} units for {} bytes", file.len());
            assert!(
                spent <= before.saturating_mul(MOST_TIMES_THE_UNITS_AT_TWICE_THE_LENGTH),
                "{method:?}: {spent} units for {} bytes, {before} for half of them",
                file.len()
            );
            before = spent;
        }
    }
}

#[test]
fn a_file_read_in_place_is_the_same_however_little_room_there_is_for_places_to_go_on_from() {
    let file = text(3 * SMALLEST);
    for method in DEFLATED {
        for most in [0, 1000, 50_000, 200_000, 400_000, 1_000_000, MEMORY] {
            let memory = BoundedMemory::bounded_by(Some(most));
            let meters = Meters::allowing(None, None);
            read_in_place(&file, method, &memory, &meters, &mut |bytes| {
                read_backwards(&*bytes, &file, &mut || {
                    assert!(memory.held() <= most / SHARE_PLACES_KEEP_TO);
                });
                let mut whole = vec![0; file.len()];
                bytes.read_at(0, &mut whole).unwrap();
                assert!(whole == file, "{method:?} within {most}");
                read_backwards(&*bytes, &file, &mut || {});
                drop(bytes);
                assert_eq!(memory.held(), 0, "{method:?} within {most}");
            });
        }
    }
}

#[test]
fn a_file_read_in_place_charges_what_makes_it_again_to_the_reader_that_asks_alone() {
    let file = text(SMALLEST);
    for method in DEFLATED {
        let meters = Meters::allowing(None, None);
        let memory = BoundedMemory::bounded_by(Some(MEMORY));
        read_in_place(&file, method, &memory, &meters, &mut |bytes| {
            let state = ReadingCharged::within(&memory, bytes.most_reading_state_bytes()).unwrap();
            let scanned = Object::regenerable(bytes, meters.work.clone(), state)
                .read_again_and_metered_by(meters.beyond.clone());
            let account = WorkMeter::unlimited();
            let accounted_for = scanned.clone().read_again_and_metered_by(account.clone());
            let mut whole = vec![0; file.len()];
            for (named, object, charged, spared) in [
                ("scanned", &scanned, &meters.beyond, &meters.work),
                ("accounted for", &accounted_for, &account, &meters.beyond),
            ] {
                let (charged_before, spared_before) = (charged.spent(), spared.spent());
                object.start_over();
                object.read_at(0, &mut whole).unwrap();
                assert!(charged.spent() > charged_before, "{method:?}: {named}");
                assert_eq!(spared.spent(), spared_before, "{method:?}: {named}");
            }
        });
    }
}
