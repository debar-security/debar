#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;

use debar_formats::TAR_ARCHIVES;
use debar_scan::NotScannedRecords;
use scans_by_one_module::{EveryObject, scanned_before};
use tar_archive::Entry;

const BLOCK: usize = 512;
const FIRST_MARKS: [(&[u8], usize); 5] = [
    (b"\x01CD001", 32_768),
    (b"\0CD001", 32_768),
    (b"\0BEA01", 32_768),
    (b"H+\0\x04", 1024),
    (b"HX\0\x05", 1024),
];

fn handed_on_from_behind_an_entry(what_follows: &[u8]) -> Vec<Vec<u8>> {
    let entry = Entry::file("a", b"the only file").record();
    let mut objects = EveryObject::default();
    scanned_before(
        &mut objects,
        NotScannedRecords::Kept,
        &TAR_ARCHIVES,
        &[entry.as_slice(), what_follows].concat(),
        None,
    );
    objects.0
}

#[test]
fn a_disk_behind_the_last_entry_of_an_archive_is_handed_on_from_its_own_start() {
    for (mark, zeros) in FIRST_MARKS {
        let disk = [&vec![0; zeros], mark, &[7; 3 * BLOCK][..]].concat();
        let objects = handed_on_from_behind_an_entry(&disk);
        assert!(objects.contains(&disk), "{mark:?}");
    }
}

#[test]
fn a_mark_too_near_the_last_entry_of_an_archive_to_be_a_disks_is_handed_on_from_its_block() {
    for (mark, zeros) in FIRST_MARKS {
        let too_few = zeros - BLOCK;
        let marked = [mark, &[7; 3 * BLOCK][..]].concat();
        let objects =
            handed_on_from_behind_an_entry(&[&vec![0; too_few], marked.as_slice()].concat());
        assert!(objects.contains(&marked), "{mark:?}");
    }
}
