#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::path::Path;

use acceptance::rtf_document::{hex, ole1_header};
use acceptance::{compile, peak_heap_bytes_to_scan, scratch_directory, write_file};

const FILE_TYPES: &str = "0:0:7b5c7274:RTF:CL_TYPE_ANY:CL_TYPE_RTF\n";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const NATIVE_BYTES: usize = 1_000_000;
const MEBIBYTE: u64 = 1024 * 1024;

fn object_data_interrupted_after_each_byte_by(interruption: &str) -> Vec<u8> {
    let mut rtf = String::from("{\\rtf1{\\object\\objemb{\\*\\objdata ");
    rtf.push_str(&hex(&ole1_header(
        b"Package\0",
        u32::try_from(NATIVE_BYTES).unwrap(),
    )));
    for _ in 0..NATIVE_BYTES {
        rtf.push_str("41");
        rtf.push_str(interruption);
    }
    rtf.push_str("}}}");
    rtf.into_bytes()
}

fn peak_heap(directory: &Path, image: &Path, name: &str, rtf: &[u8]) -> u64 {
    let input = directory.join(name);
    write_file(&input, rtf).unwrap();
    peak_heap_bytes_to_scan(image, &input, directory).unwrap()
}

#[test]
fn object_data_broken_by_empty_groups_after_every_byte_holds_no_more_than_unbroken_data() {
    let directory = scratch_directory("rtf-object-data-in-tiny-pieces").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();

    let unbroken = peak_heap(
        &directory,
        &compiled.image,
        "unbroken.rtf",
        &object_data_interrupted_after_each_byte_by(""),
    );
    let broken = peak_heap(
        &directory,
        &compiled.image,
        "broken.rtf",
        &object_data_interrupted_after_each_byte_by("{}"),
    );

    assert!(
        broken <= unbroken + MEBIBYTE,
        "object data broken after every byte held {broken} bytes at its peak, unbroken data {unbroken}"
    );
}
