#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use acceptance::bzip2_files::bzip2_file;
use acceptance::{
    comparison_report_objects, compile, lowercase_hex, scratch_directory, write_file,
};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ\n";
const BODIES: &str = "Test.Unused:0:*:4e45564552464f554e44\n";

fn contents_of_several_blocks() -> Vec<u8> {
    let mut contents = Vec::new();
    for line in 0..20_000u32 {
        contents.extend_from_slice(format!("line {line} of plain words\n").as_bytes());
        contents.extend(std::iter::repeat_n(
            b' ',
            usize::try_from(line % 300).unwrap(),
        ));
        contents.push(u8::try_from(line % 256).unwrap());
    }
    contents
}

#[test]
fn a_written_bzip2_file_decodes_to_the_contents_it_was_written_from() {
    let directory = scratch_directory("bzip2-files").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let contents = contents_of_several_blocks();
    let input = directory.join("input");
    write_file(&input, &bzip2_file(&contents)).unwrap();

    let found = comparison_report_objects(&compiled.image, &[], &input, &directory).unwrap();

    assert_eq!(found[0]["type"], "CL_TYPE_BZ");
    let child = found
        .iter()
        .find(|object| object["parent"] == found[0]["id"])
        .unwrap();
    assert_eq!(child["size"], contents.len());
    assert_eq!(
        child["sha256"],
        lowercase_hex(&Sha256::digest(&contents)).as_str()
    );
}
