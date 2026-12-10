#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use acceptance::{comparison_report_with, compile, detections, scratch_directory, write_file};

const BINARY_COMPARISON: &str = "Test.Binary;Target:0;1;4d41524b;0(>>4#ib2#>512)\n";
const OBJECT_LENGTH: usize = 262_144;
const MARK_AT: usize = 2;
const WHERE_THE_FIRST_WINDOW_READS: usize = 6;
const WHERE_A_WIDER_OVERLAP_WOULD_READ_IN_THE_SECOND_WINDOW: usize = 131_070;

fn detected_with_the_compared_bytes_at(test: &str, compared_at: usize) -> Vec<String> {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ldb"), BINARY_COMPARISON.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let mut object = vec![0u8; OBJECT_LENGTH];
    object[MARK_AT..][..4].copy_from_slice(b"MARK");
    object[compared_at..][..2].copy_from_slice(&[0x02, 0x01]);
    let input = directory.join("input");
    write_file(&input, &object).unwrap();
    detections(
        &comparison_report_with(&compiled.image, &["--every-match"], &input, &directory).unwrap(),
    )
}

#[test]
fn a_byte_comparison_reads_where_the_databases_own_patterns_place_the_windows() {
    let compared_where_the_mark_is = detected_with_the_compared_bytes_at(
        "byte-comparison-in-the-first-window",
        WHERE_THE_FIRST_WINDOW_READS,
    );
    let compared_where_only_a_wider_overlap_reads = detected_with_the_compared_bytes_at(
        "byte-comparison-past-the-databases-overlap",
        WHERE_A_WIDER_OVERLAP_WOULD_READ_IN_THE_SECOND_WINDOW,
    );

    assert!(
        compared_where_the_mark_is.contains(&"Test.Binary.UNOFFICIAL".to_owned()),
        "{compared_where_the_mark_is:?}"
    );
    assert_eq!(
        compared_where_only_a_wider_overlap_reads,
        Vec::<String>::new()
    );
}
