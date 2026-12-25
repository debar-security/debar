#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use acceptance::{
    CompiledImage, ScanWithItsPeakMemory, ScratchDirectory, compile,
    native_scan_with_its_peak_memory, scratch_directory, write_file,
};
use serde_json::Value;

const FILE_TYPES: &str = "\
0:0:46726f6d20:Mail:CL_TYPE_ANY:CL_TYPE_MAIL
0:0:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML
";
const MARKER_WITHOUT_TAGS: &str = "Test.Marker:3:*:706c616e746564206d61726b6572\n";
const MESSAGE_WHOSE_PAGE_GOES_ON_PAST_THE_NEXT_SEPARATOR: &str = "\
From a@b.example Thu Jan  1 00:00:00 2026
Subject: one
Content-Type: text/html
Content-Transfer-Encoding: quoted-printable

<html>first=

From c@d.example Thu Jan  1 00:00:01 2026
Subject: two

";
const SMALL_PAGE: usize = 8_000_000;
const LARGE_PAGE: usize = 100_000_000;
const SAME_ROOM_FOR_WHAT_THE_REFERENCE_FINDS: [&str; 2] = [
    "--memory.produced-bytes=1MiB",
    "--limits.normalised-text-size=unbounded",
];
const KILOBYTES_TWO_RUNS_OF_ONE_SCAN_DIFFER_BY: u64 = 1024;

fn image(test: &str) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.ndb"), MARKER_WITHOUT_TAGS.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, test).unwrap();
    (directory, compiled)
}

fn mailbox_holding_a_page_of(length: usize, repeated: &str, end: &str) -> String {
    let times = length.checked_div(repeated.len()).unwrap();
    [
        MESSAGE_WHOSE_PAGE_GOES_ON_PAST_THE_NEXT_SEPARATOR,
        &repeated.repeat(times),
        end,
    ]
    .concat()
}

fn scanned(
    directory: &ScratchDirectory,
    compiled: &CompiledImage,
    mailbox: &str,
    settings: &[&str],
) -> ScanWithItsPeakMemory {
    let input = directory.join("mailbox");
    write_file(&input, mailbox.as_bytes()).unwrap();
    native_scan_with_its_peak_memory(&compiled.image, settings, &input, directory).unwrap()
}

fn limits_named(result: &Value) -> Vec<&str> {
    result["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|finding| finding["limit"].as_str())
        .collect()
}

#[test]
fn a_page_of_100_mb_only_debar_finds_needs_no_more_memory_than_one_of_8() {
    let (directory, compiled) = image("large-pages-only-debar-finds");
    for repeated in [
        "Some words of a page, and <b>more</b> of them. \n",
        "<style>a{url(data:image/png;base64,AAAA)}</style> x\n",
    ] {
        let [small, large] = [SMALL_PAGE, LARGE_PAGE].map(|length| {
            let mailbox =
                mailbox_holding_a_page_of(length, repeated, "<p>planted <b>marker</b></p>\n");
            let scan = scanned(
                &directory,
                &compiled,
                &mailbox,
                &SAME_ROOM_FOR_WHAT_THE_REFERENCE_FINDS,
            );
            assert_eq!(
                scan.result["detections"][0]["name"], "Test.Marker.UNOFFICIAL",
                "{length} bytes of {repeated}: {}",
                scan.result
            );
            scan.peak_kilobytes
        });
        assert!(
            large <= small.saturating_add(KILOBYTES_TWO_RUNS_OF_ONE_SCAN_DIFFER_BY),
            "{repeated}: {small} kB for {SMALL_PAGE} bytes, {large} kB for {LARGE_PAGE}"
        );
    }
}

#[test]
fn a_hostile_page_only_debar_finds_stops_at_the_added_scan_time_and_names_it() {
    let (directory, compiled) = image("hostile-page-only-debar-finds");
    let mailbox = mailbox_holding_a_page_of(
        SMALL_PAGE,
        "<script>var a=3D'b'+c; f(a)</script>\n",
        "<p>planted <b>marker</b></p>\n",
    );
    let whole = scanned(&directory, &compiled, &mailbox, &[]);
    assert_eq!(limits_named(&whole.result), Vec::<&str>::new());
    assert_eq!(whole.result["verdict"], "detected", "{}", whole.result);

    let stopped = scanned(
        &directory,
        &compiled,
        &mailbox,
        &["--limits.extra-content-work=200ms"],
    );
    assert_eq!(
        stopped.result["verdict"], "incomplete",
        "{}",
        stopped.result
    );
    assert_eq!(limits_named(&stopped.result), ["extra-content-work"]);
}
