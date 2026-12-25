#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

#[allow(dead_code)]
#[path = "builders/fsg_packed.rs"]
mod fsg_packed;
#[allow(dead_code)]
#[path = "builders/pespin_packed.rs"]
mod pespin_packed;
#[allow(dead_code)]
#[path = "builders/petite_packed.rs"]
mod petite_packed;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_verdict,
    release_binaries, run, scratch_directory, write_file,
};
use petite_packed::{MARKER, every_case, import_walk_over, moves_over_half_the_section, sparse};

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage";
const WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage";
const REPORTED_IN_THE_UNPACKED_IMAGE: &str = "Test.InTheUnpackedImage.UNOFFICIAL";
const REPORTED_WHOLE_UNPACKED_IMAGE: &str = "Test.WholeUnpackedImage.UNOFFICIAL";
const PETITE_UNPACKING_OFF: &[u8] = b"PE:0xFFE7F\n";
const IN_THE_PESPIN_IMAGE: &str = "Test.InThePespinImage";
const REPORTED_IN_THE_PESPIN_IMAGE: &str = "Test.InThePespinImage.UNOFFICIAL";
const IMAGE_BASE_WHOSE_HIGH_BYTE_IS_A_CALL: u32 = 0xe800_0000;
const PESPIN_LOADER_ADDRESS: u32 = 0x3000;
const SCAN_TIME_MILLISECONDS: &str = "100";
const QUADRATIC_SECTION_BYTES: usize = 2 << 20;
const WIDENED_SECTION_BYTES: u32 = 24 << 20;
const WIDENED_SECTION_SCAN_TIME_MILLISECONDS: &str = "5";
const SPARSE_IMAGE_BYTES: usize = 0x2_0400;
const PETITE_RAW_SIZE_AT: usize = 0x178 + 40 + 16;

const REFERENCE_CHILDREN: [(&str, usize, &str); 26] = [
    (
        "s-min",
        2048,
        "d9767775a7054dd19360ee54636eaec52138897d00ac75fc09e65fe0573eeb60",
    ),
    (
        "s-ep",
        2048,
        "8b883bec0820ab5b61d8fba9c34090988b602b980a436de0fdf248b1e4e61b88",
    ),
    (
        "s-ep-walk",
        2048,
        "111cbc2377aa82f15308af064968c5cf7bb037f7af8fbab0a7c2d27e81d8c302",
    ),
    (
        "s-ep-walk-plain",
        2048,
        "1ade3ec4bdb30d7754193fb0d7eb4012be457ea306c506121c6a71501f5342cd",
    ),
    (
        "s-ep-trouble",
        2048,
        "f9cfda7c0ee139b7b68239a8e38ed56e52ea709990254340e81eca42543fb7cd",
    ),
    (
        "s-ep-trouble-list",
        2048,
        "f9cfda7c0ee139b7b68239a8e38ed56e52ea709990254340e81eca42543fb7cd",
    ),
    (
        "s-reloc-skew",
        2048,
        "c5f85844128c64877ec6d6ac1d86658d9d6887b00d82adcf6fee914e045927dd",
    ),
    (
        "s-stub-bad-test",
        2048,
        "7c9904559da0f4d9806837cf4d5b2eb56fb75a4790b74b53285b9ec70df418e1",
    ),
    (
        "s-stub-no-magic",
        2560,
        "af66276f8777f18dca1f01c71e4c8edd86dc2d951af659c954c2e88a41e7b95e",
    ),
    (
        "s-v21",
        2048,
        "b0230589348b42348670a7fbaa264ced1d45a0bc09cfd2bb681adbaea697290d",
    ),
    (
        "s-multi",
        6144,
        "d07527ee9333a0c2cde73782127926dc5e340420031841906cec7f5ca1199de0",
    ),
    (
        "s-adjust",
        2560,
        "ca76e21ca39daa648d528d0317b26244321616a77ad3133b50a786e46fa9fa26",
    ),
    (
        "s-res-dir",
        2048,
        "e82e05abf142e8bd21c007ed635067b56c8ff1ca749159b203a6a860f8985ed1",
    ),
    (
        "s-res-ndirs",
        2048,
        "d9767775a7054dd19360ee54636eaec52138897d00ac75fc09e65fe0573eeb60",
    ),
    (
        "s-reuse-zero",
        1024,
        "f520bfbbf753ad07efb1191a576ed117e5a134747260cf739145985b14c18084",
    ),
    (
        "s-match-before",
        1024,
        "ee5f57c81641b4eb924ce6603fc306a34a52c85fd61354a6f2878a7716ec0556",
    ),
    (
        "s-overwrite-table",
        3072,
        "bc81a4d9197620cc148d7671253bd49ea26f2151a020d0b2086765bbd2740147",
    ),
    (
        "s-class-64k",
        66048,
        "5e539d4079a61d66f7917b89bc7ec6127cfc586b75937cd7282241414f054ccf",
    ),
    (
        "s-class-256k",
        262_656,
        "03017a6348d4f8f1e839622d4d0e1005a23b39247f2a00f0292c2b96b13d4876",
    ),
    (
        "s-class-small-far",
        61952,
        "b473780127e7bb22f0ffee73f9c46ef8cb9753f787473ac5a693b81e809b4fc5",
    ),
    (
        "s-ghost",
        2560,
        "1391d82438e59fd818e8d93eada71ce7b7f20e4c7bbfdecd91b4d055fd560be4",
    ),
    (
        "s-skip",
        7168,
        "705feb2505f8bb8b9c927f225b3877cfb6e0b3a1f8f970ccc53beadf459236dd",
    ),
    (
        "s-96",
        6144,
        "1780a37d98fa06123f5a30ea207db027e0889e4de9dfc5a56592e30246952b72",
    ),
    (
        "s-200",
        2048,
        "d9767775a7054dd19360ee54636eaec52138897d00ac75fc09e65fe0573eeb60",
    ),
    (
        "s-flag-before-last",
        1024,
        "781bbf4d2007c5a6def3c0d0dca644570e83dda34606b33cd20dacb2471d70e3",
    ),
    (
        "s-upx-first",
        2048,
        "d9767775a7054dd19360ee54636eaec52138897d00ac75fc09e65fe0573eeb60",
    ),
];

const DAMAGED: [&str; 16] = [
    "f-flag-last",
    "f-no-sections",
    "f-in-no-section",
    "f-stream-out",
    "f-desc-out",
    "f-literal-out",
    "f-match-out",
    "f-overshoot",
    "f-offset-huge",
    "f-move-out",
    "f-bottom",
    "f-97",
    "f-96-ghost",
    "n-level-zero",
    "e-199",
    "e-raw-no-rsz",
];
const DAMAGED_AND_ENDING: [&str; 2] = ["e-empty-image", "e-upx-mismatch"];

fn cases() -> BTreeMap<&'static str, Vec<u8>> {
    every_case().into_iter().collect()
}

fn databases(test: &str, switches: Option<&[u8]>) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    let bodies = format!(
        "{IN_THE_UNPACKED_IMAGE}:0:*:{}\n{IN_THE_PESPIN_IMAGE}:0:*:{}\n",
        lowercase_hex(MARKER),
        lowercase_hex(pespin_packed::MARKER)
    );
    write_file(&databases.join("local.ndb"), bodies.as_bytes()).unwrap();
    let mut lines = String::new();
    for (_, length, sha256) in REFERENCE_CHILDREN {
        writeln!(lines, "{sha256}:{length}:{WHOLE_UNPACKED_IMAGE}").unwrap();
    }
    write_file(&databases.join("local.hsb"), lines.as_bytes()).unwrap();
    if let Some(switches) = switches {
        write_file(&databases.join("daily.cfg"), switches).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn matched_content_ending(image: &Path, input: &Path, settings: &[&str]) -> Value {
    let output = run(Command::new(&release_binaries().unwrap().debar)
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input))
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    serde_json::from_str(lines[lines.len() - 2]).unwrap()
}

fn unpacked_objects(objects: &[Value]) -> Vec<&Value> {
    objects
        .iter()
        .filter(|object| object["depth"] == 1)
        .collect()
}

fn the_unpacked_image(requirement: &str, case: &str, objects: &[Value]) -> Value {
    let unpacked = unpacked_objects(objects);
    assert_eq!(unpacked.len(), 1, "{requirement}: {case}: {objects:?}");
    unpacked[0].clone()
}

fn limits_of(object: &Value) -> Vec<&str> {
    let mut limits: Vec<&str> = object["limits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|limit| limit.as_str().unwrap())
        .collect();
    limits.sort_unstable();
    limits
}

fn raw_size_of_the_petite_section(file: &[u8]) -> usize {
    usize::try_from(u32::from_le_bytes(
        file[PETITE_RAW_SIZE_AT..PETITE_RAW_SIZE_AT + 4]
            .try_into()
            .unwrap(),
    ))
    .unwrap()
}

#[test]
fn a_petite_packed_windows_executables_unpacked_image_is_scanned_as_one_object() {
    const REQUIREMENT: &str =
        "A Petite-Packed Windows Executable's Unpacked Image Is Scanned As One Object";
    let (directory, compiled) = databases("petite-scanned-as-one-object", None);
    let cases = cases();
    for case in ["s-min", "s-ep", "s-v21", "s-200", "s-upx-first"] {
        let contents = &cases[case];
        assert!(
            !contents
                .windows(MARKER.len())
                .any(|window| window == MARKER),
            "{REQUIREMENT}: {case}: the marker is not in the packed file"
        );
        let found = objects(&directory, &compiled.image, contents, &[]);
        assert!(detections(&found[0]).is_empty(), "{REQUIREMENT}: {case}");
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        assert_eq!(unpacked["parent"], found[0]["id"], "{REQUIREMENT}: {case}");
        assert_eq!(unpacked["type"], "CL_TYPE_MSEXE", "{REQUIREMENT}: {case}");
        assert!(
            detections(&unpacked).contains(&REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
        assert_eq!(
            found[0]["verdict"], "strong_indicator",
            "{REQUIREMENT}: {case}"
        );
    }
    let found = objects(&directory, &compiled.image, &cases["n-entry"], &[]);
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec![]),
        "{REQUIREMENT}: an entry point moving no section's address is not Petite-packed: {found:?}"
    );

    let both = also_pespin_packed(false);
    let found = objects(&directory, &compiled.image, &both, &[]);
    let unpacked = the_unpacked_image(REQUIREMENT, "Petite then PESpin", &found);
    assert!(
        detections(&unpacked).contains(&REPORTED_IN_THE_PESPIN_IMAGE.to_owned())
            && limits_of(&found[0]).is_empty(),
        "{REQUIREMENT}: Petite gives no image, so PESpin is tried next and nothing is named: {found:?}"
    );
    let ending_petite = also_pespin_packed(true);
    let found = objects(&directory, &compiled.image, &ending_petite, &[]);
    assert_eq!(
        (found.len(), limits_of(&found[0])),
        (1, vec!["damaged-structure"]),
        "{REQUIREMENT}: Petite is tried before PESpin and its section with a raw offset and no raw size ends the chain: {found:?}"
    );
    let (directory, switched_off) =
        databases("petite-before-pespin-off", Some(PETITE_UNPACKING_OFF));
    let found = objects(&directory, &switched_off.image, &ending_petite, &[]);
    let unpacked = the_unpacked_image(REQUIREMENT, "Petite switched off, PESpin unpacks", &found);
    assert!(
        detections(&unpacked).contains(&REPORTED_IN_THE_PESPIN_IMAGE.to_owned()),
        "{REQUIREMENT}: with Petite switched off, the same file is PESpin's: {found:?}"
    );
}

fn also_pespin_packed(with_a_section_of_no_raw_size: bool) -> Vec<u8> {
    let address = IMAGE_BASE_WHOSE_HIGH_BYTE_IS_A_CALL + PESPIN_LOADER_ADDRESS;
    let mut entry = vec![0xb8];
    entry.extend_from_slice(&address.to_le_bytes());
    entry.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x8b, 0x1c, 0x24, 0x83, 0xc3]);
    let mut sections = vec![pespin_packed::SpinSection::keyed(
        &pespin_packed::marked_text(),
    )];
    if with_a_section_of_no_raw_size {
        sections.push(pespin_packed::SpinSection::stored_at(0x400, &[], 0, 0x1000));
    }
    let mut spin = pespin_packed::Spin::of(sections);
    spin.image_base = IMAGE_BASE_WHOSE_HIGH_BYTE_IS_A_CALL;
    spin.loader_address = Some(PESPIN_LOADER_ADDRESS);
    spin.entry = Some(entry);
    spin.bytes()
}

#[test]
fn a_petite_packed_windows_executable_unpacks_to_the_bytes_the_reference_scanner_scans() {
    const REQUIREMENT: &str =
        "A Petite-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans";
    let (directory, compiled) = databases("petite-unpacked-bytes", None);
    let cases = cases();
    let mut differing = Vec::new();
    for (case, length, sha256) in REFERENCE_CHILDREN {
        let found = objects(&directory, &compiled.image, &cases[case], &[]);
        let unpacked = the_unpacked_image(REQUIREMENT, case, &found);
        if (&unpacked["size"], &unpacked["sha256"]) != (&json!(length), &json!(sha256)) {
            differing.push(format!(
                "{case}: {} bytes {}",
                unpacked["size"], unpacked["sha256"]
            ));
            continue;
        }
        assert!(
            detections(&unpacked).contains(&REPORTED_WHOLE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: {case}: {unpacked}"
        );
    }
    assert!(
        differing.is_empty(),
        "{REQUIREMENT}: unpacked images differing from the reference scanner's: {differing:#?}"
    );
}

#[test]
fn a_petite_packed_executable_that_does_not_unpack_is_scanned_as_its_packed_bytes_alone() {
    const REQUIREMENT: &str =
        "A Petite-Packed Executable That Does Not Unpack Is Scanned As Its Packed Bytes Alone";
    let (directory, compiled) = databases("petite-not-unpacked", None);
    let input = directory.join("input");
    let cases = cases();
    for case in DAMAGED.iter().chain(&DAMAGED_AND_ENDING) {
        let found = objects(&directory, &compiled.image, &cases[case], &[]);
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec!["damaged-structure"]),
            "{REQUIREMENT}: {case}: {found:?}"
        );
        assert_eq!(
            matched_content_ending(&compiled.image, &input, &[])["verdict"],
            "NotWhollyScanned",
            "{REQUIREMENT}: {case}"
        );
    }

    let (directory, compiled) = databases("petite-switched-off", Some(PETITE_UNPACKING_OFF));
    let input = directory.join("input");
    write_file(&input, &cases["n-switch-off"]).unwrap();
    let scanned = native_verdict(&compiled.image, &input).unwrap();
    assert_eq!(
        (scanned.verdict, scanned.not_scanned),
        (json!("incomplete"), vec![json!("petite-packed-image")]),
        "{REQUIREMENT}: switched off"
    );
    let found = objects(&directory, &compiled.image, &cases["n-switch-off"], &[]);
    assert_eq!(
        found.len(),
        1,
        "{REQUIREMENT}: switched off, nothing is unpacked: {found:?}"
    );
}

#[test]
fn a_petite_packed_executable_past_a_limit_is_not_unpacked_and_names_the_limit() {
    const REQUIREMENT: &str =
        "A Petite-Packed Executable Past A Limit Is Not Unpacked And Names The Limit";
    let (directory, compiled) = databases("petite-past-a-limit", None);
    let contents = sparse();
    let file_and_image = contents.len() + SPARSE_IMAGE_BYTES;
    for (option, limit, refused, admitted) in [
        (
            "--max-file-size",
            "file-size",
            SPARSE_IMAGE_BYTES - 1,
            SPARSE_IMAGE_BYTES,
        ),
        (
            "--max-scan-size",
            "scan-size",
            file_and_image - 1,
            file_and_image,
        ),
    ] {
        let found = objects(
            &directory,
            &compiled.image,
            &contents,
            &[option, &refused.to_string()],
        );
        assert_eq!(
            (found.len(), limits_of(&found[0])),
            (1, vec![limit]),
            "{REQUIREMENT}: the working image past the {limit} limit: {found:?}"
        );
        let found = objects(
            &directory,
            &compiled.image,
            &contents,
            &[option, &admitted.to_string()],
        );
        let unpacked = the_unpacked_image(REQUIREMENT, limit, &found);
        assert!(
            detections(&unpacked).contains(&REPORTED_IN_THE_UNPACKED_IMAGE.to_owned()),
            "{REQUIREMENT}: the working image within the {limit} limit: {unpacked}"
        );
    }

    let input = directory.join("input");
    let small = cases().remove("s-min").unwrap();
    write_file(&input, &small).unwrap();
    let image_bytes = 0x1000 + raw_size_of_the_petite_section(&small);
    let short = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={}B", image_bytes - 1)],
    );
    assert_eq!(
        (&short["limits"], &short["verdict"]),
        (
            &json!(["LargestDecoderHistory"]),
            &json!("NotWhollyScanned")
        ),
        "{REQUIREMENT}: the working image does not fit what remains of the decoder memory"
    );
    let exact = matched_content_ending(
        &compiled.image,
        &input,
        &[&format!("--memory.decoder={image_bytes}B")],
    );
    assert_eq!(
        (&exact["limits"], &exact["verdict"]),
        (&json!([]), &json!("StrongIndicator")),
        "{REQUIREMENT}: the working image fits, the unpacked image scanned"
    );

    let quadratic = [
        (
            "moves over half the section",
            moves_over_half_the_section(QUADRATIC_SECTION_BYTES),
        ),
        (
            "an import walk over one list per thunk",
            import_walk_over(QUADRATIC_SECTION_BYTES),
        ),
    ];
    for (case, contents) in &quadratic {
        let found = objects(
            &directory,
            &compiled.image,
            contents,
            &["--max-scan-time", SCAN_TIME_MILLISECONDS],
        );
        assert_eq!(
            found[0]["limits"],
            json!(["scan-time"]),
            "{REQUIREMENT}: {case} past the scan time"
        );
    }
    let (directory, compiled) = databases(
        "petite-past-a-limit-switched-off",
        Some(PETITE_UNPACKING_OFF),
    );
    for (case, contents) in &quadratic {
        let found = objects(
            &directory,
            &compiled.image,
            contents,
            &["--max-scan-time", SCAN_TIME_MILLISECONDS],
        );
        assert_eq!(
            found[0]["limits"],
            json!([]),
            "{REQUIREMENT}: {case}: without unpacking the same file is scanned within the scan time"
        );
    }
}

#[test]
fn moving_and_handing_out_a_widened_section_stops_at_the_scan_work_limit() {
    let (directory, compiled) = databases("petite-widened-section-scan-time", None);
    let contents = petite_packed::one_section_widened_over(WIDENED_SECTION_BYTES);
    let found = objects(&directory, &compiled.image, &contents, &[]);
    the_unpacked_image("within the scan time", "widened section", &found);
    let found = objects(
        &directory,
        &compiled.image,
        &contents,
        &["--max-scan-time", WIDENED_SECTION_SCAN_TIME_MILLISECONDS],
    );
    assert!(
        unpacked_objects(&found).is_empty(),
        "no unpacked image past the scan time: {found:?}"
    );
    assert_eq!(found[0]["limits"], json!(["scan-time"]), "{found:?}");
}
