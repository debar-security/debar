#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[allow(dead_code)]
#[path = "builders/embedded_executables.rs"]
mod embedded_executables;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use embedded_executables::{Case, cases};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:4d5a:MS-EXE/DLL:CL_TYPE_ANY:CL_TYPE_MSEXE
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
1:*:4d5a{60-300}50450000:PE:CL_TYPE_ANY:CL_TYPE_MSEXE
1:*:504b0304:ZIP-SFX:CL_TYPE_ANY:CL_TYPE_ZIPSFX
";
const NEVER_MATCHED: &str = "Debar.Never:0:*:444542415221212121214e45564552\n";
const MANY_SMALL_LENGTH: u64 = 1 << 20;
const SMALL_EXECUTABLE: u64 = 512;
const LAST_OF_THE_FIRST_RUN: u64 = 229_376;
const THE_ONE_THAT_FITS_LATER: u64 = 933_888;

const GENERATED: [(&str, &str, &[&str]); 33] = [
    (
        "e01_pe_after_pe",
        "3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926",
        &[],
    ),
    (
        "e02_two_pes",
        "27db8b67f84e5b56df9fb1bda444f7007481eefbbc9ecccc930dd62cff1fc809",
        &[],
    ),
    (
        "e03_lfanew_zero",
        "b5475df0fd2fd59fa745006040f149727dff0e8172e696b39c1762a406428420",
        &[],
    ),
    (
        "e03b_no_sections",
        "58aeb14cdc86c9bf5fa30f1a32dc1b99ad5f17793b64fb8d68492bd56f74de14",
        &[],
    ),
    (
        "e03c_ne_signature",
        "63711552b1714ec9e265dadb0e873dbed44a967e966ca0a5fc9dda7e5996cddc",
        &[],
    ),
    (
        "e04_truncated_ep_in_section",
        "a00c57163d4fbd5c5b2de60af795c2bcf10e4072587687ac6a175d5cfc73baab",
        &[],
    ),
    (
        "e04b_truncated_ep_in_headers",
        "387df382dd72952d0691052ac878218cfed89921eebef95259ff7493783bcc6f",
        &[],
    ),
    (
        "e05_overlapping",
        "6faa41e180f505f4336d2053d0bba56ca7e99bbf64a6e37d168dc08ab451ac5b",
        &[],
    ),
    (
        "e05b_stray_mz_before",
        "beb69f92186a89ed1f22b2d5e2d2ccf1903c3c8401523903fd8cc108b94de35e",
        &[],
    ),
    (
        "e06a_ring_eight",
        "1e2129fb470b82ca82856eead820f016d00bd3cc2b8ede4c299efc1f2698215f",
        &[],
    ),
    (
        "e06b_ring_wrapped",
        "d73214204c1d13290d70a4de2be148ffd19726046415ffdb6b84540e47a24db0",
        &[],
    ),
    (
        "e07_zip_member",
        "6c625a93bd5dbbaec5acfa218461e67df87e1172ff9433260cc5e91f8d01ec41",
        &["3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926"],
    ),
    (
        "e07b_zip_member_binary",
        "bf0caa063ac3963a3ac2139009322ccbecffae8b7ed1556513bd4092a21214c2",
        &["56260614494e7d54ebbb237a1e1b64adc7965caf3b35641824897dac5f582eac"],
    ),
    (
        "e07c_zip_member_depth",
        "6c625a93bd5dbbaec5acfa218461e67df87e1172ff9433260cc5e91f8d01ec41",
        &["3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926"],
    ),
    (
        "e08_ole2_stream",
        "0bf6fa0fed8e48ad17562449e57876a7c29fd2f82066770fa4e54de80b3b5a33",
        &["e553de2205f4cc00ea3ac3c33a1470458374924e337f515d757edf219b6c460e"],
    ),
    (
        "e08b_ole2_eleven",
        "ba06965b0a48be770e00bbf31a6af842a0ac0b7d43be14801ff05a710fca5e59",
        &["7a0f678f4aa52516aff9ef4ae3f31a3cfb9ebcbf575610e31265db38b040bb06"],
    ),
    (
        "e10_depth_one",
        "3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926",
        &[],
    ),
    (
        "e10b_depth_two",
        "3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926",
        &[],
    ),
    (
        "e11_max_files_two",
        "27db8b67f84e5b56df9fb1bda444f7007481eefbbc9ecccc930dd62cff1fc809",
        &[],
    ),
    (
        "e11b_max_files_three",
        "27db8b67f84e5b56df9fb1bda444f7007481eefbbc9ecccc930dd62cff1fc809",
        &[],
    ),
    (
        "e12_max_embeddedpe",
        "27db8b67f84e5b56df9fb1bda444f7007481eefbbc9ecccc930dd62cff1fc809",
        &[],
    ),
    (
        "e13_scan_pe_off",
        "3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926",
        &[],
    ),
    (
        "e14_binary_host",
        "56260614494e7d54ebbb237a1e1b64adc7965caf3b35641824897dac5f582eac",
        &[],
    ),
    (
        "e15_mz_only_host",
        "0e1c25fee92d11418b71d50231cafbdcc573a66f3f421b345efa8b4b84ee3fbf",
        &[],
    ),
    (
        "e16_far_lfanew",
        "6e74429231f6377c2bc73cb9cb1884857c58d22d04d434f5358de4e2b215c212",
        &[],
    ),
    (
        "e17_first_match_host_hit",
        "3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926",
        &[],
    ),
    (
        "e17b_allmatch_host_hit",
        "3728887bbec15ce644eea212b213e38447931f0c5abad2517c532088d8065926",
        &[],
    ),
    (
        "e18_zm_signature",
        "1fb95a8790b2e149666b91f1abf6d8db03bf2e70917cbf2e246715598b6df243",
        &[],
    ),
    (
        "m13c",
        "e220f9eea0429733a5b96f94fc77c7c7aaf70d749e676c70d2a1268f96e45d9f",
        &[],
    ),
    (
        "z01_many_small",
        "127e9a1a17f8fc60d9ac6504c5a5932447227601a4f3321f736abc75896a8813",
        &[],
    ),
    (
        "x01_zip_mark_then_pe",
        "ae7bbf71f18626cbd4df5d3249ffd7282d4a9b6bb20d6a35357d0436d486a027",
        &[],
    ),
    (
        "x02_zip_marks_two_then_pe",
        "af77a077bafcfd03481d2bc562d661b8a453ef11332de56852e618f1f0cd150b",
        &[],
    ),
    (
        "x03_ole2_zips_then_pes",
        "6c0236f3fbe0ef19d3795f74739086f6f3a44bc09e80a721aff5260615d1d501",
        &["442b536c510e831e6c4e36fc271214e16230ea197884b7f4052f992e5ecf11b1"],
    ),
];

type Child = (u64, u64, u64, String);

const AA: &str = "aa61611f35320f20";

fn reference_children(name: &str) -> Vec<(u64, u64, u64, &'static str)> {
    match name {
        "e01_pe_after_pe" | "e10b_depth_two" | "e15_mz_only_host" | "e17b_allmatch_host_hit" => {
            vec![(2048, 1024, 1024, AA)]
        }
        "e02_two_pes" | "e11b_max_files_three" => vec![
            (3072, 1024, 2048, "18bbae2863db5c63"),
            (3072, 2048, 1024, "8c9e3466a3530f67"),
        ],
        "e04b_truncated_ep_in_headers" => vec![(1536, 1024, 512, "5e1745c90f801425")],
        "e05_overlapping" => vec![
            (2048, 1024, 1024, "3e7564ee74f74e08"),
            (2048, 1040, 1008, "e95999d71aabdad3"),
        ],
        "e05b_stray_mz_before" | "e07_zip_member" => vec![(2048, 1024, 1024, AA)],
        "e06a_ring_eight" => vec![
            (2560, 1024, 1536, "d6ec14cf4d14fe1c"),
            (2560, 1216, 1344, "046b2eb9b1963ff1"),
        ],
        "e06b_ring_wrapped" => vec![(2560, 1024, 1536, "55d1de8fe2421589")],
        "e08_ole2_stream" => vec![
            (4096, 1024, 3072, "ef6c92244624fa98"),
            (5632, 1024, 4608, "922ac8e860d0c128"),
            (5632, 2048, 3584, "3e127bfeb6bfcc48"),
        ],
        "e08b_ole2_eleven" => vec![
            (6656, 1024, 5632, "dd2618f94f22dd0d"),
            (6656, 1536, 5120, "59eb8ee01600db87"),
            (6656, 2048, 4608, "89a9e17443e7fe43"),
            (6656, 2560, 4096, "1ca6012d453091f3"),
            (6656, 3072, 3584, "b6b678b2fa16a38a"),
            (6656, 3584, 3072, "b9b84ba8393302d4"),
            (6656, 4096, 2560, "87799cc4b1d801e6"),
            (6656, 4608, 2048, "5a00f4cb1e956fd8"),
            (6656, 5120, 1536, "d6100e78db7f8176"),
            (6656, 5632, 1024, "0083527f8e6600f1"),
            (6656, 6144, 512, "917f109db341c6e4"),
            (8192, 1024, 7168, "06dc8551465a002a"),
            (8192, 2048, 6144, "4edb97d2e6268a7d"),
            (8192, 2560, 5632, "6bdf450a67ac5efd"),
            (8192, 3072, 5120, "593c1f828cf69ef1"),
            (8192, 3584, 4608, "c50ae6abb7cb1538"),
            (8192, 4096, 4096, "a166727171d959c4"),
            (8192, 4608, 3584, "0034d30d494fd406"),
            (8192, 5120, 3072, "f9c8346c282bc491"),
            (8192, 5632, 2560, "91d845fbdaaf18d4"),
            (8192, 6144, 2048, "8d6748d3b012a1dd"),
        ],
        "e11_max_files_two" => vec![(3072, 1024, 2048, "18bbae2863db5c63")],
        "e12_max_embeddedpe" => vec![(3072, 2048, 1024, "8c9e3466a3530f67")],
        "m13c" => vec![(3072, 1024, 2048, "89d5f8502ccb8810")],
        "x01_zip_mark_then_pe" => vec![(2304, 1280, 1024, "aa61611f35320f20")],
        "x03_ole2_zips_then_pes" => vec![
            (4096, 2560, 1536, "528d25de96116053"),
            (4096, 3072, 1024, "a3ff777e300895e2"),
            (4096, 3584, 512, "4bb4cfdbb8686d1a"),
            (5632, 1024, 4608, "ab7a1778ccbd3edb"),
            (5632, 3584, 2048, "7ba25e025d2760ed"),
        ],
        _ => Vec::new(),
    }
}

fn many_small_children(sample: &[u8]) -> Vec<Child> {
    (1..=LAST_OF_THE_FIRST_RUN / SMALL_EXECUTABLE)
        .map(|index| index * SMALL_EXECUTABLE)
        .chain([THE_ONE_THAT_FITS_LATER])
        .map(|offset| {
            let start = usize::try_from(offset).unwrap();
            (
                MANY_SMALL_LENGTH,
                offset,
                MANY_SMALL_LENGTH - offset,
                lowercase_hex(&Sha256::digest(&sample[start..])),
            )
        })
        .collect()
}

fn image_for(directory: &Path, case: &Case) -> PathBuf {
    let databases = directory.join("databases");
    std::fs::create_dir_all(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("never.ndb"), NEVER_MATCHED.as_bytes()).unwrap();
    for (name, contents) in &case.databases {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let CompiledImage { image, .. } = compile(&databases, directory, "loose").unwrap();
    image
}

fn embedded_children(objects: &[Value], inner: &[Vec<u8>]) -> Vec<Child> {
    let inner_digests: Vec<String> = inner
        .iter()
        .map(|bytes| lowercase_hex(&Sha256::digest(bytes)))
        .collect();
    let by_id: BTreeMap<u64, &Value> = objects
        .iter()
        .map(|object| (object["id"].as_u64().unwrap(), object))
        .collect();
    let mut children: Vec<Child> = objects
        .iter()
        .filter(|object| object["type"] == "CL_TYPE_MSEXE")
        .filter(|object| !inner_digests.contains(&object["sha256"].as_str().unwrap().to_owned()))
        .filter_map(|object| {
            let parent = by_id.get(&object["parent"].as_u64()?)?;
            let host = parent["size"].as_u64().unwrap();
            let size = object["size"].as_u64().unwrap();
            Some((
                host,
                host - size,
                size,
                object["sha256"].as_str().unwrap().to_owned(),
            ))
        })
        .collect();
    children.sort();
    children
}

fn matches_the_reference(found: &[Child], expected: &[(u64, u64, u64, String)]) -> bool {
    found.len() == expected.len()
        && found.iter().zip(expected).all(|(found, expected)| {
            found.0 == expected.0
                && found.1 == expected.1
                && found.2 == expected.2
                && found.3.starts_with(&expected.3)
        })
}

fn expected_children(case: &Case, every_match: bool) -> Vec<(u64, u64, u64, String)> {
    if case.name == "z01_many_small" {
        return many_small_children(&case.sample);
    }
    if !every_match && case.name == "e17b_allmatch_host_hit" {
        return Vec::new();
    }
    let mut expected: Vec<(u64, u64, u64, String)> = reference_children(case.name)
        .into_iter()
        .map(|(host, offset, size, digest)| (host, offset, size, digest.to_owned()))
        .collect();
    expected.sort();
    expected
}

#[test]
fn the_builder_writes_the_generator_s_bytes() {
    let built = cases();
    assert_eq!(built.len(), GENERATED.len());
    for (case, (name, sample, inner)) in built.iter().zip(GENERATED) {
        assert_eq!(case.name, name);
        assert_eq!(
            lowercase_hex(&Sha256::digest(&case.sample)),
            sample,
            "{name}"
        );
        let built_inner: Vec<String> = case
            .inner
            .iter()
            .map(|bytes| lowercase_hex(&Sha256::digest(bytes)))
            .collect();
        assert_eq!(built_inner, inner, "{name}");
    }
}

#[test]
fn every_generated_case_gives_the_reference_s_embedded_executables() {
    let mut differences = Vec::new();
    for case in cases() {
        let directory = scratch_directory(&format!("embedded-executables-{}", case.name)).unwrap();
        let image = image_for(&directory, &case);
        let input = directory.join("input");
        write_file(&input, &case.sample).unwrap();
        for every_match in [true, false] {
            let options: Vec<&str> = case
                .options
                .iter()
                .copied()
                .filter(|option| every_match || *option != "--every-match")
                .collect();
            let objects = comparison_report_objects(&image, &options, &input, &directory).unwrap();
            let found = embedded_children(&objects, &case.inner);
            let expected = expected_children(&case, every_match || case.options.is_empty());
            if !matches_the_reference(&found, &expected) {
                differences.push(format!(
                    "{} every_match={every_match}: found {:?}, expected {:?}, detections {:?}",
                    case.name,
                    found
                        .iter()
                        .map(|(host, offset, size, digest)| (host, offset, size, digest.get(..16)))
                        .collect::<Vec<_>>(),
                    expected,
                    detections(&objects[0])
                ));
            }
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
