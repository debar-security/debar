#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::nullsoft_installers::{
    CHECKSUM, MARK, Method, block, installer, installer_around, packed_block, solid_installer,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:4:efbeadde4e756c6c736f6674496e7374:NSIS:CL_TYPE_ANY:CL_TYPE_NULSFT\n";
const BODIES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const IN_AN_INSTALLER: &str = "Test.InAnInstaller;Engine:51-255,Container:CL_TYPE_NULSFT,\
                               Target:0;0;49545320534352495054\n";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const SCRIPT_FOUND: &str = "Test.InAnInstaller.UNOFFICIAL";
const SCRIPT: &[u8] = b"ITS SCRIPT, and its strings, its strings, its strings, its strings";
const HOLDING: &[u8] = b"MEMBERBODY of an installed file, of an installed file, installed file";
const FIRST: &[u8] = b"the first installed file, installed file, installed file";
const LAST: &[u8] = b"the last installed file, installed file, installed file, installed file";
const UNPROVED: &str = "--unproved-extra-content";
const READ_BY_BOTH: [Method; 4] = [
    Method::Deflate,
    Method::DeflateStoredByLengthsAlone,
    Method::Bzip2,
    Method::USUAL_LZMA,
];

type Build = fn(&[&[u8]], Method) -> std::io::Result<Vec<u8>>;

const EACH_BY_ITSELF_AND_ALL_AS_ONE: [Build; 2] = [installer, solid_installer];

fn databases(test: &str, more: &[(&str, &str)]) -> (ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)]
        .iter()
        .chain(more)
    {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Json> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

fn files_reported(found: &[Json]) -> Vec<String> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn digests(contents: &[&[u8]]) -> Vec<String> {
    contents
        .iter()
        .map(|contents| lowercase_hex(&Sha256::digest(contents)))
        .collect()
}

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    limits_named: Vec<String>,
    left_out: Vec<String>,
}

fn scanned(directory: &Path, image: &Path, contents: &[u8]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let record = native_scan(image, &["--matching.every-match=true"], &input).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    let mut limits_named = texts("findings", "limit");
    limits_named.dedup();
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        limits_named,
        left_out: texts("findings", "what"),
    }
}

#[test]
fn the_files_in_an_nsis_installer_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "The Files In An NSIS Installer Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("nsis-files", &[]);
    let padding = b"no two of these bytes are alike: ".repeat(4_000);
    let files = [SCRIPT, FIRST, b"tiny!", HOLDING, &padding, LAST];
    let reported = [SCRIPT, FIRST, HOLDING, &padding, LAST];
    for method in READ_BY_BOTH.into_iter().chain([Method::Stored]) {
        let builds: &[Build] = if method == Method::Stored {
            &[installer]
        } else {
            &EACH_BY_ITSELF_AND_ALL_AS_ONE
        };
        for build in builds {
            let file = build(&files, method).unwrap();
            let found = objects(&directory, &compiled.image, &file, &[UNPROVED]);
            let mut seen = files_reported(&found);
            let mut wanted = digests(&reported);
            wanted.extend(digests(&[SCRIPT]));
            seen.sort();
            wanted.sort();
            assert_eq!(seen, wanted, "{REQUIREMENT}: {method:?}");
            let holding = found
                .iter()
                .find(|object| object["sha256"] == digests(&[HOLDING])[0])
                .unwrap();
            assert_eq!(detections(holding), [MEMBER], "{REQUIREMENT}: {method:?}");
            assert_eq!(holding["depth"], 1, "{REQUIREMENT}: {method:?}");
            let scan = scanned(&directory, &compiled.image, &file);
            assert_eq!(scan.verdict, "detected", "{REQUIREMENT}: {method:?}");
            assert_eq!(scan.detections, [MEMBER], "{REQUIREMENT}: {method:?}");
            assert_eq!(scan.limits_named, [""; 0], "{REQUIREMENT}: {method:?}");
        }
        let file = installer(&files, method).unwrap();
        let proved = files_reported(&objects(&directory, &compiled.image, &file, &[]));
        assert_eq!(proved, digests(&reported), "{REQUIREMENT}: {method:?}");
    }
    let of_an_installer = installer(&[SCRIPT, HOLDING], Method::Deflate).unwrap();
    let nested = installer(&[SCRIPT, &of_an_installer], Method::USUAL_LZMA).unwrap();
    let scan = scanned(&directory, &compiled.image, &nested);
    assert_eq!(scan.detections, [MEMBER], "{REQUIREMENT}: one in another");
}

#[test]
fn the_script_of_an_nsis_installer_is_matched_as_raw_data_and_as_an_object_of_its_own() {
    const REQUIREMENT: &str =
        "The Script Of An NSIS Installer Is Matched As Raw Data And As An Object Of Its Own";
    let (directory, compiled) = databases("nsis-script", &[("local.ldb", IN_AN_INSTALLER)]);
    for build in EACH_BY_ITSELF_AND_ALL_AS_ONE {
        let file = build(&[SCRIPT, FIRST, LAST], Method::USUAL_LZMA).unwrap();
        let found = objects(&directory, &compiled.image, &file, &[]);
        assert_eq!(files_reported(&found)[0], digests(&[SCRIPT])[0]);
        assert_eq!(detections(&found[1]), [SCRIPT_FOUND], "{REQUIREMENT}");
        let every = files_reported(&objects(&directory, &compiled.image, &file, &[UNPROVED]));
        let of_the_script = every
            .iter()
            .filter(|digest| **digest == digests(&[SCRIPT])[0]);
        assert_eq!(of_the_script.count(), 2, "{REQUIREMENT}");
        let scan = scanned(&directory, &compiled.image, &file);
        assert_eq!(scan.verdict, "detected", "{REQUIREMENT}");
    }
    let files = [SCRIPT, FIRST, LAST];
    for (most_files, reported) in [("3", files.as_slice()), ("2", &files[..2])] {
        let file = installer(&files, Method::Deflate).unwrap();
        let found = objects(
            &directory,
            &compiled.image,
            &file,
            &["--max-files", most_files],
        );
        assert_eq!(
            files_reported(&found),
            digests(reported),
            "{REQUIREMENT}: {most_files} files, the installer itself one of them"
        );
    }
    let packed = installer(&[SCRIPT, HOLDING], Method::Deflate).unwrap();
    let as_a_script = installer(&[&packed, FIRST], Method::Stored).unwrap();
    let scan = scanned(&directory, &compiled.image, &as_a_script);
    assert!(
        scan.detections.contains(&MEMBER.to_owned()),
        "{REQUIREMENT}: an installer in the place of a script"
    );
}

#[test]
fn what_else_an_nsis_installer_holds_is_scanned_in_native_mode_as_extra_content() {
    const REQUIREMENT: &str =
        "What Else An NSIS Installer Holds Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("nsis-extra", &[]);
    let files = [SCRIPT, FIRST, HOLDING];
    for method in [
        Method::LzmaBehindAFilterByte { is_filtered: true },
        Method::LzmaBehindAFilterByte { is_filtered: false },
        Method::Lzma {
            dictionary: 1 << 22,
        },
        Method::DeflateStoredWithComplements,
    ] {
        for build in EACH_BY_ITSELF_AND_ALL_AS_ONE {
            let file = build(&files, method).unwrap();
            let proved = files_reported(&objects(&directory, &compiled.image, &file, &[]));
            let every = files_reported(&objects(&directory, &compiled.image, &file, &[UNPROVED]));
            for digest in digests(&files) {
                assert!(!proved.contains(&digest), "{REQUIREMENT}: {method:?}");
                assert!(every.contains(&digest), "{REQUIREMENT}: {method:?}");
            }
            let scan = scanned(&directory, &compiled.image, &file);
            assert_eq!(scan.verdict, "detected", "{REQUIREMENT}: {method:?}");
            assert_eq!(scan.limits_named, [""; 0], "{REQUIREMENT}: {method:?}");
        }
    }
    let past_the_memory_for_extra_content = [vec![b'.'; 6 << 20], HOLDING.to_vec()].concat();
    let file = installer(
        &[SCRIPT, &past_the_memory_for_extra_content],
        Method::DeflateStoredWithComplements,
    )
    .unwrap();
    let scan = scanned(&directory, &compiled.image, &file);
    assert_eq!(scan.detections, [MEMBER], "{REQUIREMENT}: a large file");
    assert_eq!(scan.limits_named, [""; 0], "{REQUIREMENT}: a large file");
}

#[test]
fn an_nsis_installer_that_is_cut_short_or_damaged_is_scanned_as_far_as_it_is_read_and_named() {
    const REQUIREMENT: &str =
        "An NSIS Installer That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named";
    let (directory, compiled) = databases("nsis-damage", &[]);
    let mut state = 1u32;
    let long: Vec<u8> = std::iter::repeat_with(|| {
        state = state.wrapping_mul(0x0019_660d).wrapping_add(0x3c6e_f35f);
        state.to_le_bytes()[3]
    })
    .take(60_000)
    .collect();
    let long = [HOLDING, &long].concat();
    for method in READ_BY_BOTH {
        for build in EACH_BY_ITSELF_AND_ALL_AS_ONE {
            let mut file = build(&[SCRIPT, FIRST, HOLDING, &long], method).unwrap();
            file.truncate(file.len() - 10_000);
            let scan = scanned(&directory, &compiled.image, &file);
            assert_eq!(
                scan.limits_named,
                ["damaged-structure"],
                "{REQUIREMENT}: {method:?}"
            );
            if method != Method::Bzip2 {
                assert_eq!(scan.verdict, "detected", "{REQUIREMENT}: {method:?}");
            }
        }
        let blocks = [
            block(SCRIPT, method).unwrap(),
            packed_block(&[0xff; 40]),
            block(HOLDING, method).unwrap(),
        ]
        .concat();
        let file = installer_around(&blocks, SCRIPT.len(), 0, CHECKSUM);
        let scan = scanned(&directory, &compiled.image, &file);
        assert_eq!(scan.detections, [MEMBER], "{REQUIREMENT}: {method:?}");
        assert_eq!(
            scan.limits_named,
            ["damaged-structure"],
            "{REQUIREMENT}: {method:?}"
        );
    }
    let table_of_signatures = [b"@@@@", MARK, &[0; 4], b"lzma", &[0; 400]].concat();
    let scan = scanned(&directory, &compiled.image, &table_of_signatures);
    assert_eq!(scan.verdict, "clean", "{REQUIREMENT}: a mark alone");
}

#[test]
fn an_nsis_installer_is_not_opened_where_the_signature_databases_switch_its_reading_off() {
    const REQUIREMENT: &str =
        "An NSIS Installer Is Not Opened Where The Signature Databases Switch Its Reading Off";
    let (directory, compiled) = databases("nsis-off", &[("daily.cfg", "ARCHIVE:0x7F7FF\n")]);
    let file = installer(&[SCRIPT, HOLDING], Method::Deflate).unwrap();
    let scan = scanned(&directory, &compiled.image, &file);
    assert_eq!(scan.verdict, "incomplete", "{REQUIREMENT}");
    assert_eq!(scan.left_out, ["nsis-installer"], "{REQUIREMENT}");
}
