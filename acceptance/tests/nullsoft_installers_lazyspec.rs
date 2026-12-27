#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::Path;

use acceptance::nullsoft_installers::{
    CHECKSUM, Entry, FIRST_HEADER_BYTES, MARK, Method, Pointers, block, installer,
    installer_around, packed_block, patches, script, solid_installer,
};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    native_scan, scratch_directory, write_file,
};
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "0:4:efbeadde4e756c6c736f6674496e7374:NSIS:CL_TYPE_ANY:CL_TYPE_NULSFT\n\
                          1:*:efbeadde4e756c6c736f6674496e7374:NSIS-SFX:CL_TYPE_ANY:CL_TYPE_NULSFT\n\
                          0:0:4d5a:MS-EXE:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const ARCHIVE_IN_ANY_FILE: &str = "1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX\n";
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
    let reported = [FIRST, HOLDING, &padding, LAST];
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
        let script = &digests(&[SCRIPT])[0];
        assert!(!files_reported(&found).contains(script), "{REQUIREMENT}");
        assert_eq!(detections(&found[0]), [SCRIPT_FOUND], "{REQUIREMENT}");
        let every = objects(&directory, &compiled.image, &file, &[UNPROVED]);
        assert_eq!(detections(&every[0]), [SCRIPT_FOUND], "{REQUIREMENT}");
        let of_the_script: Vec<&Json> = every
            .iter()
            .filter(|object| object["sha256"] == *script)
            .collect();
        assert_eq!(of_the_script.len(), 1, "{REQUIREMENT}");
        assert_eq!(of_the_script[0]["parent"], every[0]["id"]);
        let scan = scanned(&directory, &compiled.image, &file);
        assert_eq!(scan.verdict, "detected", "{REQUIREMENT}");
    }
    let files = [SCRIPT, FIRST, LAST];
    for (most_files, reported) in [("3", &files[1..]), ("2", &files[1..2])] {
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
    let types = [FILE_TYPES, ARCHIVE_IN_ANY_FILE].concat();
    let (directory, compiled) = databases("nsis-script-holding", &[("types.ftm", &types)]);
    let script = [SCRIPT, b"Rar!\x1a\x07\0", HOLDING].concat();
    let file = installer(&[&script, FIRST], Method::Stored).unwrap();
    let found = objects(&directory, &compiled.image, &file, &[UNPROVED]);
    let archives: Vec<&Json> = found
        .iter()
        .filter(|object| object["type"] == "CL_TYPE_RAR")
        .collect();
    assert!(!archives.is_empty(), "{REQUIREMENT}: {found:?}");
    for archive in archives {
        let mut holders = found
            .iter()
            .filter(|object| object["id"] == archive["parent"]);
        let holder = holders.next().expect(REQUIREMENT);
        let depth = holder["depth"].as_u64().map(|depth| depth + 1);
        assert_eq!(archive["depth"].as_u64(), depth, "{REQUIREMENT}: {found:?}");
    }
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
    an_installer_taken_for_another_format_is_opened(REQUIREMENT);
}

fn an_installer_taken_for_another_format_is_opened(requirement: &str) {
    let official = acceptance::official_image().unwrap();
    let directory = scratch_directory("nsis-taken-for-another").unwrap();
    let file = installer(&[SCRIPT, HOLDING], Method::Deflate).unwrap();
    let program = [b"MZ".as_slice(), &[0; 62], b"PE\0\0"].concat();
    for (by, mark) in [
        ("7z", &b"7z\xbc\xaf\x27\x1c"[..]),
        ("xdp", b"<xdp:xdp"),
        ("program", &program),
    ] {
        let hidden = [&file, [0; 32].as_slice(), mark, &[0; 600]].concat();
        let every = objects(&directory, &official.image, &hidden, &[UNPROVED]);
        assert_ne!(every[0]["type"], "CL_TYPE_NULSFT", "{requirement}: {by}");
        assert!(
            every
                .iter()
                .any(|object| object["sha256"] == digests(&[HOLDING])[0]),
            "{requirement}: hidden by {by}: {every:?}"
        );
        let proved = objects(&directory, &official.image, &hidden, &[]);
        assert!(
            proved
                .iter()
                .all(|object| object["sha256"] != digests(&[HOLDING])[0]),
            "{requirement}: hidden by {by}: {proved:?}"
        );
    }
}

fn behind_a_script(entries: &[Entry], blocks: &[u8], method: Method, is_solid: bool) -> Vec<u8> {
    let script = script(entries, Pointers::Of32Bits);
    let blocks = if is_solid {
        let run = [&block(&script, Method::Stored).unwrap(), blocks].concat();
        method.packed(&run).unwrap()
    } else {
        [&block(&script, method).unwrap(), blocks].concat()
    };
    installer_around(&blocks, script.len(), 0, CHECKSUM)
}

fn read_both_ways(in_one_stream: &[u8], in_a_block: &[u8]) -> Vec<u8> {
    const HEADER_LENGTH: usize = 128;
    const FIRST_BLOCK: usize = 1024;
    let mut script = script(&[Entry::Extracts { file_at: 0 }], Pointers::Of32Bits);
    script.resize(HEADER_LENGTH, 0);
    let file = block(in_one_stream, Method::Stored).unwrap();
    let mut blocks = vec![0, 4, 0, 0x80, 0, 0, 0];
    blocks.extend(Method::Deflate.packed(&[script, file].concat()).unwrap());
    blocks.resize(4 + FIRST_BLOCK, 0);
    blocks.extend(block(in_a_block, Method::Deflate).unwrap());
    blocks.extend(0x7fff_ffff_u32.to_le_bytes());
    installer_around(&blocks, HEADER_LENGTH, 0, CHECKSUM)
}

#[test]
fn a_file_only_the_script_of_an_nsis_installer_leads_to_is_scanned_in_native_mode_as_extra_content()
{
    const REQUIREMENT: &str = "A File Only The Script Of An NSIS Installer Leads To Is Scanned In Native Mode As Extra Content";
    let (directory, compiled) = databases("nsis-script", &[]);
    let one_place = |file_at| [Entry::Extracts { file_at }; 3];
    for method in READ_BY_BOTH {
        for is_solid in [false, true] {
            let holding = block(HOLDING, if is_solid { Method::Stored } else { method }).unwrap();
            let covering = block(&[b"covering", holding.as_slice()].concat(), Method::Stored);
            let astray = [&1_000_000_u32.to_le_bytes(), holding.as_slice()].concat();
            for (blocks, file_at, named) in [
                (covering.unwrap(), 12, &[][..]),
                (astray, 4, &["damaged-structure"][..]),
            ] {
                let file = behind_a_script(&one_place(file_at), &blocks, method, is_solid);
                let case = format!("{REQUIREMENT}: {method:?}, solid: {is_solid}, at {file_at}");
                let digest = &digests(&[HOLDING])[0];
                let times = |options: &[&str]| {
                    let found = objects(&directory, &compiled.image, &file, options);
                    let files = files_reported(&found);
                    files.iter().filter(|file| *file == digest).count()
                };
                assert_eq!(times(&[]), 0, "{case}");
                assert_eq!(times(&[UNPROVED]), 1, "{case}");
                let scan = scanned(&directory, &compiled.image, &file);
                assert_eq!(scan.verdict, "detected", "{case}");
                assert_eq!(scan.limits_named, named, "{case}");
            }
        }
        let first = block(FIRST, method).unwrap();
        let behind = u32::try_from(first.len() + CHECKSUM.len()).unwrap();
        let mut file = behind_a_script(&one_place(behind), &first, method, false);
        file.extend(block(HOLDING, method).unwrap());
        let scan = scanned(&directory, &compiled.image, &file);
        assert_eq!(scan.verdict, "detected", "{REQUIREMENT}: behind its end");
    }
    let file = read_both_ways(FIRST, HOLDING);
    let every = files_reported(&objects(&directory, &compiled.image, &file, &[UNPROVED]));
    for digest in digests(&[FIRST, HOLDING]) {
        assert!(every.contains(&digest), "{REQUIREMENT}: read both ways");
    }
    let place = script(&[Entry::Extracts { file_at: 12 }], Pointers::Of32Bits);
    let covering = [
        b"covering",
        block(HOLDING, Method::Stored).unwrap().as_slice(),
    ]
    .concat();
    for (listed_at, entry_at) in [(40_u32, 68), (68, 72), (u32::MAX - 27, 84), (1, 69)] {
        let mut elsewhere = place[..68].to_vec();
        elsewhere[20..24].copy_from_slice(&listed_at.to_le_bytes());
        elsewhere.resize(entry_at, 0);
        elsewhere.extend_from_slice(&place[68..]);
        let file = installer(&[&elsewhere, &covering], Method::Stored).unwrap();
        let every = files_reported(&objects(&directory, &compiled.image, &file, &[UNPROVED]));
        assert!(
            every.contains(&digests(&[HOLDING])[0]),
            "{REQUIREMENT}: listed at {listed_at}, an entry at {entry_at}"
        );
    }
    let places: Vec<Entry> = (0..20_000)
        .map(|file_at| Entry::Extracts { file_at })
        .collect();
    let overlapping = block(&[0, 1, 0, 0].repeat(5_000), Method::Stored).unwrap();
    let file = behind_a_script(&places, &overlapping, Method::Deflate, false);
    let scan = scanned(&directory, &compiled.image, &file);
    assert_eq!(scan.verdict, "incomplete", "{REQUIREMENT}: overlapping");
    assert!(
        scan.limits_named.contains(&"extra-content".to_owned()),
        "{REQUIREMENT}: {:?}",
        scan.limits_named
    );
}

#[test]
fn the_uninstaller_an_nsis_installer_writes_is_scanned_whole_in_native_mode_as_extra_content() {
    const REQUIREMENT: &str =
        "The Uninstaller An NSIS Installer Writes Is Scanned Whole In Native Mode As Extra Content";
    let (directory, compiled) = databases("nsis-uninstaller", &[]);
    let own_data = installer(&[SCRIPT, &[b'a'; 300]], Method::Stored).unwrap();
    for length_of_the_program in [2_000, 6 << 20] {
        let program = [
            b"MZ, which starts the program of an installer BODY".repeat(4),
            vec![0xfe; length_of_the_program],
        ]
        .concat();
        let end = program.len() - 4;
        let at = u32::try_from(end).unwrap();
        let list = patches(&[(at, b"MEMB"), (5, b"patched")]);
        let mut whole = program.clone();
        whole[end..].copy_from_slice(b"MEMB");
        whole[5..12].copy_from_slice(b"patched");
        whole.extend_from_slice(&own_data);
        for method in READ_BY_BOTH.into_iter().chain([Method::Stored]) {
            for is_solid in [false, true] {
                let is_large = length_of_the_program > 1 << 20;
                if is_solid && (is_large || method == Method::Stored) {
                    continue;
                }
                let of_each = if is_solid { Method::Stored } else { method };
                let first = block(FIRST, of_each).unwrap();
                let names = Entry::WritesAnUninstaller {
                    patches_at: u32::try_from(first.len()).unwrap(),
                    patch_bytes: u32::try_from(list.len()).unwrap(),
                };
                let blocks = [
                    first,
                    block(&list, of_each).unwrap(),
                    block(&own_data, of_each).unwrap(),
                ]
                .concat();
                let installer = behind_a_script(&[names, names], &blocks, method, is_solid);
                let file = [program.as_slice(), &installer].concat();
                let case = format!("{REQUIREMENT}: {method:?}, solid: {is_solid}, {at} bytes");
                let digest = &digests(&[&whole])[0];
                let times = |options: &[&str]| {
                    let found = objects(&directory, &compiled.image, &file, options);
                    let every = found.iter().filter(|object| object["sha256"] == *digest);
                    every.count()
                };
                assert_eq!(times(&[]), 0, "{case}");
                let fits = !is_large || method == Method::Stored;
                assert_eq!(times(&[UNPROVED]), usize::from(fits), "{case}");
                let scan = scanned(&directory, &compiled.image, &file);
                let limits: &[&str] = if fits { &[] } else { &["extra-content"] };
                assert_eq!(scan.limits_named, limits, "{case}");
            }
        }
    }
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
    for build in EACH_BY_ITSELF_AND_ALL_AS_ONE {
        let mut file = build(&[SCRIPT, FIRST, HOLDING, &long], Method::USUAL_LZMA).unwrap();
        let middle = file.len() / 2;
        file[middle..middle + 64].fill(0xff);
        let longest = |options: &[&str]| {
            let found = objects(&directory, &compiled.image, &file, options);
            let files = found.iter().skip(1);
            files.filter_map(|file| file["size"].as_u64()).max()
        };
        let [proved, every] = [longest(&[]), longest(&[UNPROVED])];
        assert!(proved < every, "{REQUIREMENT}: {proved:?}, {every:?}");
    }
    let table_of_signatures = [b"@@@@", MARK, &[0; 4], b"lzma", &[0; 400]].concat();
    let scan = scanned(&directory, &compiled.image, &table_of_signatures);
    let named = ["damaged-structure"];
    assert_eq!(scan.limits_named, named, "{REQUIREMENT}: a mark alone");
    let inside_a_program = [&b"MZ"[..], &[0; 2_000], &table_of_signatures].concat();
    let scan = scanned(&directory, &compiled.image, &inside_a_program);
    assert_eq!(scan.verdict, "clean", "{REQUIREMENT}: a mark in a program");
    for method in READ_BY_BOTH {
        for build in EACH_BY_ITSELF_AND_ALL_AS_ONE {
            for stated in [0u32, 32] {
                let mut file = build(&[SCRIPT, FIRST], method).unwrap();
                file[FIRST_HEADER_BYTES - 4..FIRST_HEADER_BYTES]
                    .copy_from_slice(&stated.to_le_bytes());
                let inside_a_program = [&b"MZ"[..], &[0; 2_000], &file].concat();
                let scan = scanned(&directory, &compiled.image, &inside_a_program);
                assert_eq!(
                    scan.limits_named, named,
                    "{REQUIREMENT}: {method:?}, {stated} bytes stated in a program"
                );
            }
        }
    }
    let mut unknown_flags = installer(&[SCRIPT, FIRST], Method::Deflate).unwrap();
    unknown_flags[1] = 1;
    let scan = scanned(&directory, &compiled.image, &unknown_flags);
    assert_eq!(scan.limits_named, named, "{REQUIREMENT}: unknown flags");
    let mut without_an_end = Method::Deflate.packed(&[0; 400]).unwrap();
    without_an_end[0] &= !1;
    let file = installer_around(&without_an_end, 0, 0, CHECKSUM);
    let scan = scanned(&directory, &compiled.image, &file);
    assert_eq!(scan.limits_named, named, "{REQUIREMENT}: no end");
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
