#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use acceptance::produced_bytes::{seen_by_signatures, seen_by_signatures_with};
use acceptance::seven_zip_archive::{
    Archive, BesideThePackedHeader, Branches, Entry, Folder, Kind, Method, MoreInFourStreams,
    PPMD_MEMORY, RangeCodedDamage, branch_filtered, crc32, seven_zip_archive, split_by_bcj2,
    start_header, stored_lzma2,
};
use acceptance::{
    CompiledImage, Failure, Outcome, comparison_report_objects, compile, detections, lowercase_hex,
    release_binaries, scratch_directory, write_file,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:377abcaf271c:7zip:CL_TYPE_ANY:CL_TYPE_7Z
1:*:377abcaf271c:7zip-SFX:CL_TYPE_ANY:CL_TYPE_7ZSFX
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const MAX_FILES: &str = "Heuristics.Limits.Exceeded.MaxFiles";
const ROMVAULT_RECORD: &[u8] = b"RomVault7Z01\x07\x22\x5d\x8e\0\0\0\0\0\0\0\0\x20\0\0\0\0\0\0\0";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const INNER: &str = "Test.Inner.UNOFFICIAL";
const ARM_WORD_BYTES: usize = 4;
const PPMD: Method = Method::Ppmd {
    memory: PPMD_MEMORY,
};
const INVALID_LZMA2_CONTROL: u8 = 0x03;
const TWO_GIBIBYTE_MODEL: u32 = 1 << 31;
const MODEL_OVER_THE_DEFAULT_DECODER_LIMIT: u32 = 512 << 20;
const MODEL_OF_THE_HIGHEST_LEVEL: Method = Method::PpmdOfOrder {
    order: 32,
    memory: 256 << 20,
};

fn databases(
    test: &str,
    container_signatures: &str,
) -> Outcome<(acceptance::ScratchDirectory, CompiledImage)> {
    let directory = scratch_directory(test)?;
    let databases = directory.join("databases");
    std::fs::create_dir(&databases)?;
    let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", BODIES)];
    if !container_signatures.is_empty() {
        files.push(("local.cdb", container_signatures));
    }
    for (name, contents) in files {
        write_file(&databases.join(name), contents.as_bytes())?;
    }
    let compiled = compile(&databases, &directory, "loose")?;
    Ok((directory, compiled))
}

fn objects(
    directory: &Path,
    image: &Path,
    contents: &[u8],
    options: &[&str],
) -> Outcome<Vec<Value>> {
    let input = directory.join("input");
    write_file(&input, contents)?;
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory)
}

fn text_holding(body: &[u8], tag: &str, repeated: usize) -> Vec<u8> {
    let mut text = Vec::new();
    for line in 0..repeated {
        text.extend_from_slice(format!("line {line} of {tag}, words and words\n").as_bytes());
    }
    text.extend_from_slice(body);
    text.push(b'\n');
    text
}

fn with_branches(body: &[u8], tag: &str) -> Vec<u8> {
    let mut contents = text_holding(body, tag, 20);
    for call in 0u8..64 {
        contents.extend_from_slice(&[0xe8, call, 0x10, 0x00, 0x00, 0x90]);
    }
    contents.resize(contents.len().next_multiple_of(ARM_WORD_BYTES), b'\n');
    for branch in 0u8..64 {
        contents.extend_from_slice(&[branch, 0x20, 0x00, 0xeb]);
    }
    contents
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn missing(what: &str) -> Failure {
    Failure(format!("the report has no {what}"))
}

fn native_report(directory: &Path, image: &Path, archive: &Archive) -> Outcome<Value> {
    let input = directory.join("input");
    write_file(&input, &seven_zip_archive(archive)?.bytes)?;
    let seen = seen_by_signatures(image, &input, "1MiB")?;
    let [.., report, _ending] = seen.as_slice() else {
        return Err(missing("report of the scan"));
    };
    Ok(report.clone())
}

fn archive_object(found: &[Value]) -> Outcome<&Value> {
    found.first().ok_or_else(|| missing("object"))
}

fn children_of<'f>(found: &'f [Value], parent: &Value) -> Vec<&'f Value> {
    found
        .iter()
        .filter(|object| object.get("parent") == parent.get("id"))
        .collect()
}

fn members(found: &[Value]) -> Outcome<Vec<&Value>> {
    Ok(children_of(found, archive_object(found)?))
}

fn hashes(objects: &[&Value]) -> Outcome<Vec<String>> {
    objects
        .iter()
        .map(|object| {
            object
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| missing("SHA-256 for an object"))
        })
        .collect()
}

fn member_hashes(found: &[Value]) -> Outcome<Vec<String>> {
    hashes(&members(found)?)
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names.dedup();
    names
}

fn limits(object: &Value) -> Option<&Value> {
    object.get("limits")
}

fn with_byte(bytes: &[u8], at: usize, change: impl FnOnce(&mut u8)) -> Outcome<Vec<u8>> {
    let mut changed = bytes.to_vec();
    change(
        changed
            .get_mut(at)
            .ok_or_else(|| Failure(format!("no byte at {at} to change")))?,
    );
    Ok(changed)
}

fn three_files(folders: &[Folder], solid: bool) -> (Archive, [Vec<u8>; 3]) {
    let first = text_holding(b"MEMBERBODY", "the first file", 60);
    let second = text_holding(b"INNERBODYTEXT", "the second file", 60);
    let third = text_holding(b"MEMBERBODY", "the third file", 60);
    let folder = |index: usize| if solid { 0 } else { index };
    let archive = Archive::new(
        folders,
        vec![
            Entry::file("a.txt", &first, folder(0)),
            Entry::file("b.txt", &second, folder(1)),
            Entry::file("c.txt", &third, folder(2)),
        ],
    );
    (archive, [first, second, third])
}

#[test]
fn a_7z_archives_files_are_scanned_as_objects_of_their_own() -> Outcome<()> {
    const REQUIREMENT: &str = "A 7z Archive's Files Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("7z-files", "")?;
    files_of_five_and_six_bytes(REQUIREMENT, &directory, &compiled.image)?;
    a_compressed_header_referring_back_far(REQUIREMENT, &directory, &compiled.image)?;
    let first = text_holding(b"MEMBERBODY", "the first file", 60);
    let second = text_holding(b"INNERBODYTEXT", "the second file", 60);
    let solid = Archive::new(
        &[Folder::of(Method::Lzma2)],
        vec![
            Entry::file("a.txt", &first, 0),
            Entry::directory("d"),
            Entry::empty_file("e.txt"),
            Entry::file("d/b.txt", &second, 0),
        ],
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&solid)?.bytes,
        &[],
    )?;

    assert_eq!(
        archive_object(&found)?.get("type"),
        Some(&json!("CL_TYPE_7Z")),
        "{REQUIREMENT}"
    );
    let files = members(&found)?;
    assert_eq!(
        hashes(&files)?,
        [sha256(&first), sha256(&second)],
        "{REQUIREMENT}"
    );
    let [first_file, second_file] = files.as_slice() else {
        return Err(missing("two files"));
    };
    assert_eq!(first_file.get("depth"), Some(&json!(1)), "{REQUIREMENT}");
    assert_eq!(distinct(first_file), [MEMBER], "{REQUIREMENT}");
    assert_eq!(distinct(second_file), [INNER], "{REQUIREMENT}");

    let x86 = with_branches(b"MEMBERBODY", "an x86 file");
    let arm = with_branches(b"MEMBERBODY", "an ARM file");
    assert_ne!(
        branch_filtered(Branches::X86, &x86)?,
        x86,
        "{REQUIREMENT}: the x86 file holds calls the x86 branch filter changes"
    );
    assert_ne!(
        branch_filtered(Branches::Arm, &arm)?,
        arm,
        "{REQUIREMENT}: the ARM file holds branches the ARM branch filter changes"
    );
    let contents = [
        with_branches(b"MEMBERBODY", "a stored file"),
        with_branches(b"MEMBERBODY", "an LZMA file"),
        with_branches(b"MEMBERBODY", "an LZMA2 file"),
        x86,
        arm,
    ];
    let folders = [
        Folder::of(Method::Copy),
        Folder::of(Method::Lzma),
        Folder::of(Method::Lzma2),
        Folder::with_branches(Method::Lzma, Branches::X86),
        Folder::with_branches(Method::Lzma2, Branches::Arm),
    ];
    let entries = contents
        .iter()
        .enumerate()
        .map(|(index, contents)| Entry::file(&format!("{index}.bin"), contents, index))
        .collect();
    let methods = Archive::new(&folders, entries).with_an_encoded_header(Method::Lzma2);

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&methods)?.bytes,
        &[],
    )?;

    assert_eq!(
        member_hashes(&found)?,
        contents.iter().map(|c| sha256(c)).collect::<Vec<_>>(),
        "{REQUIREMENT}"
    );
    Ok(())
}

#[test]
fn each_7z_entry_is_tested_against_container_signatures_by_its_name_size_and_position()
-> Outcome<()> {
    const REQUIREMENT: &str =
        "Each 7z Entry Is Tested Against Container Signatures By Its Name, Size And Position";
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let signatures = format!(
        "\
Test.Entry:CL_TYPE_7Z:*:^d/evil\\.exe$:0:{size}:0:3:*:
Test.Empty:CL_TYPE_7Z:*:^e\\.txt$:0:0:*:2:*:
Test.LowBytes:CL_TYPE_7Z:*:^x$:*:*:*:4:*:
Test.Directory:*:*:^d$:*:*:*:*:*:
Test.AsZip:CL_TYPE_ZIP:*:evil:*:*:*:*:*:
"
    );
    let (directory, compiled) = databases("7z-container-signatures", &signatures)?;
    let archive = Archive::new(
        &[Folder::of(Method::Lzma2)],
        vec![
            Entry::file("readme.txt", b"a readme to come first\n", 0),
            Entry::directory("d"),
            Entry::empty_file("e.txt"),
            Entry::file("d/evil.exe", evil, 0),
            Entry::file("x\u{100}y.txt", b"a name cut at its second unit\n", 0),
        ],
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&archive)?.bytes,
        &[],
    )?;

    assert_eq!(
        distinct(archive_object(&found)?),
        [
            "Test.Empty.UNOFFICIAL",
            "Test.Entry.UNOFFICIAL",
            "Test.LowBytes.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );

    let (directory, compiled) = databases(
        "7z-container-signatures-unnamed",
        "Test.Unnamed:CL_TYPE_7Z:*:^$:*:*:*:0:*:\n",
    )?;
    let unnamed = Archive::new(
        &[Folder::of(Method::Copy)],
        vec![Entry::file("never.txt", b"a file without a name\n", 0)],
    )
    .without_names();

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&unnamed)?.bytes,
        &[],
    )?;

    assert_eq!(
        distinct(archive_object(&found)?),
        ["Test.Unnamed.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    Ok(())
}

#[test]
fn a_7z_archive_after_other_bytes_is_scanned_from_its_signature() -> Outcome<()> {
    const REQUIREMENT: &str = "A 7z Archive After Other Bytes Is Scanned From Its Signature";
    let (directory, compiled) = databases("7z-after-other-bytes", "")?;
    let inside = text_holding(b"MEMBERBODY", "a file of an archive after a stub", 30);
    let archive = seven_zip_archive(&Archive::new(
        &[Folder::of(Method::Lzma2)],
        vec![Entry::file("a.txt", &inside, 0)],
    ))?
    .bytes;
    let mut stub = (0..4096u32)
        .map(|at| {
            u8::try_from(
                at.wrapping_mul(7)
                    .wrapping_add(3)
                    .checked_rem(251)
                    .unwrap_or_default(),
            )
        })
        .collect::<Result<Vec<u8>, _>>()?;
    stub.extend_from_slice(&archive);

    let found = objects(&directory, &compiled.image, &stub, &[])?;

    let embedded = members(&found)?;
    assert_eq!(hashes(&embedded)?, [sha256(&archive)], "{REQUIREMENT}");
    let [embedded] = embedded.as_slice() else {
        return Err(missing("embedded archive"));
    };
    assert_eq!(
        embedded.get("type"),
        Some(&json!("CL_TYPE_7Z")),
        "{REQUIREMENT}"
    );
    let files = children_of(&found, embedded);
    assert_eq!(hashes(&files)?, [sha256(&inside)], "{REQUIREMENT}");
    let [file] = files.as_slice() else {
        return Err(missing("file of the embedded archive"));
    };
    assert_eq!(distinct(file), [MEMBER], "{REQUIREMENT}");
    Ok(())
}

#[test]
fn a_7z_archive_whose_header_cannot_be_read_has_no_entry_tested_or_scanned() -> Outcome<()> {
    const REQUIREMENT: &str =
        "A 7z Archive Whose Header Cannot Be Read Has No Entry Tested Or Scanned";
    let (directory, compiled) = databases(
        "7z-unreadable-header",
        "Test.Entry:CL_TYPE_7Z:*:^a\\.txt$:*:*:*:*:*:\n",
    )?;
    let (archive, contents) = three_files(&[Folder::of(Method::Lzma2)], true);
    let written = seven_zip_archive(&archive)?;
    let every_file: Vec<String> = contents.iter().map(|c| sha256(c)).collect();
    let scanned = |bytes: &[u8]| -> Outcome<(Vec<String>, Vec<String>)> {
        let found = objects(&directory, &compiled.image, bytes, &[])?;
        Ok((member_hashes(&found)?, distinct(archive_object(&found)?)))
    };

    let wrong_check = with_byte(
        &written.bytes,
        written.header.start.saturating_add(3),
        |byte| {
            *byte ^= 0x55;
        },
    )?;
    let mut cut = written.bytes.clone();
    cut.truncate(cut.len().saturating_sub(10));
    let version = with_byte(&written.bytes, 6, |byte| *byte = 1)?;
    let more_files_than_streams = seven_zip_archive(
        &Archive::new(
            &[Folder::of(Method::Lzma2)],
            vec![
                Entry::file("a.txt", b"first", 0),
                Entry::file("b.txt", b"second", 0),
            ],
        )
        .counting_streams_for_folder(0, 1)
        .without_file_checks(),
    )?
    .bytes;
    for (damage, bytes) in [
        ("a wrong check", wrong_check),
        ("cut short", cut),
        ("version 1", version),
        (
            "more files with content than streams",
            more_files_than_streams,
        ),
    ] {
        assert_eq!(
            scanned(&bytes)?,
            (Vec::new(), Vec::new()),
            "{REQUIREMENT}: {damage}"
        );
    }

    let start_check = with_byte(&written.bytes, 8, |byte| *byte ^= 0x55)?;
    let mut zeros = written.bytes.clone();
    zeros
        .get_mut(8..32)
        .ok_or_else(|| missing("start header"))?
        .fill(0);
    for (start, bytes) in [("a wrong start check", start_check), ("zeros", zeros)] {
        assert_eq!(
            scanned(&bytes)?,
            (every_file.clone(), vec!["Test.Entry.UNOFFICIAL".to_owned()]),
            "{REQUIREMENT}: {start}"
        );
    }
    Ok(())
}

fn a_wrong_folder_check(requirement: &str, directory: &Path, image: &Path) -> Outcome<()> {
    let (archive, contents) = three_files(&[Folder::of(Method::Lzma2)], true);
    let [first, second, third] = &contents;
    let folder_check = crc32(&contents.concat());
    let scanned = |archive: Archive| -> Outcome<(Vec<String>, Option<Value>)> {
        let found = objects(directory, image, &seven_zip_archive(&archive)?.bytes, &[])?;
        Ok((
            member_hashes(&found)?,
            limits(archive_object(&found)?).cloned(),
        ))
    };
    assert_eq!(
        scanned(archive.clone().checking_folder(0, folder_check))?,
        (
            vec![sha256(first), sha256(second), sha256(third)],
            Some(json!([]))
        ),
        "{requirement}: a folder whose own check holds"
    );
    assert_eq!(
        scanned(archive.checking_folder(0, folder_check ^ 1))?,
        (
            vec![sha256(second), sha256(third)],
            Some(json!(["damaged-structure"]))
        ),
        "{requirement}: a folder that fails its own check"
    );
    Ok(())
}

fn a_failed_check_in_native_mode(requirement: &str, directory: &Path, image: &Path) -> Outcome<()> {
    let plain = seven_zip_archive(&Archive::new(
        &[Folder::of(Method::Copy)],
        vec![
            Entry::file("a.txt", b"a first file no signature matches", 0),
            Entry::file("b.txt", b"a second file no signature matches", 0),
            Entry::file("c.txt", b"a third file no signature matches", 0),
        ],
    ))?;
    let in_the_second = plain
        .packed
        .first()
        .ok_or_else(|| missing("packed folder"))?
        .start
        .saturating_add(40);
    let damaged_plain = with_byte(&plain.bytes, in_the_second, |byte| *byte ^= 0x55)?;
    let input = directory.join("input");
    write_file(&input, &damaged_plain)?;
    let seen = seen_by_signatures(image, &input, "1MiB")?;
    let [.., report, _ending] = seen.as_slice() else {
        return Err(missing("report of the scan"));
    };
    assert_eq!(
        (report.get("verdict"), limits(report)),
        (
            Some(&json!("NotWhollyScanned")),
            Some(&json!(["DamagedStructure"]))
        ),
        "{requirement}: native mode"
    );
    let files_matched: BTreeSet<u64> = seen
        .iter()
        .filter(|line| {
            line.get("sight") == Some(&json!("matched")) && line.get("parent") == Some(&json!(0))
        })
        .filter_map(|line| line.get("object").and_then(Value::as_u64))
        .collect();
    assert_eq!(
        files_matched.len(),
        2,
        "{requirement}: native mode scans the files before and after the one left unscanned"
    );
    Ok(())
}

fn a_ppmd_stream_with_bytes_after_it(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    let (padded, [_, second, third]) = three_files(&[Folder::of(PPMD)], true);
    let found = objects(
        directory,
        image,
        &seven_zip_archive(&padded.padding_folder(0, 1))?.bytes,
        &[],
    )?;
    assert_eq!(
        member_hashes(&found)?,
        [sha256(&second), sha256(&third)],
        "{requirement}: a PPMd stream with a byte after it"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["damaged-structure"])),
        "{requirement}: a PPMd stream with a byte after it"
    );

    let (over_a_gibibyte, [_, second, third]) = three_files(
        &[Folder::of(Method::PpmdDeclaringMemory {
            declared: TWO_GIBIBYTE_MODEL,
        })],
        true,
    );
    let found = objects(
        directory,
        image,
        &seven_zip_archive(&over_a_gibibyte.without_file_checks())?.bytes,
        &[],
    )?;
    assert_eq!(
        member_hashes(&found)?,
        [
            sha256(&vec![0; second.len()]),
            sha256(&vec![0; third.len()])
        ],
        "{requirement}: a PPMd model over 1 GiB"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["damaged-structure"])),
        "{requirement}: a PPMd model over 1 GiB"
    );
    Ok(())
}

fn failed_streams_of_a_bcj2_folder(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const MAIN: usize = 0;
    const CALLS: usize = 2;
    const JUMPS: usize = 3;
    let files = x86_files();
    let [first, second, third] = &files;
    let whole = files.concat();
    let after_the_first = |folder: &[u8]| -> Outcome<Vec<String>> {
        let second_end = first.len().saturating_add(second.len());
        Ok(vec![
            sha256(
                folder
                    .get(first.len()..second_end)
                    .ok_or_else(|| missing("second file of the folder"))?,
            ),
            sha256(
                folder
                    .get(second_end..second_end.saturating_add(third.len()))
                    .ok_or_else(|| missing("third file of the folder"))?,
            ),
        ])
    };
    let lzma2 = in_one_folder(
        Folder::with_branches(Method::Lzma2, Branches::X86InFourStreams),
        &files,
    )
    .without_file_checks();
    let written = seven_zip_archive(&lzma2)?;
    for (stream, layout) in [(CALLS, "its call stream"), (JUMPS, "its jump stream")] {
        let at = written
            .streams
            .first()
            .and_then(|streams| streams.get(stream))
            .ok_or_else(|| missing("stream of the folder"))?
            .start;
        let broken = with_byte(&written.bytes, at, |byte| *byte = INVALID_LZMA2_CONTROL)?;
        let found = objects(directory, image, &broken, &[])?;
        assert_eq!(
            member_hashes(&found)?,
            after_the_first(&vec![0; whole.len()])?,
            "{requirement}: a BCJ2 folder that fails in {layout}"
        );
    }

    let main = split_by_bcj2(&whole)?
        .into_iter()
        .nth(MAIN)
        .ok_or_else(|| missing("main stream of the split"))?;
    let mut zeros_then_the_main = vec![0; whole.len().saturating_sub(main.len())];
    zeros_then_the_main.extend_from_slice(&main);
    a_bcj2_stream_failing_after_a_whole_conversion(
        requirement,
        directory,
        image,
        &lzma2,
        &[
            (CALLS, "its call stream", vec![0; whole.len()]),
            (JUMPS, "its jump stream", vec![0; whole.len()]),
            (MAIN, "its main stream", zeros_then_the_main),
        ],
        &after_the_first,
    )?;

    let decoded_of_the_main = main.len() / 2;
    let cut_main = in_one_folder(
        Folder::with_branches(
            Method::Lzma2Stored {
                cut_after: Some(decoded_of_the_main),
            },
            Branches::X86InFourStreams,
        ),
        &files,
    )
    .without_file_checks();
    let mut as_decoded = vec![0; whole.len().saturating_sub(main.len())];
    as_decoded.extend_from_slice(
        main.get(..decoded_of_the_main)
            .ok_or_else(|| missing("decoded part of the main stream"))?,
    );
    as_decoded.resize(whole.len(), 0);
    let found = objects(directory, image, &seven_zip_archive(&cut_main)?.bytes, &[])?;
    assert_eq!(
        member_hashes(&found)?,
        after_the_first(&as_decoded)?,
        "{requirement}: a BCJ2 folder whose main stream fails"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["damaged-structure"])),
        "{requirement}: a BCJ2 folder whose main stream fails"
    );
    Ok(())
}

fn a_bcj2_stream_failing_after_a_whole_conversion(
    requirement: &str,
    directory: &Path,
    image: &Path,
    archive: &Archive,
    failures: &[(usize, &str, Vec<u8>)],
    after_the_first: &dyn Fn(&[u8]) -> Outcome<Vec<String>>,
) -> Outcome<()> {
    for checked in [true, false] {
        let written = seven_zip_archive(&Archive {
            file_checks: checked,
            ..archive.clone()
        })?;
        for (stream, failing, as_the_folder_holds) in failures {
            let end_mark = written
                .streams
                .first()
                .and_then(|streams| streams.get(*stream))
                .ok_or_else(|| missing("stream of the folder"))?
                .end
                .saturating_sub(1);
            let broken = with_byte(&written.bytes, end_mark, |byte| {
                *byte = INVALID_LZMA2_CONTROL;
            })?;
            let found = objects(directory, image, &broken, &[])?;
            let expected = if checked {
                Vec::new()
            } else {
                after_the_first(as_the_folder_holds)?
            };
            assert_eq!(
                (
                    member_hashes(&found)?,
                    limits(archive_object(&found)?).cloned()
                ),
                (expected, Some(json!(["damaged-structure"]))),
                "{requirement}: a BCJ2 folder converted whole whose end of {failing} is damaged, \
                 file checks {checked}"
            );
        }
    }
    Ok(())
}

fn damage_after_the_last_listed_file(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const UNLISTED_BYTES: usize = 256 * 1024;
    const DECODED_OF_THE_UNLISTED: usize = 200 * 1024;
    let [first, second, _] = x86_files();
    let unlisted = random_bytes(UNLISTED_BYTES, 0x7a5e);
    let cut_in_the_unlisted = first
        .len()
        .saturating_add(second.len())
        .saturating_add(DECODED_OF_THE_UNLISTED);
    let method = Method::Lzma2Stored {
        cut_after: Some(cut_in_the_unlisted),
    };
    let listed_two = |folder: Folder| {
        Archive::new(
            &[folder],
            vec![
                Entry::file("a.txt", &first, 0),
                Entry::file("b.txt", &second, 0),
            ],
        )
        .with_unlisted_bytes_after(0, &unlisted)
        .without_file_checks()
    };
    for (layout, folder) in [
        (
            "a folder damaged after its last listed file",
            Folder::of(method),
        ),
        (
            "an x86-filtered folder damaged after its last listed file",
            Folder::with_branches(method, Branches::X86),
        ),
    ] {
        let found = objects(
            directory,
            image,
            &seven_zip_archive(&listed_two(folder))?.bytes,
            &[],
        )?;
        assert_eq!(
            member_hashes(&found)?,
            [sha256(&first), sha256(&second)],
            "{requirement}: {layout}"
        );
        assert_eq!(
            limits(archive_object(&found)?),
            Some(&json!(["damaged-structure"])),
            "{requirement}: {layout}"
        );
    }
    Ok(())
}

fn an_lzma_folder_ending_inside_a_match_fails_to_decode(
    requirement: &str,
    scanned: &dyn Fn(&Archive) -> Outcome<Vec<String>>,
) -> Outcome<()> {
    let (_, [first, second, third]) = three_files(&[], true);
    let mut ending_in_a_run = third;
    ending_in_a_run.resize(ending_in_a_run.len().saturating_add(50), b'z');
    let inside_a_match = Archive::new(
        &[Folder::of(Method::LzmaRunningPastTheFolder {
            repeating_the_last_byte: 100,
        })],
        vec![
            Entry::file("a.txt", &first, 0),
            Entry::file("b.txt", &second, 0),
            Entry::file("c.txt", &ending_in_a_run, 0),
        ],
    );
    assert_eq!(
        scanned(&inside_a_match)?,
        [sha256(&second), sha256(&ending_in_a_run)],
        "{requirement}: an LZMA folder ending inside a match"
    );
    Ok(())
}

#[test]
fn a_7z_folder_that_fails_to_decode_has_its_first_file_unscanned_and_the_rest_cut_from_what_was_decoded()
-> Outcome<()> {
    const REQUIREMENT: &str = "A 7z Folder That Fails To Decode Has Its First File Unscanned And The Rest Cut From What Was Decoded";
    const DECODED_OF_THE_THIRD: usize = 100;
    let (directory, compiled) = databases("7z-failed-folder", "")?;
    let scanned = |archive: &Archive| -> Outcome<Vec<String>> {
        let found = objects(
            &directory,
            &compiled.image,
            &seven_zip_archive(archive)?.bytes,
            &[],
        )?;
        member_hashes(&found)
    };
    let (_, contents) = three_files(&[], true);
    let [first, second, third] = &contents;
    let cut_in_the_third = first
        .len()
        .saturating_add(second.len())
        .saturating_add(DECODED_OF_THE_THIRD);
    let cut_folder = Folder::of(Method::Lzma2Stored {
        cut_after: Some(cut_in_the_third),
    });
    let (checked, _) = three_files(&[cut_folder], true);
    let mut third_as_decoded = third
        .get(..DECODED_OF_THE_THIRD)
        .ok_or_else(|| missing("decoded start of the third file"))?
        .to_vec();
    third_as_decoded.resize(third.len(), 0);

    assert_eq!(scanned(&checked)?, [sha256(second)], "{REQUIREMENT}");
    assert_eq!(
        scanned(&checked.clone().without_file_checks())?,
        [sha256(second), sha256(&third_as_decoded)],
        "{REQUIREMENT}: without checks"
    );

    an_lzma_folder_ending_inside_a_match_fails_to_decode(REQUIREMENT, &scanned)?;

    let (unsupported, _) = three_files(&[Folder::of(Method::Deflate)], true);
    assert_eq!(
        scanned(&unsupported)?,
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        scanned(&unsupported.without_file_checks())?,
        [
            sha256(&vec![0; second.len()]),
            sha256(&vec![0; third.len()])
        ],
        "{REQUIREMENT}: an unsupported method without checks"
    );

    let (stored, _) = three_files(&[Folder::of(Method::Copy)], true);
    let written = seven_zip_archive(&stored)?;
    let second_at = written
        .packed
        .first()
        .ok_or_else(|| missing("packed folder"))?
        .start
        .saturating_add(first.len())
        .saturating_add(10);
    let damaged = with_byte(&written.bytes, second_at, |byte| *byte ^= 0x55)?;
    let found = objects(&directory, &compiled.image, &damaged, &[])?;
    assert_eq!(
        member_hashes(&found)?,
        [sha256(first), sha256(third)],
        "{REQUIREMENT}: a file whose own check fails"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["damaged-structure"])),
        "{REQUIREMENT}: a file whose own check fails"
    );
    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&checked)?.bytes,
        &[],
    )?;
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["damaged-structure"])),
        "{REQUIREMENT}: a folder that fails to decode"
    );
    a_wrong_folder_check(REQUIREMENT, &directory, &compiled.image)?;
    a_failed_check_in_native_mode(REQUIREMENT, &directory, &compiled.image)?;
    a_ppmd_stream_with_bytes_after_it(REQUIREMENT, &directory, &compiled.image)?;
    failed_streams_of_a_bcj2_folder(REQUIREMENT, &directory, &compiled.image)?;
    damage_after_the_last_listed_file(REQUIREMENT, &directory, &compiled.image)?;
    assert_eq!(
        stored_lzma2(b"x", None).last(),
        Some(&0),
        "{REQUIREMENT}: a stored stream ends with its end mark"
    );
    Ok(())
}

#[test]
fn an_encrypted_7z_file_is_not_scanned_and_it_and_every_later_entry_are_tested_as_encrypted()
-> Outcome<()> {
    const REQUIREMENT: &str =
        "An Encrypted 7z File Is Not Scanned, And It And Every Later Entry Are Tested As Encrypted";
    let signatures = "\
Test.PlainFirst:CL_TYPE_7Z:*:^a\\.txt$:*:*:0:0:*:
Test.EncryptedSecond:CL_TYPE_7Z:*:^b\\.txt$:*:*:1:1:*:
Test.EncryptedThird:CL_TYPE_7Z:*:^c\\.txt$:*:*:1:2:*:
";
    let every_signature = [
        "Test.EncryptedSecond.UNOFFICIAL",
        "Test.EncryptedThird.UNOFFICIAL",
        "Test.PlainFirst.UNOFFICIAL",
    ];
    let (directory, compiled) = databases("7z-encrypted", signatures)?;
    let (archive, [first, second, third]) = three_files(
        &[
            Folder::of(Method::Lzma2),
            Folder::of(Method::Aes),
            Folder::of(Method::Lzma2),
        ],
        false,
    );

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&archive)?.bytes,
        &[],
    )?;

    assert_eq!(
        member_hashes(&found)?,
        [sha256(&first), sha256(&third)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        distinct(archive_object(&found)?),
        every_signature,
        "{REQUIREMENT}"
    );

    let hidden = archive.with_an_encoded_header(Method::Aes);
    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&hidden)?.bytes,
        &[],
    )?;
    assert!(members(&found)?.is_empty(), "{REQUIREMENT}");
    assert!(
        distinct(archive_object(&found)?).is_empty(),
        "{REQUIREMENT}"
    );

    let solid_encrypted = Archive::new(
        &[Folder::of(Method::Lzma2), Folder::of(Method::Aes)],
        vec![
            Entry::file("a.txt", &first, 0),
            Entry::file("b.txt", &second, 1),
            Entry::file("c.txt", &third, 1),
        ],
    )
    .without_file_checks();
    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&solid_encrypted)?.bytes,
        &[],
    )?;
    assert_eq!(
        member_hashes(&found)?,
        [sha256(&first)],
        "{REQUIREMENT}: two files of one encrypted folder without checks"
    );
    assert_eq!(
        distinct(archive_object(&found)?),
        every_signature,
        "{REQUIREMENT}: two files of one encrypted folder without checks"
    );
    Ok(())
}

#[test]
fn a_7z_file_over_a_size_limit_is_skipped_without_its_entry_test() -> Outcome<()> {
    const REQUIREMENT: &str = "A 7z File Over A Size Limit Is Skipped Without Its Entry Test";
    let (directory, compiled) = databases(
        "7z-over-limit",
        "Test.Big:CL_TYPE_7Z:*:^big\\.txt$:*:*:*:*:*:\n",
    )?;
    let first = text_holding(b"MEMBERBODY", "a small first file", 10);
    let big = text_holding(b"MEMBERBODY", "a big file", 400);
    let last = text_holding(b"INNERBODYTEXT", "a small last file", 10);
    let archive = seven_zip_archive(&Archive::new(
        &[
            Folder::of(Method::Lzma2),
            Folder::of(Method::Lzma2),
            Folder::of(Method::Lzma2),
        ],
        vec![
            Entry::file("a.txt", &first, 0),
            Entry::file("big.txt", &big, 1),
            Entry::file("c.txt", &last, 2),
        ],
    ))?
    .bytes;
    assert!(big.len() > 10_000);

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-file-size", "10000", "--alert-exceeds-max"],
    )?;

    assert_eq!(
        member_hashes(&found)?,
        [sha256(&first), sha256(&last)],
        "{REQUIREMENT}"
    );
    let reported = distinct(archive_object(&found)?);
    assert!(
        !reported.contains(&"Test.Big.UNOFFICIAL".to_owned()),
        "{REQUIREMENT}"
    );
    assert!(
        reported.contains(&MAX_FILE_SIZE.to_owned()),
        "{REQUIREMENT}"
    );

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-files", "2", "--alert-exceeds-max"],
    )?;

    assert_eq!(member_hashes(&found)?, [sha256(&first)], "{REQUIREMENT}");
    assert!(
        found
            .iter()
            .any(|object| distinct(object).contains(&MAX_FILES.to_owned())),
        "{REQUIREMENT}"
    );
    assert!(
        found
            .iter()
            .all(|object| !distinct(object).contains(&"Test.Big.UNOFFICIAL".to_owned())),
        "{REQUIREMENT}: the file-count limit ends entry tests"
    );
    Ok(())
}

const CJK_UNIFIED_IDEOGRAPHS: u32 = 0x4e00;
const CJK_UNIFIED_IDEOGRAPH_COUNT: u32 = 0x5000;

fn a_name_of_random_ideographs(characters: usize, seed: u64) -> String {
    random_bytes(characters.saturating_mul(2), seed)
        .as_chunks::<2>()
        .0
        .iter()
        .filter_map(|pair| {
            let drawn = u32::from(u16::from_le_bytes(*pair)) % CJK_UNIFIED_IDEOGRAPH_COUNT;
            char::from_u32(CJK_UNIFIED_IDEOGRAPHS.saturating_add(drawn))
        })
        .collect()
}

fn a_compressed_header_referring_back_far(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const REPEATED_NAME_CHARACTERS: usize = 32 * 1024;
    const NAME_CHARACTERS_BETWEEN: usize = 768 * 1024;
    let repeated = a_name_of_random_ideographs(REPEATED_NAME_CHARACTERS, 0x9E37_79B9_7F4A_7C15);
    let between = a_name_of_random_ideographs(NAME_CHARACTERS_BETWEEN, 0x2545_F491_4F6C_DD1D);
    let file = text_holding(b"MEMBERBODY", "a file under a far-reaching header", 30);
    for method in [Method::Lzma, Method::Lzma2WithALargeDictionary] {
        let archive = Archive::new(
            &[Folder::of(Method::Lzma2)],
            vec![
                Entry::empty_file(&repeated),
                Entry::empty_file(&between),
                Entry::empty_file(&format!("{repeated}.again")),
                Entry::file("a.txt", &file, 0),
            ],
        )
        .with_an_encoded_header(method);
        let found = objects(directory, image, &seven_zip_archive(&archive)?.bytes, &[])?;
        assert_eq!(
            (
                member_hashes(&found)?,
                limits(archive_object(&found)?).cloned()
            ),
            (vec![sha256(&file)], Some(json!([]))),
            "{requirement}: a compressed header over 1 MiB referring back past its first MiB, {method:?}"
        );
    }
    Ok(())
}

fn files_of_five_and_six_bytes(requirement: &str, directory: &Path, image: &Path) -> Outcome<()> {
    let archive = Archive::new(
        &[Folder::of(Method::Copy)],
        vec![
            Entry::file("five.txt", b"12345", 0),
            Entry::file("six.txt", b"123456", 0),
        ],
    );
    let found = objects(directory, image, &seven_zip_archive(&archive)?.bytes, &[])?;
    assert_eq!(
        member_hashes(&found)?,
        [sha256(b"123456")],
        "{requirement}: a file of five bytes is not an object, one of six is"
    );
    Ok(())
}

fn a_short_compressed_header(requirement: &str, directory: &Path, image: &Path) -> Outcome<()> {
    const DECLARED_BEYOND_THE_HEADER: u64 = 64;
    let file = text_holding(b"MEMBERBODY", "a file under a short header", 30);
    let archive = Archive::new(
        &[Folder::of(Method::Lzma2)],
        vec![Entry::file("a.txt", &file, 0)],
    );
    let scanned = |archive: &Archive| -> Outcome<(Vec<String>, Option<Value>)> {
        let found = objects(directory, image, &seven_zip_archive(archive)?.bytes, &[])?;
        Ok((
            member_hashes(&found)?,
            limits(archive_object(&found)?).cloned(),
        ))
    };
    assert_eq!(
        scanned(&archive.clone().with_an_encoded_header(Method::Lzma2))?,
        (vec![sha256(&file)], Some(json!([]))),
        "{requirement}: a compressed header of its declared size"
    );
    assert_eq!(
        scanned(
            &archive
                .with_an_encoded_header_declaring_more(Method::Lzma2, DECLARED_BEYOND_THE_HEADER)
        )?,
        (vec![sha256(&file)], Some(json!(["damaged-structure"]))),
        "{requirement}: a compressed header ending before its declared size"
    );
    Ok(())
}

fn sizes_of_folders_without_a_size_record(requirement: &str) -> Outcome<()> {
    let (sized_directory, sized) = databases(
        "7z-read-past-damage-sizes",
        "Test.TenBytes:CL_TYPE_7Z:*:^a\\.txt$:*:10:*:*:*:\n\
         Test.TwentyBytes:CL_TYPE_7Z:*:^b\\.txt$:*:20:*:*:*:\n\
         Test.NoBytes:CL_TYPE_7Z:*:^c\\.txt$:*:0:*:*:*:\n",
    )?;
    let ten = b"0123456789".as_slice();
    let twenty = b"abcdefghijklmnopqrst".as_slice();
    let (a, b) = ten.split_at(4);
    let two_folders = Archive::new(
        &[Folder::of(Method::Copy), Folder::of(Method::Copy)],
        vec![
            Entry::file("a.txt", a, 0),
            Entry::file("b.txt", b, 0),
            Entry::file("c.txt", twenty, 1),
        ],
    )
    .without_substream_sizes()
    .without_file_checks();
    let found = objects(
        &sized_directory,
        &sized.image,
        &seven_zip_archive(&two_folders)?.bytes,
        &[],
    )?;
    let layout = "no size record for folders of 10 and 20 bytes holding 2 and 1 files";
    assert_eq!(
        member_hashes(&found)?,
        [sha256(ten)],
        "{requirement}: {layout}"
    );
    let archive = archive_object(&found)?;
    assert_eq!(
        distinct(archive),
        [
            "Test.NoBytes.UNOFFICIAL",
            "Test.TenBytes.UNOFFICIAL",
            "Test.TwentyBytes.UNOFFICIAL"
        ],
        "{requirement}: {layout}"
    );
    assert_eq!(
        limits(archive),
        Some(&json!(["damaged-structure"])),
        "{requirement}: {layout}"
    );
    Ok(())
}

#[test]
fn a_7z_folder_whose_lzma_stream_leaves_its_range_coder_unfinished_after_its_end_marker_fails_to_decode()
-> Outcome<()> {
    const REQUIREMENT: &str = "A 7z Folder Whose LZMA Stream Leaves Its Range Coder Unfinished After Its End Marker Fails To Decode";
    const DECLARED_BEYOND_THE_MARKER: u64 = 5000;
    let (directory, compiled) = databases("7z-lzma-end-marker", "")?;
    let (archive, contents) = three_files(&[Folder::of(Method::LzmaEndingInAMarker)], true);
    let [first, second, third] = &contents;
    let decoded = first.len() + second.len() + third.len();
    let archive = archive.declaring_for_folder(
        0,
        u64::try_from(decoded)?.saturating_add(DECLARED_BEYOND_THE_MARKER),
    );
    let written = seven_zip_archive(&archive)?;
    let found = objects(&directory, &compiled.image, &written.bytes, &[])?;
    assert_eq!(
        member_hashes(&found)?,
        [sha256(first), sha256(second), sha256(third)],
        "{REQUIREMENT}: the range coder ends at zero"
    );
    let last_packed = written
        .packed
        .first()
        .ok_or_else(|| missing("packed folder"))?
        .end
        .checked_sub(1)
        .ok_or_else(|| missing("packed byte"))?;
    let unfinished = with_byte(&written.bytes, last_packed, |byte| *byte ^= 1)?;
    let found = objects(&directory, &compiled.image, &unfinished, &[])?;
    assert_eq!(
        member_hashes(&found)?,
        [sha256(second), sha256(third)],
        "{REQUIREMENT}: the range coder does not end at zero"
    );
    a_marker_far_past_the_first_file(REQUIREMENT, &directory, &compiled.image)
}

fn a_marker_far_past_the_first_file(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const FAR_SECOND_FILE_BYTES: usize = 200 * 1024;
    const DECLARED_BEYOND_THE_MARKER: u64 = 5000;
    let first = text_holding(b"MEMBERBODY", "the file before a far marker", 60);
    let second = random_bytes(FAR_SECOND_FILE_BYTES, 0x3c6e_f372);
    let archive = Archive::new(
        &[Folder::of(Method::LzmaEndingInAMarker)],
        vec![
            Entry::file("a.txt", &first, 0),
            Entry::file("b.bin", &second, 0),
        ],
    )
    .declaring_for_folder(
        0,
        u64::try_from(first.len().saturating_add(second.len()))?
            .saturating_add(DECLARED_BEYOND_THE_MARKER),
    );
    let written = seven_zip_archive(&archive)?;
    let last_packed = written
        .packed
        .first()
        .ok_or_else(|| missing("packed folder"))?
        .end
        .checked_sub(1)
        .ok_or_else(|| missing("packed byte"))?;
    let unfinished = with_byte(&written.bytes, last_packed, |byte| *byte ^= 1)?;
    let found = objects(directory, image, &unfinished, &[])?;
    assert_eq!(
        (member_hashes(&found)?, limits(archive_object(&found)?)),
        (
            vec![sha256(&first), sha256(&second)],
            Some(&json!(["damaged-structure"]))
        ),
        "{requirement}: the marker lies beyond the decoding that completes the first file"
    );
    Ok(())
}

#[test]
fn a_7z_archive_read_past_its_damage_names_damaged_structure() -> Outcome<()> {
    const REQUIREMENT: &str = "A 7z Archive Read Past Its Damage Names Damaged Structure";
    const DECLARED_BEYOND_THE_STREAM: u64 = 64 * 1024;
    let (directory, compiled) = databases("7z-read-past-damage", "")?;
    let first = text_holding(b"MEMBERBODY", "the first file", 30);
    let second = text_holding(b"MEMBERBODY", "the second file", 30);
    let no_sizes = |first: &[u8], second: &[u8]| {
        Archive::new(
            &[Folder::of(Method::Lzma2)],
            vec![
                Entry::file("a.txt", first, 0),
                Entry::file("b.txt", second, 0),
            ],
        )
        .without_substream_sizes()
        .without_file_checks()
    };
    let ending_short = |first: &[u8]| {
        let declared = u64::try_from(first.len())
            .unwrap_or(u64::MAX)
            .saturating_add(DECLARED_BEYOND_THE_STREAM);
        Archive::new(
            &[Folder::of(Method::Lzma2)],
            vec![Entry::file("a.txt", first, 0)],
        )
        .declaring_for_folder(0, declared)
    };

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&no_sizes(&first, &second))?.bytes,
        &[],
    )?;
    let layout = "no size record for a folder of two files";
    assert_eq!(
        member_hashes(&found)?,
        [sha256(&[first.as_slice(), second.as_slice()].concat())],
        "{REQUIREMENT}: {layout}"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["damaged-structure"])),
        "{REQUIREMENT}: {layout}"
    );

    sizes_of_folders_without_a_size_record(REQUIREMENT)?;
    a_short_compressed_header(REQUIREMENT, &directory, &compiled.image)?;

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&ending_short(&first))?.bytes,
        &[],
    )?;
    let layout = "a folder whose stream ends before its declared size";
    assert_eq!(
        member_hashes(&found)?,
        [sha256(&first)],
        "{REQUIREMENT}: {layout}"
    );
    assert_eq!(
        found
            .iter()
            .filter(|object| distinct(object) == [MEMBER])
            .count(),
        1,
        "{REQUIREMENT}: {layout}"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["damaged-structure"])),
        "{REQUIREMENT}: {layout}"
    );

    let plain = b"a file no signature matches".to_vec();
    for (layout, archive) in [
        ("no size record", no_sizes(&plain, &plain)),
        ("a stream ending short", ending_short(&plain)),
    ] {
        let report = native_report(&directory, &compiled.image, &archive)?;
        assert_eq!(
            report.get("verdict"),
            Some(&json!("NotWhollyScanned")),
            "{REQUIREMENT}: {layout}"
        );
    }
    Ok(())
}

#[test]
fn a_7z_folder_declaring_more_than_1_gib_has_none_of_its_files_scanned() -> Outcome<()> {
    const REQUIREMENT: &str = "A 7z Folder Declaring More Than 1 GiB Has None Of Its Files Scanned";
    const TWO_GIBIBYTES: u64 = 2 << 30;
    let (directory, compiled) = databases(
        "7z-over-a-gibibyte",
        "Test.Declared:CL_TYPE_7Z:*:^a\\.txt$:*:*:*:1:*:\n",
    )?;
    let other = text_holding(b"INNERBODYTEXT", "a file of another folder", 30);
    let declared = text_holding(b"MEMBERBODY", "a file of a folder declaring 2 GiB", 30);
    let declaring = Archive::new(
        &[Folder::of(Method::Lzma2), Folder::of(Method::Lzma2)],
        vec![
            Entry::file("c.txt", &other, 0),
            Entry::file("a.txt", &declared, 1),
        ],
    )
    .declaring_for_folder(1, TWO_GIBIBYTES);

    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(&declaring)?.bytes,
        &[],
    )?;

    assert_eq!(member_hashes(&found)?, [sha256(&other)], "{REQUIREMENT}");
    let archive = archive_object(&found)?;
    assert_eq!(
        distinct(archive),
        ["Test.Declared.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        limits(archive),
        Some(&json!(["decoded-folder-size"])),
        "{REQUIREMENT}"
    );

    let (encrypted_directory, encrypted) = databases(
        "7z-encrypted-over-a-gibibyte",
        "Test.Clear:CL_TYPE_7Z:*:^a\\.txt$:*:*:0:*:*:\n\
         Test.Encrypted:CL_TYPE_7Z:*:^a\\.txt$:*:*:1:*:*:\n",
    )?;
    let found = objects(
        &encrypted_directory,
        &encrypted.image,
        &seven_zip_archive(
            &Archive::new(
                &[Folder::of(Method::Aes)],
                vec![Entry::file("a.txt", &declared, 0)],
            )
            .declaring_for_folder(0, TWO_GIBIBYTES),
        )?
        .bytes,
        &[],
    )?;
    assert_eq!(
        distinct(archive_object(&found)?),
        ["Test.Clear.UNOFFICIAL"],
        "{REQUIREMENT}: an encrypted folder"
    );

    let plain = b"a file no signature matches";
    let report = native_report(
        &directory,
        &compiled.image,
        &Archive::new(
            &[Folder::of(Method::Lzma2)],
            vec![Entry::file("b.txt", plain, 0)],
        )
        .declaring_for_folder(0, TWO_GIBIBYTES),
    )?;
    assert_eq!(
        report.get("verdict"),
        Some(&json!("NotWhollyScanned")),
        "{REQUIREMENT}: native mode"
    );
    assert_eq!(
        limits(&report),
        Some(&json!(["LargestDecodedFolder"])),
        "{REQUIREMENT}: native mode"
    );
    twenty_thousand_files_of_a_folder_over_a_gibibyte(REQUIREMENT)
}

fn twenty_thousand_files_of_a_folder_over_a_gibibyte(requirement: &str) -> Outcome<()> {
    const FILES: usize = 20_000;
    const TWO_GIBIBYTES: u64 = 2 << 30;
    let (directory, compiled) = databases(
        "7z-many-files-over-a-gibibyte",
        "Test.LastOfMany:CL_TYPE_7Z:*:^z\\.txt$:*:*:*:19999:*:\n",
    )?;
    let many: Vec<Entry> = (0..FILES)
        .map(|index| {
            let name = if index.saturating_add(1) == FILES {
                "z.txt".to_owned()
            } else {
                format!("{index}.txt")
            };
            Entry::file(&name, format!("file {index}").as_bytes(), 0)
        })
        .collect();
    let found = objects(
        &directory,
        &compiled.image,
        &seven_zip_archive(
            &Archive::new(&[Folder::of(Method::Lzma2)], many)
                .declaring_for_folder(0, TWO_GIBIBYTES),
        )?
        .bytes,
        &["--max-files", "10000"],
    )?;
    let layout = "a folder over 1 GiB holding 20,000 files, with limits.objects at 10,000";
    assert!(members(&found)?.is_empty(), "{requirement}: {layout}");
    let archive = archive_object(&found)?;
    assert_eq!(
        limits(archive),
        Some(&json!(["decoded-folder-size"])),
        "{requirement}: {layout}"
    );
    assert_eq!(
        distinct(archive),
        ["Test.LastOfMany.UNOFFICIAL"],
        "{requirement}: {layout}"
    );
    Ok(())
}

#[test]
fn every_file_of_a_solid_7z_folder_is_scanned_in_work_that_grows_linearly_with_the_folder()
-> Outcome<()> {
    const REQUIREMENT: &str =
        "Every File Of A Solid 7z Folder Is Scanned In Work That Grows Linearly With The Folder";
    const FILES: usize = 1_000;
    const FILE_BYTES: usize = 99 * 1024;
    const MEMBER_LARGER_THAN_HELD: &str = "64KiB";
    const ROOT: u64 = 0;
    let (directory, compiled) = databases("7z-large-solid-folder", "")?;
    let files: Vec<Vec<u8>> = (0..FILES)
        .map(|index| {
            let mut contents = format!("file {index} ").into_bytes();
            contents.resize(FILE_BYTES.saturating_sub(b"MEMBERBODY".len()), b'.');
            contents.extend_from_slice(b"MEMBERBODY");
            contents
        })
        .collect();
    let archive = seven_zip_archive(&Archive::new(
        &[Folder::of(Method::Copy)],
        files
            .iter()
            .enumerate()
            .map(|(index, contents)| Entry::file(&format!("{index}.txt"), contents, 0))
            .collect(),
    ))?
    .bytes;

    let found = objects(&directory, &compiled.image, &archive, &[])?;

    let scanned = members(&found)?;
    assert_eq!(scanned.len(), FILES, "{REQUIREMENT}");
    assert!(
        scanned.iter().all(|file| distinct(file) == [MEMBER]),
        "{REQUIREMENT}"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!([])),
        "{REQUIREMENT}"
    );

    let input = directory.join("input");
    write_file(&input, &archive)?;
    let seen = seen_by_signatures(&compiled.image, &input, MEMBER_LARGER_THAN_HELD)?;

    let held = "memory.produced-bytes at 64 KiB";
    let mut members_matched = BTreeSet::new();
    let mut members_detected = BTreeSet::new();
    for line in &seen {
        let (Some(object), Some(&ROOT)) = (
            line.get("object").and_then(Value::as_u64),
            line.get("parent").and_then(Value::as_u64).as_ref(),
        ) else {
            continue;
        };
        match line.get("sight").and_then(Value::as_str) {
            Some("matched") => {
                members_matched.insert(object);
            }
            Some("alert") if line.get("name") == Some(&json!(MEMBER)) => {
                members_detected.insert(object);
            }
            _ => {}
        }
    }
    assert_eq!(members_matched.len(), FILES, "{REQUIREMENT}: {held}");
    assert_eq!(members_detected, members_matched, "{REQUIREMENT}: {held}");
    let [.., report, _ending] = seen.as_slice() else {
        return Err(missing("report of the scan holding 64 KiB"));
    };
    assert_eq!(limits(report), Some(&json!([])), "{REQUIREMENT}: {held}");
    Ok(())
}

fn x86_files() -> [Vec<u8>; 3] {
    let calls_and_jumps = |body: &[u8], tag: &str| {
        let mut contents = text_holding(body, tag, 20);
        for target in 0u8..64 {
            contents.extend_from_slice(&[0xe8, target, 0x00, 0x00, 0x00, 0x90]);
            contents.extend_from_slice(&[0xe9, target, 0x00, 0x00, 0x00, 0x90]);
        }
        contents.extend_from_slice(&text_holding(b"", tag, 10));
        contents
    };
    [
        calls_and_jumps(b"MEMBERBODY", "the first file"),
        calls_and_jumps(b"INNERBODYTEXT", "the second file"),
        calls_and_jumps(b"MEMBERBODY", "the third file"),
    ]
}

fn in_one_folder(folder: Folder, files: &[Vec<u8>; 3]) -> Archive {
    let [first, second, third] = files;
    Archive::new(
        &[folder],
        vec![
            Entry::file("a.txt", first, 0),
            Entry::file("b.txt", second, 0),
            Entry::file("c.txt", third, 0),
        ],
    )
}

#[test]
fn a_7z_folder_compressed_with_ppmd_or_split_into_four_streams_by_bcj2_has_its_files_scanned()
-> Outcome<()> {
    const REQUIREMENT: &str =
        "A 7z Folder Compressed With PPMd Or Split Into Four Streams By BCJ2 Has Its Files Scanned";
    let (directory, compiled) = databases("7z-ppmd-and-bcj2", "")?;
    let scanned = |archive: &Archive, layout: &str| -> Outcome<()> {
        let written = seven_zip_archive(archive)?;
        let found = objects(&directory, &compiled.image, &written.bytes, &[])?;
        let wanted: Vec<String> = archive
            .entries
            .iter()
            .filter_map(|entry| match &entry.kind {
                Kind::File { contents, .. } => Some(sha256(contents)),
                Kind::EmptyFile | Kind::Directory => None,
            })
            .collect();
        assert_eq!(member_hashes(&found)?, wanted, "{REQUIREMENT}: {layout}");
        let mut found_names: Vec<String> = found.iter().flat_map(detections).collect();
        found_names.sort();
        found_names.dedup();
        assert_eq!(found_names, [INNER, MEMBER], "{REQUIREMENT}: {layout}");
        let archive_found = archive_object(&found)?;
        assert_eq!(
            limits(archive_found),
            Some(&json!([])),
            "{REQUIREMENT}: {layout}"
        );
        Ok(())
    };

    let (ppmd, _) = three_files(&[Folder::of(PPMD)], true);
    scanned(&ppmd, "a solid PPMd folder")?;
    let (separate, _) = three_files(
        &[Folder::of(PPMD), Folder::of(PPMD), Folder::of(PPMD)],
        false,
    );
    scanned(&separate, "a PPMd folder for each file")?;
    let (highest, _) = three_files(&[Folder::of(MODEL_OF_THE_HIGHEST_LEVEL)], true);
    scanned(&highest, "a folder with the model of 7-Zip's highest level")?;
    let (highest_for_each, _) = three_files(
        &[
            Folder::of(MODEL_OF_THE_HIGHEST_LEVEL),
            Folder::of(MODEL_OF_THE_HIGHEST_LEVEL),
            Folder::of(MODEL_OF_THE_HIGHEST_LEVEL),
        ],
        false,
    );
    scanned(
        &highest_for_each,
        "a folder with that model for each file, each held once the one before is let go",
    )?;
    let (encoded, _) = three_files(&[Folder::of(Method::Lzma2)], true);
    scanned(
        &encoded.clone().with_an_encoded_header(PPMD),
        "a header compressed with PPMd",
    )?;
    let over_the_limit = seven_zip_archive(&encoded.with_an_encoded_header(
        Method::PpmdDeclaringMemory {
            declared: MODEL_OVER_THE_DEFAULT_DECODER_LIMIT,
        },
    ))?;
    let found = objects(&directory, &compiled.image, &over_the_limit.bytes, &[])?;
    assert_eq!(
        member_hashes(&found)?,
        Vec::<String>::new(),
        "{REQUIREMENT}: a header whose PPMd model needs more than memory.decoder"
    );
    assert_eq!(
        distinct(archive_object(&found)?),
        Vec::<String>::new(),
        "{REQUIREMENT}: a header whose PPMd model needs more than memory.decoder"
    );
    assert_eq!(
        limits(archive_object(&found)?),
        Some(&json!(["decoder"])),
        "{REQUIREMENT}: a header whose PPMd model needs more than memory.decoder"
    );

    let files = x86_files();
    let streams = split_by_bcj2(&files.concat())?;
    assert!(
        streams.iter().all(|stream| !stream.is_empty()),
        "{REQUIREMENT}: every stream of the split holds bytes"
    );
    for (method, layout) in [
        (Method::Copy, "BCJ2 over stored streams"),
        (Method::Lzma, "BCJ2 over LZMA"),
        (Method::Lzma2, "BCJ2 over LZMA2"),
        (PPMD, "BCJ2 over PPMd"),
    ] {
        scanned(
            &in_one_folder(
                Folder::with_branches(method, Branches::X86InFourStreams),
                &files,
            ),
            layout,
        )?;
    }
    Ok(())
}

const FAR_REPEATED_BYTES: usize = 64 * 1024;
const BETWEEN_THE_REPEATS: usize = 1536 * 1024;

fn random_bytes(count: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..count)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn repeated_far_back() -> Vec<u8> {
    let repeated = random_bytes(FAR_REPEATED_BYTES, 0x9E37_79B9_7F4A_7C15);
    let mut contents = repeated.clone();
    contents.extend(random_bytes(BETWEEN_THE_REPEATS, 0x2545_F491_4F6C_DD1D));
    contents.extend_from_slice(&repeated);
    contents.extend_from_slice(b"MEMBERBODY");
    contents
}

#[test]
fn a_7z_folder_compressed_with_lzma_or_lzma2_is_decoded_whole_however_far_back_its_matches_refer()
-> Outcome<()> {
    const REQUIREMENT: &str = "A 7z Folder Compressed With LZMA Or LZMA2 Is Decoded Whole However Far Back Its Matches Refer";
    let (directory, compiled) = databases("seven-zip-far-back", "")?;
    let contents = repeated_far_back();
    for folder in [
        Folder::of(Method::Lzma),
        Folder::with_branches(Method::Lzma, Branches::X86),
        Folder::with_branches(Method::Lzma, Branches::Arm),
        Folder::of(Method::Lzma2WithALargeDictionary),
        Folder::with_branches(Method::Lzma2WithALargeDictionary, Branches::X86),
        Folder::with_branches(Method::Lzma2WithALargeDictionary, Branches::Arm),
    ] {
        let archive = Archive::new(&[folder], vec![Entry::file("far", &contents, 0)]);
        let input = directory.join("far-back.7z");
        write_file(&input, &seven_zip_archive(&archive)?.bytes)?;
        for settings in [
            &["--memory.decoder=1MiB"][..],
            &["--memory.decoder=1MiB", "--memory.produced-bytes=0B"],
        ] {
            let seen = seen_by_signatures_with(&compiled.image, &input, settings)?;
            let matched: Vec<(&Value, &Value)> = seen
                .iter()
                .filter(|line| line["depth"] == 1 && line["sight"] == "matched")
                .map(|line| (&line["length"], &line["reads"][0]["sha256"]))
                .collect();
            assert_eq!(
                matched.first().copied(),
                Some((&json!(contents.len()), &json!(sha256(&contents)))),
                "{REQUIREMENT}: {folder:?} {settings:?}"
            );
            let [.., report, ending] = seen.as_slice() else {
                return Err(missing("report of the scan"));
            };
            assert_eq!(
                (&report["limits"], &ending["ending"]),
                (&json!([]), &json!("complete")),
                "{REQUIREMENT}: {folder:?} {settings:?}"
            );
        }
    }
    a_tail_referring_back_far(REQUIREMENT, &compiled.image, &directory.join("far-tail.7z"))
}

fn a_tail_referring_back_far(requirement: &str, image: &Path, input: &Path) -> Outcome<()> {
    let file = text_holding(b"MEMBERBODY", "a file before a far-reaching tail", 10);
    for folder in [
        Folder::of(Method::Lzma),
        Folder::with_branches(Method::Lzma2WithALargeDictionary, Branches::X86),
    ] {
        let archive = Archive::new(&[folder], vec![Entry::file("first", &file, 0)])
            .with_unlisted_bytes_after(0, &repeated_far_back());
        write_file(input, &seven_zip_archive(&archive)?.bytes)?;
        for (settings, limits, ending) in [
            (
                &["--memory.decoder=1MiB"][..],
                json!(["LargestDecoderHistory"]),
                "limit-reached",
            ),
            (&[][..], json!([]), "complete"),
        ] {
            let seen = seen_by_signatures_with(image, input, settings)?;
            let matched: Vec<Option<&Value>> = seen
                .iter()
                .filter(|line| line["depth"] == 1 && line["sight"] == "matched")
                .map(|line| line.pointer("/reads/0/sha256"))
                .collect();
            assert_eq!(
                matched.first().copied().flatten(),
                Some(&json!(sha256(&file))),
                "{requirement}: a tail referring back far {folder:?} {settings:?}"
            );
            let [.., report, last] = seen.as_slice() else {
                return Err(missing("report of the scan"));
            };
            assert_eq!(
                (&report["limits"], &last["ending"]),
                (&limits, &json!(ending)),
                "{requirement}: a tail referring back far {folder:?} {settings:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_7z_file_is_scanned_before_its_folder_is_decoded_far_past_it() -> Outcome<()> {
    const REQUIREMENT: &str = "A 7z File Is Scanned Before Its Folder Is Decoded Far Past It";
    let (directory, compiled) = databases("seven-zip-scanned-before-decoded-past", "")?;
    a_later_file_spending_the_scan_time(REQUIREMENT, &directory, &compiled.image)?;
    a_failure_found_only_past_what_is_decoded_ahead(REQUIREMENT, &directory, &compiled.image)?;
    a_bcj2_conversion_failing_early_before_a_stream_too_large_to_decode(
        REQUIREMENT,
        &directory,
        &compiled.image,
    )?;
    a_large_bcj2_folder_whose_call_stream_fails(REQUIREMENT, &directory, &compiled.image)?;
    a_later_file_referring_back_into_an_earlier_one(REQUIREMENT, &directory, &compiled.image)
}

fn a_large_bcj2_folder_whose_call_stream_fails(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const CALLS: usize = 2;
    const FILLER_LINES: usize = 2000;
    let starting = text_holding(b"", "the file that starts the decoding", 3);
    let handed_on = text_holding(b"MEMBERBODY", "the file handed on before the failure", 3);
    let converted = with_branches(b"", "the file whose calls cannot be read");
    let filler = text_holding(b"", "the file across the first 64 KiB", FILLER_LINES);
    let settled = text_holding(b"MEMBERBODY", "the file after the first 64 KiB", 3);
    let archive = Archive::new(
        &[Folder::with_branches(
            Method::Lzma2,
            Branches::X86InFourStreams,
        )],
        vec![
            Entry::file("a.txt", &starting, 0),
            Entry::file("b.txt", &handed_on, 0),
            Entry::file("c.bin", &converted, 0),
            Entry::file("d.txt", &filler, 0),
            Entry::file("e.txt", &settled, 0),
        ],
    )
    .without_file_checks();
    let after_the_first_64_kib = [&starting, &handed_on, &converted, &filler]
        .iter()
        .map(|file| file.len())
        .sum::<usize>();
    assert!(
        after_the_first_64_kib > 64 * 1024,
        "{requirement}: the last file lies after the first 64 KiB"
    );
    let written = seven_zip_archive(&archive)?;
    let at = written
        .streams
        .first()
        .and_then(|streams| streams.get(CALLS))
        .ok_or_else(|| missing("call stream of the folder"))?
        .start;
    let broken = with_byte(&written.bytes, at, |byte| *byte = INVALID_LZMA2_CONTROL)?;
    let found = objects(directory, image, &broken, &[])?;
    let scanned = member_hashes(&found)?;
    assert!(
        scanned.contains(&sha256(&handed_on))
            && scanned.contains(&sha256(&vec![0; settled.len()]))
            && limits(archive_object(&found)?) == Some(&json!(["damaged-structure"])),
        "{requirement}: a BCJ2 folder over 64 KiB whose call stream fails keeps the converted \
         bytes of its first 64 KiB and holds zeros after them: {scanned:?}"
    );
    Ok(())
}

fn a_bcj2_conversion_failing_early_before_a_stream_too_large_to_decode(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const LATER_FILE_BYTES: usize = 32 * 1024 * 1024;
    const RANGE_CODER_START_BYTES: usize = 5;
    let starting = text_holding(b"", "the file that starts the decoding", 3);
    let detected = [
        &b"MEMBERBODY\n"[..],
        &text_holding(b"", "the file before the failure", 30),
    ]
    .concat();
    let converted = with_branches(b"", "the file the conversion fails in");
    let later = vec![0u8; LATER_FILE_BYTES];
    for damage in [
        RangeCodedDamage::Cut {
            kept: RANGE_CODER_START_BYTES,
        },
        RangeCodedDamage::Cut {
            kept: RANGE_CODER_START_BYTES - 1,
        },
        RangeCodedDamage::Cut { kept: 0 },
        RangeCodedDamage::DeclaredPastTheArchive,
    ] {
        let archive = Archive::new(
            &[Folder::with_branches(
                Method::Copy,
                Branches::X86InFourStreamsWithADamagedRangeCodedStream(damage),
            )],
            vec![
                Entry::file("a.txt", &starting, 0),
                Entry::file("b.txt", &detected, 0),
                Entry::file("c.bin", &converted, 0),
                Entry::file("d.bin", &later, 0),
            ],
        )
        .without_file_checks();
        let input = directory.join("bcj2-failing-early.7z");
        write_file(&input, &seven_zip_archive(&archive)?.bytes)?;
        let seen = seen_by_signatures_with(image, &input, &["--limits.scan-work=1ms"])?;
        let [.., report, _ending] = seen.as_slice() else {
            return Err(missing("report of the scan"));
        };
        assert!(
            report["reported"]
                .as_array()
                .is_some_and(|reported| reported.contains(&json!(MEMBER)))
                && report["limits"]
                    .as_array()
                    .is_some_and(|limits| limits.contains(&json!("ScanTime"))),
            "{requirement}: a file before a BCJ2 conversion failing in the first 64 KiB is \
             scanned, and its detection reported, before a stream too large to decode spends \
             the scan time, {damage:?}: {report}"
        );
    }
    Ok(())
}

fn a_later_file_spending_the_scan_time(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const LATER_FILE_BYTES: usize = 32 * 1024 * 1024;
    let first = text_holding(b"MEMBERBODY", "the file scanned first", 3);
    let later = vec![0u8; LATER_FILE_BYTES];
    for folder in [
        Folder::of(Method::Copy),
        Folder::with_branches(Method::Copy, Branches::X86InFourStreams),
    ] {
        let archive = Archive::new(
            &[folder],
            vec![
                Entry::file("a.txt", &first, 0),
                Entry::file("b.bin", &later, 0),
            ],
        );
        let input = directory.join("scanned-before-decoded-past.7z");
        write_file(&input, &seven_zip_archive(&archive)?.bytes)?;
        let seen = seen_by_signatures_with(image, &input, &["--limits.scan-work=1ms"])?;
        let [.., report, _ending] = seen.as_slice() else {
            return Err(missing("report of the scan"));
        };
        assert!(
            report["reported"]
                .as_array()
                .is_some_and(|reported| reported.contains(&json!(MEMBER)))
                && report["limits"]
                    .as_array()
                    .is_some_and(|limits| limits.contains(&json!("ScanTime"))),
            "{requirement}: a file is scanned, and its detection reported, before the later file \
             spends the scan time, {folder:?}: {report}"
        );
    }
    Ok(())
}

fn a_failure_found_only_past_what_is_decoded_ahead(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    const LATER_FILE_BYTES: usize = 256 * 1024;
    const DECODED_AHEAD: usize = 64 * 1024;
    let first = text_holding(b"MEMBERBODY", "the file decoded before the damage", 3);
    let later = random_bytes(LATER_FILE_BYTES, 0x51de);
    let cut_after = |decoded_of_the_later: usize| {
        Archive::new(
            &[Folder::of(Method::Lzma2Stored {
                cut_after: Some(first.len().saturating_add(decoded_of_the_later)),
            })],
            vec![
                Entry::file("a.txt", &first, 0),
                Entry::file("b.bin", &later, 0),
            ],
        )
    };
    for (decoded_of_the_later, first_scanned) in [
        (DECODED_AHEAD / 4, false),
        (DECODED_AHEAD.saturating_mul(2), true),
    ] {
        let found = objects(
            directory,
            image,
            &seven_zip_archive(&cut_after(decoded_of_the_later))?.bytes,
            &[],
        )?;
        let scanned = member_hashes(&found)?;
        assert_eq!(
            (
                scanned.contains(&sha256(&first)),
                limits(archive_object(&found)?)
            ),
            (first_scanned, Some(&json!(["damaged-structure"]))),
            "{requirement}: damage {decoded_of_the_later} bytes into the later file"
        );
    }
    Ok(())
}

fn a_later_file_referring_back_into_an_earlier_one(
    requirement: &str,
    directory: &Path,
    image: &Path,
) -> Outcome<()> {
    let contents = repeated_far_back();
    let (earlier, later) = contents.split_at(FAR_REPEATED_BYTES);
    let input = directory.join("referring-back-across-files.7z");
    for folder in [
        Folder::of(Method::Lzma2WithALargeDictionary),
        Folder::with_branches(Method::Lzma, Branches::X86),
        Folder::with_branches(Method::Lzma2WithALargeDictionary, Branches::Arm),
    ] {
        let archive = Archive::new(
            &[folder],
            vec![
                Entry::file("earlier", earlier, 0),
                Entry::file("later", later, 0),
            ],
        );
        write_file(&input, &seven_zip_archive(&archive)?.bytes)?;
        for settings in [
            &["--memory.decoder=1MiB"][..],
            &["--memory.decoder=1MiB", "--memory.produced-bytes=0B"],
        ] {
            let seen = seen_by_signatures_with(image, &input, settings)?;
            let mut matched: Vec<Option<&Value>> = seen
                .iter()
                .filter(|line| line["depth"] == 1 && line["sight"] == "matched")
                .map(|line| line.pointer("/reads/0/sha256"))
                .collect();
            matched.dedup();
            assert_eq!(
                matched,
                [Some(&json!(sha256(earlier))), Some(&json!(sha256(later)))],
                "{requirement}: {folder:?} {settings:?}"
            );
            let [.., report, ending] = seen.as_slice() else {
                return Err(missing("report of the scan"));
            };
            assert_eq!(
                (&report["limits"], &ending["ending"]),
                (&json!([]), &json!("complete")),
                "{requirement}: {folder:?} {settings:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_7z_folder_whose_lzma_tables_do_not_fit_memory_decoder_is_not_scanned_naming_decoder()
-> Outcome<()> {
    const REQUIREMENT: &str =
        "A 7z Folder Whose LZMA Tables Do Not Fit memory.decoder Is Not Scanned, Naming decoder";
    const LITERAL_TABLES_OF_THE_DEFAULT_LITERAL_BITS: u64 = 0x300 * 8 * 2;
    let (directory, compiled) = databases("seven-zip-lzma-tables", "")?;
    let file = text_holding(b"MEMBERBODY", "a file in an LZMA folder", 10);
    let archive = Archive::new(
        &[Folder::of(Method::Lzma)],
        vec![Entry::file("only", &file, 0)],
    );
    let input = directory.join("lzma-tables.7z");
    write_file(&input, &seven_zip_archive(&archive)?.bytes)?;
    let below_the_tables = format!(
        "--memory.decoder={}B",
        LITERAL_TABLES_OF_THE_DEFAULT_LITERAL_BITS - 1
    );
    for (settings, limits, ending, scanned) in [
        (
            vec![below_the_tables.as_str()],
            json!(["LargestDecoderHistory"]),
            "limit-reached",
            false,
        ),
        (vec!["--memory.decoder=1MiB"], json!([]), "complete", true),
    ] {
        let seen = seen_by_signatures_with(&compiled.image, &input, &settings)?;
        let matched_the_file = seen.iter().any(|line| {
            line["depth"] == 1
                && line["sight"] == "matched"
                && line.pointer("/reads/0/sha256") == Some(&json!(sha256(&file)))
        });
        assert_eq!(
            matched_the_file, scanned,
            "{REQUIREMENT}: {settings:?}: whether the folder's file was scanned"
        );
        let [.., report, last] = seen.as_slice() else {
            return Err(missing("report of the scan"));
        };
        assert_eq!(
            (&report["limits"], &last["ending"]),
            (&limits, &json!(ending)),
            "{REQUIREMENT}: {settings:?}"
        );
    }
    Ok(())
}

#[test]
fn a_7z_archive_holds_its_parsed_header_within_memory_decoder_while_its_files_are_scanned()
-> Outcome<()> {
    const REQUIREMENT: &str =
        "A 7z Archive Holds Its Parsed Header Within memory.decoder While Its Files Are Scanned";
    const EMPTY_FILES: usize = 4_000;
    const BESIDE_THE_READ_HEADER: u64 = 128 * 1024;
    let (directory, compiled) = databases("seven-zip-parsed-header", "")?;
    let file = text_holding(b"MEMBERBODY", "a file listed among many", 10);
    let mut entries = vec![Entry::file("only", &file, 0)];
    entries.extend((0..EMPTY_FILES).map(|index| Entry::empty_file(&format!("e{index:04}"))));
    let archive = Archive::new(&[Folder::of(Method::Copy)], entries);
    let bytes = seven_zip_archive(&archive)?.bytes;
    assert!(
        u64::try_from(bytes.len())? < BESIDE_THE_READ_HEADER,
        "{REQUIREMENT}: the header read fits the setting on its own"
    );
    let input = directory.join("parsed-header.7z");
    write_file(&input, &bytes)?;
    let beside_the_read_header = format!("--memory.decoder={BESIDE_THE_READ_HEADER}B");
    for (settings, limits, ending, scanned) in [
        (
            vec![beside_the_read_header.as_str()],
            json!(["LargestDecoderHistory"]),
            "limit-reached",
            false,
        ),
        (vec!["--memory.decoder=1MiB"], json!([]), "complete", true),
    ] {
        let seen = seen_by_signatures_with(&compiled.image, &input, &settings)?;
        let matched_the_file = seen.iter().any(|line| {
            line["depth"] == 1
                && line["sight"] == "matched"
                && line.pointer("/reads/0/sha256") == Some(&json!(sha256(&file)))
        });
        assert_eq!(
            matched_the_file, scanned,
            "{REQUIREMENT}: {settings:?}: whether the archive's file was scanned"
        );
        let [.., report, last] = seen.as_slice() else {
            return Err(missing("report of the scan"));
        };
        assert_eq!(
            (&report["limits"], &last["ending"]),
            (&limits, &json!(ending)),
            "{REQUIREMENT}: {settings:?}"
        );
    }
    Ok(())
}

fn verdict_and_what_was_named(image: &Path, input: &Path) -> Outcome<(Value, Vec<String>)> {
    let output = Command::new(&release_binaries()?.debar)
        .env_clear()
        .args(["scan", "--output.format=json-lines", "--image"])
        .arg(image)
        .arg(input)
        .output()?;
    let record: Value = serde_json::from_slice(&output.stdout)?;
    let mut named = Vec::new();
    for finding in record
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| missing("findings"))?
    {
        let text = |field: &str| finding.get(field).and_then(Value::as_str);
        named.push(match (text("limit"), text("what"), text("cause")) {
            (Some(limit), _, _) => limit.to_owned(),
            (None, Some(what), Some(cause)) => format!("{what} {cause}"),
            _ => return Err(missing("name in a finding")),
        });
    }
    Ok((
        record
            .get("verdict")
            .cloned()
            .ok_or_else(|| missing("verdict"))?,
        named,
    ))
}

fn with_a_record_before_the_header(archive: &Archive, record: &[u8]) -> Outcome<Vec<u8>> {
    const START_HEADER_BYTES: usize = 32;
    let written = seven_zip_archive(archive)?;
    let (before, header) = written
        .bytes
        .split_at_checked(written.header.start)
        .ok_or_else(|| missing("header"))?;
    let packed = [before.get(START_HEADER_BYTES..).unwrap_or_default(), record].concat();
    let start = start_header(u64::try_from(packed.len())?, header);
    Ok([start.as_slice(), &packed, header].concat())
}

fn archives_holding_bytes_no_file_was_read_from() -> Outcome<Vec<(String, Vec<u8>, String)>> {
    const BYTES_IN_USE: &str = "bytes-in-use not-accounted-for";
    const NOT_HANDED_ON: &str = "content-found-and-not-handed-on not-accounted-for";
    let left = text_holding(b"no signature", "bytes no file holds", 20);
    let mut archives = Vec::new();
    for method in [Method::Copy, Method::Lzma, Method::Lzma2, PPMD] {
        let whole = || plain_archive_of(Folder::of(method));
        for (layout, archive, named) in [
            (
                "the last file of a solid folder not listed",
                whole().with_unlisted_bytes_after(1, &left),
                NOT_HANDED_ON,
            ),
            (
                "a folder whose file is not listed",
                whole().with_unlisted_bytes_after(2, &left),
                NOT_HANDED_ON,
            ),
            (
                "bytes before the packed data",
                whole().with_bytes_before_the_packed_data(&left),
                BYTES_IN_USE,
            ),
            (
                "a stream an encoded header calls its own",
                whole().with_an_encoded_header_beside(
                    Method::Lzma,
                    BesideThePackedHeader::AnotherStream(left.clone()),
                ),
                NOT_HANDED_ON,
            ),
        ] {
            archives.push((
                format!("{method:?}, {layout}"),
                seven_zip_archive(&archive)?.bytes,
                named.to_owned(),
            ));
        }
        if matches!(method, Method::Lzma | Method::Lzma2) {
            let archive = whole().with_bytes_after_the_packed_data_of(0, &left);
            archives.push((
                format!("{method:?}, bytes after what a folder decodes"),
                seven_zip_archive(&archive)?.bytes,
                BYTES_IN_USE.to_owned(),
            ));
        }
        let mut without_a_header = start_header(0, b"");
        without_a_header.extend_from_slice(&left);
        archives.push((
            format!("{method:?}, no header"),
            without_a_header,
            "damaged-structure".to_owned(),
        ));
    }
    for (layout, archive) in [
        archives_whose_four_streams_hold_more()?,
        folders_of_nothing_holding_more()?,
        headers_holding_content_beside_their_lists()?,
    ]
    .concat()
    {
        archives.push((layout, archive, NOT_HANDED_ON.to_owned()));
    }
    archives.push((
        "no header where the start header says more, found in text".to_owned(),
        [text_holding(b"words", "a text", 9), start_header(9, b"")].concat(),
        "damaged-structure".to_owned(),
    ));
    Ok(archives)
}

fn archives_whose_four_streams_hold_more() -> Outcome<Vec<(String, Vec<u8>)>> {
    let mut archives = Vec::new();
    for more in [
        MoreInFourStreams::Calls(b"left in the calls"),
        MoreInFourStreams::Jumps(b"left in the jumps"),
    ] {
        let folder =
            Folder::with_branches(Method::Lzma, Branches::X86InFourStreamsHoldingMore(more));
        let listed = Archive::new(&[folder], vec![Entry::file("empty", b"", 0)]);
        let not_listed = Archive::new(&[folder], vec![Entry::empty_file("empty")]);
        let header = plain_archive_of(Folder::of(Method::Lzma)).with_an_encoded_header_in(folder);
        for (layout, archive) in [
            ("a folder of an empty file", listed),
            ("a folder of no file", not_listed),
            ("a packed header", header),
        ] {
            archives.push((
                format!("{layout}, {more:?}"),
                seven_zip_archive(&archive)?.bytes,
            ));
        }
    }
    Ok(archives)
}

const EMPTY_INPUT_ENCRYPTED: (&str, &[u8], &[u8], u8) = (
    "encrypted LZMA2",
    &[2, 0x24, 6, 0xf1, 7, 1, 1, 0x13, 0x21, 0x21, 1, 16, 1, 0],
    &[1, 0],
    16,
);
const EMPTY_INPUT_IN_BZIP2: (&str, &[u8], &[u8], u8) = ("BZip2", &[1, 3, 4, 2, 2], &[0], 14);
const EMPTY_INPUT_IN_DEFLATE: (&str, &[u8], &[u8], u8) = ("Deflate", &[1, 3, 4, 1, 8], &[0], 5);

fn folders_of_nothing(
    (_, folder, unpack_sizes, _): (&str, &[u8], &[u8], u8),
    packed: u8,
    folders: u8,
) -> Outcome<Vec<u8>> {
    let each = |bytes: &[u8]| bytes.repeat(usize::from(folders));
    let data = each(&(b'A'..=b'Z').take(usize::from(packed)).collect::<Vec<_>>());
    let header = [
        &[1, 4, 6, 0, folders, 9][..],
        &each(&[packed]),
        &[0, 7, 0x0b, folders, 0],
        &each(folder),
        &[0x0c],
        &each(unpack_sizes),
        &[0, 8, 0x0d],
        &each(&[0]),
        &[0, 0, 5, 1, 0x0e, 1, 0x80, 0x0f, 1, 0x80, 0x11, 5, 0],
        b"e\0\0\0",
        &[0, 0],
    ]
    .concat();
    Ok([
        start_header(u64::try_from(data.len())?, &header),
        data,
        header,
    ]
    .concat())
}

fn folders_of_nothing_holding_more() -> Outcome<Vec<(String, Vec<u8>)>> {
    let mut archives = Vec::new();
    for empty in [
        EMPTY_INPUT_ENCRYPTED,
        EMPTY_INPUT_IN_BZIP2,
        EMPTY_INPUT_IN_DEFLATE,
    ] {
        let (method, .., takes) = empty;
        archives.push((
            format!("{method}, a byte more than empty input takes"),
            folders_of_nothing(empty, takes.saturating_add(1), 1)?,
        ));
    }
    Ok(archives)
}

fn folders_of_empty_input() -> Outcome<Vec<(String, Vec<u8>)>> {
    let mut archives = Vec::new();
    for empty in [
        EMPTY_INPUT_ENCRYPTED,
        EMPTY_INPUT_IN_BZIP2,
        EMPTY_INPUT_IN_DEFLATE,
    ] {
        let (method, .., takes) = empty;
        for folders in [1, 3] {
            archives.push((
                format!("{method}, empty input in {folders} folders"),
                folders_of_nothing(empty, takes, folders)?,
            ));
        }
    }
    Ok(archives)
}

fn header_holding(listed: &[u8], after_the_header: &[u8]) -> Outcome<Vec<u8>> {
    let mut archive = plain_archive_of(Folder::of(Method::Lzma));
    archive.folders.truncate(2);
    let written = seven_zip_archive(&archive)?;
    let (before, header) = written
        .bytes
        .split_at_checked(written.header.start)
        .ok_or_else(|| missing("header"))?;
    let (lists, ends) = header
        .split_last_chunk::<2>()
        .ok_or_else(|| missing("ends of the lists"))?;
    let header = [lists, listed, ends, after_the_header].concat();
    let packed = before.get(32..).unwrap_or_default();
    let start = start_header(u64::try_from(packed.len())?, &header);
    Ok([&start, packed, &header].concat())
}

fn headers_holding_content_beside_their_lists() -> Outcome<Vec<(String, Vec<u8>)>> {
    [
        (
            "a property the format does not define",
            &b"\x1e\x04kept"[..],
            &b""[..],
        ),
        ("a comment", b"\x16\x04kept", b""),
        ("padding that holds words", b"\x19\x04kept", b""),
        (
            "the attributes twice",
            &[[0x15, 18, 1].as_slice(), &[0; 17], &[0x15, 18, 1], &[0; 17]].concat(),
            b"",
        ),
        ("bytes after the header's end", b"", b"kept"),
    ]
    .into_iter()
    .map(|(layout, listed, after)| Ok((layout.to_owned(), header_holding(listed, after)?)))
    .collect()
}

fn plain_archive_of(folder: Folder) -> Archive {
    Archive::new(
        &[folder, folder, folder],
        vec![
            Entry::file("a.txt", &text_holding(b"words", "the first file", 30), 0),
            Entry::file("b.txt", &text_holding(b"words", "the second file", 9), 0),
            Entry::directory("d"),
            Entry::file("c.bin", &with_branches(b"words", "the third file"), 1),
        ],
    )
    .counting_streams_for_folder(2, 0)
}

#[test]
fn a_7z_archive_holding_bytes_no_file_was_read_from_is_incomplete_naming_them() -> Outcome<()> {
    const REQUIREMENT: &str =
        "A 7z Archive Holding Bytes No File Was Read From Is Incomplete, Naming Them";
    let (directory, compiled) = databases("7z-bytes-no-file-was-read-from", "")?;
    let input = directory.join("input");
    for (layout, archive, named) in archives_holding_bytes_no_file_was_read_from()? {
        write_file(&input, &archive)?;
        assert_eq!(
            verdict_and_what_was_named(&compiled.image, &input)?,
            (json!("incomplete"), vec![named]),
            "{REQUIREMENT}: {layout}"
        );
        let found = objects(&directory, &compiled.image, &archive, &[])?;
        assert_eq!(
            limits(archive_object(&found)?),
            Some(&json!([])),
            "{REQUIREMENT}: {layout}, in the comparison report"
        );
    }

    let intact = [
        Folder::of(Method::Copy),
        Folder::of(Method::Lzma),
        Folder::of(Method::LzmaEndingInAMarker),
        Folder::of(Method::Lzma2),
        Folder::of(PPMD),
        Folder::with_branches(Method::Lzma, Branches::X86),
        Folder::with_branches(Method::Lzma2, Branches::Arm),
        Folder::with_branches(Method::Copy, Branches::X86InFourStreams),
        Folder::with_branches(Method::Lzma, Branches::X86InFourStreams),
        Folder::with_branches(Method::LzmaEndingInAMarker, Branches::X86InFourStreams),
    ];
    let mut whole = Vec::new();
    let empty = Archive::new(
        &[Folder::of(Method::LzmaEndingInAMarker)],
        vec![Entry::empty_file("empty")],
    );
    whole.push((
        "a folder that holds an end marker alone".to_owned(),
        seven_zip_archive(&empty)?.bytes,
    ));
    for folder in intact {
        let mut archive = plain_archive_of(folder);
        archive.folders.truncate(2);
        for archive in [
            archive.clone().with_an_encoded_header(Method::Lzma),
            archive,
        ] {
            whole.push((
                format!("{folder:?}, header {:?}", archive.header_folder),
                seven_zip_archive(&archive)?.bytes,
            ));
            whole.push((
                format!("{folder:?}, RomVault's record"),
                with_a_record_before_the_header(&archive, ROMVAULT_RECORD)?,
            ));
            whole.push((
                format!("{folder:?}, padding"),
                with_a_record_before_the_header(&archive, &[0; 300])?,
            ));
        }
    }
    whole.extend(folders_of_empty_input()?);
    whole.push((
        "padding in the header and after it".to_owned(),
        header_holding(&[0x19, 3, 0, 0, 0], &[0; 5])?,
    ));
    let nothing_at_all = start_header(0, b"");
    let text = text_holding(b"words", "a text", 9);
    whole.push((
        "nothing at all, found in text".to_owned(),
        [text.as_slice(), &nothing_at_all, &text].concat(),
    ));
    whole.push(("nothing at all".to_owned(), nothing_at_all));
    let mut only_a_signature = start_header(20, &[0; 9]);
    if let Some(check) = only_a_signature.get_mut(8..12) {
        check.fill(0x5a);
    }
    whole.push((
        "a signature in text whose start header and header fail their checks".to_owned(),
        [text.as_slice(), &only_a_signature, &text].concat(),
    ));
    for (layout, archive) in whole {
        write_file(&input, &archive)?;
        assert_eq!(
            verdict_and_what_was_named(&compiled.image, &input)?,
            (json!("clean"), Vec::new()),
            "{REQUIREMENT}: {layout}"
        );
    }
    Ok(())
}
