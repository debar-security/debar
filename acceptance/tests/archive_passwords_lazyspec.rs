#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use acceptance::bzip2_files::bzip2_file;
use acceptance::coded_streams::{ImplodeShape, deflate64_fixed, imploded};
use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::zip_encryption::{
    BehindItsData, CheckBytes, Locked, MODIFIED_AT, TellsOtherwise, listed_within_a_stored_member,
    locked_archive, told_of_by_many_records, wherever_its_record_stands,
};
use acceptance::{
    ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    release_binaries, scratch_directory, write_file,
};

const PASSWORD: &[u8] = b"open-sesame-4711";
const MARK: &[u8] = b"MEMBERBODY";
const FOUND: &str = "Test.Member.UNOFFICIAL";
const SIGNATURES: &str = "Test.Member:0:*:4d454d424552424f4459\n";
const NAMED: &str = "encrypted-archive-member";
const ENCRYPTED_ARCHIVES_OFF: &str = "ARCHIVE:0x3fbfffff\n";

struct Folder {
    directory: ScratchDirectory,
}

impl Folder {
    fn of(test: &str) -> Self {
        Self {
            directory: scratch_directory(test).unwrap(),
        }
    }

    fn holding(&self, case: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let databases = self.directory.join(case);
        std::fs::create_dir(&databases).unwrap();
        for (name, contents) in files {
            write_file(&databases.join(name), contents).unwrap();
        }
        databases
    }

    fn image(&self, case: &str, passwords: &[u8]) -> PathBuf {
        let databases = self.holding(
            case,
            &[("own.ndb", SIGNATURES.as_bytes()), ("own.pwdb", passwords)],
        );
        compile(&databases, &self.directory, &format!("{case}-image"))
            .unwrap()
            .image
    }

    fn scanned(&self, image: &Path, file: &[u8]) -> NativeScan {
        native_scan(&self.directory, image, file, &[]).unwrap()
    }

    fn compared(&self, image: &Path, file: &[u8], options: &[&str]) -> Vec<String> {
        let input = self.directory.join("compared");
        write_file(&input, file).unwrap();
        comparison_report_objects(image, options, &input, &self.directory)
            .unwrap()
            .iter()
            .flat_map(detections)
            .collect()
    }
}

fn in_clear(passwords: &[&[u8]]) -> Vec<u8> {
    passwords
        .iter()
        .flat_map(|password| [b"Own;Engine:81-255;0;".as_slice(), password, b"\n"].concat())
        .collect()
}

fn text() -> Vec<u8> {
    [&b"the contents of a locked member ".repeat(4)[..], MARK].concat()
}

fn locked() -> Locked {
    Locked::deflated("held.txt", &text(), PASSWORD)
}

const fn other_check([check, packed, real]: [u32; 3]) -> [u32; 3] {
    [check ^ 0xff00, packed, real]
}

const fn other_length([check, packed, real]: [u32; 3]) -> [u32; 3] {
    [check, packed, real + 1]
}

fn assert_opened(scan: &NativeScan, of: &str) {
    assert_eq!(scan.signatures_found(), [FOUND], "{of}");
    assert_eq!(scan.named, Vec::<String>::new(), "{of}");
}

fn assert_opened_and_named(scan: &NativeScan, of: &str) {
    assert_eq!(scan.signatures_found(), [FOUND], "{of}: {scan:?}");
    assert!(scan.named.contains(&NAMED.to_owned()), "{of}: {scan:?}");
}

fn assert_left(scan: &NativeScan, of: &str) {
    assert_eq!(scan.verdict, "incomplete", "{of}: {scan:?}");
    assert!(scan.named.contains(&NAMED.to_owned()), "{of}: {scan:?}");
}

fn assert_what_entry_signatures_read_stays(folder: &Folder, of: &str) {

    let databases = folder.holding(
        "entries",
        &[
            ("own.pwdb", &in_clear(&[PASSWORD])),
            (
                "own.cdb",
                b"Test.Entry:CL_TYPE_ZIP:*:^held\\.txt$:*:*:1:1:*:\n",
            ),
        ],
    );
    let image = compile(&databases, &folder.directory, "entries-image")
        .unwrap()
        .image;
    let scan = folder.scanned(&image, &locked_archive(&[locked()]));
    assert_eq!(
        scan.signatures_found(),
        ["Test.Entry.UNOFFICIAL"],
        "{of}: entry facts"
    );
}

#[test]
fn an_encrypted_zip_member_a_listed_password_opens_is_scanned_as_its_contents() {
    const REQUIREMENT: &str =
        "An Encrypted ZIP Member A Listed Password Opens Is Scanned As Its Contents";
    let folder = Folder::of("passwords-open");
    let image = folder.image("listed", &in_clear(&[b"another", PASSWORD, b"a third"]));
    let text = text();
    let shape = ImplodeShape {
        large_window: false,
        literal_code: false,
    };
    let by = |method, packed| Locked::packed_by(method, packed, "held.txt", &text, PASSWORD);
    let inner = zip_archive(&[Member::deflated("inner.txt", &text)]);
    let members = [
        ("stored", Locked::stored("held.txt", &text, PASSWORD)),
        ("deflate", locked()),
        ("deflate64", by(9, deflate64_fixed(&text))),
        ("bzip2", by(12, bzip2_file(&text))),
        ("imploded", by(6, imploded(&text, shape))),
        ("an archive", Locked::stored("in.zip", &inner, PASSWORD)),
        (
            "sizes behind",
            locked().whose(|member| member.sizes_follow = true),
        ),
        (
            "a later version",
            locked().whose(|member| {
                member.version = 45;
                member.check_bytes = CheckBytes::TheLastAlone;
            }),
        ),
    ];
    for (case, member) in members {
        let archive = locked_archive(&[member]);
        assert_opened(
            &folder.scanned(&image, &archive),
            &format!("{REQUIREMENT}: {case}"),
        );
        assert_eq!(
            folder.compared(&image, &archive, &["--every-match"]),
            [FOUND],
            "{REQUIREMENT}: {case}, compared"
        );
    }

    let alone = locked_archive(&[locked().whose(|member| member.sizes_follow = true)]);
    let behind_other_bytes = [&[0x90; 600][..], &alone].concat();
    assert_opened_and_named(
        &folder.scanned(&image, &behind_other_bytes),
        &format!("{REQUIREMENT}: its sizes told by the directory alone"),
    );
    let holding = zip_archive(&[Member::stored("in.zip", &alone)]);
    assert_opened_and_named(
        &folder.scanned(&image, &holding),
        &format!("{REQUIREMENT}: in an archive inside another"),
    );
    for empty in [
        Locked::stored("empty.txt", b"", PASSWORD),
        Locked::deflated("empty.txt", b"", PASSWORD),
    ] {
        assert_opened(
            &folder.scanned(&image, &locked_archive(&[empty, locked()])),
            &format!("{REQUIREMENT}: beside one that holds nothing"),
        );
    }

    let any_bytes = b"\x00;\xff\n#";
    let hexadecimal = format!("Own;Engine:81-255;1;{}\n", lowercase_hex(any_bytes));
    let image = folder.image("hexadecimal", hexadecimal.as_bytes());
    let archive = locked_archive(&[Locked::deflated("held.txt", &text, any_bytes)]);
    assert_opened(
        &folder.scanned(&image, &archive),
        &format!("{REQUIREMENT}: hexadecimal"),
    );
    assert_what_entry_signatures_read_stays(&folder, REQUIREMENT);
}

#[test]
fn a_password_list_takes_nothing_from_what_is_reported_without_it() {
    const REQUIREMENT: &str = "A Password List Takes Nothing From What Is Reported Without It";
    const BESIDE: &str = "Test.Beside.UNOFFICIAL";
    const ENCRYPTED_BYTES: &str = "Test.Encrypted.UNOFFICIAL";
    let folder = Folder::of("passwords-added");
    let member = stored();
    let archive = locked_archive(std::slice::from_ref(&member));
    let data_at = 30 + member.name.len();
    let signatures = format!(
        "{SIGNATURES}Test.Beside:0:*:{}\nTest.Encrypted:0:*:{}\n",
        lowercase_hex(b"STANDSBESIDE"),
        lowercase_hex(&archive[data_at..data_at + 40]),
    );
    let compiled = |case: &str, passwords: Option<&[u8]>| {
        let mut files = vec![("own.ndb", signatures.as_bytes())];
        files.extend(passwords.map(|passwords| ("own.pwdb", passwords)));
        let databases = folder.holding(case, &files);
        compile(&databases, &folder.directory, &format!("{case}-image"))
            .unwrap()
            .image
    };
    let without = compiled("without", None);
    let with = compiled("with", Some(&in_clear(&[PASSWORD])));

    let beside = Member::deflated("beside.txt", b"what STANDSBESIDE it");
    let many: Vec<Member> = (0..1_500)
        .map(|number| Member::deflated(&format!("{number}.zip"), &archive))
        .chain([beside.clone()])
        .collect();
    let many = zip_archive(&many);
    let outer = zip_archive(&[Member::deflated("in.zip", &archive), beside.clone()]);
    let objects_in = |image: &Path, file: &[u8]| {
        let input = folder.directory.join("compared");
        write_file(&input, file).unwrap();
        comparison_report_objects(image, &["--every-match"], &input, &folder.directory).unwrap()
    };
    for (case, file, reported) in [
        ("alone", &archive, vec![ENCRYPTED_BYTES]),
        ("beside another", &outer, vec![BESIDE, ENCRYPTED_BYTES]),
        ("many of them", &many, vec![BESIDE, ENCRYPTED_BYTES]),
    ] {
        for setting in [
            "--limits.scan-work=300s",
            "--memory.produced-bytes=64KiB",
            "--spill.space=1MiB",
        ] {
            let of = format!("{REQUIREMENT}: {case}, {setting}");
            let scanned = |image: &Path| {
                native_scan(&folder.directory, image, file, &[setting]).unwrap()
            };
            let (before, after) = (scanned(&without), scanned(&with));
            assert_eq!(before.signatures_found(), reported, "{of}: {before:?}");
            assert!(before.named.contains(&NAMED.to_owned()), "{of}: {before:?}");
            assert_eq!(
                after.detections.get(..before.detections.len()),
                Some(before.detections.as_slice()),
                "{of}"
            );
            assert!(after.detections.contains(&FOUND.to_owned()), "{of}");
        }
        let (before, after) = (objects_in(&without, file), objects_in(&with, file));
        assert_eq!(
            after.get(..before.len()),
            Some(before.as_slice()),
            "{REQUIREMENT}: {case}, compared"
        );
        assert!(after.len() > before.len(), "{REQUIREMENT}: {case}, compared");
    }

    let in_clear_alone = zip_archive(&[beside]);
    for setting in ["--limits.scan-work=300s", "--memory.produced-bytes=64KiB"] {
        let [before, after] = [&without, &with].map(|image| {
            native_scan(&folder.directory, image, &in_clear_alone, &[setting]).unwrap()
        });
        assert_eq!(before, after, "{REQUIREMENT}: no encrypted member");
        assert_eq!(before.signatures_found(), [BESIDE], "{REQUIREMENT}");
    }
}

#[test]
fn an_encrypted_zip_member_no_listed_password_opens_is_named() {
    const REQUIREMENT: &str = "An Encrypted ZIP Member No Listed Password Opens Is Named";
    let folder = Folder::of("passwords-fail");
    let image = folder.image("listed", &in_clear(&[b"another", b"a third"]));
    let archive = locked_archive(&[locked()]);
    let scan = folder.scanned(&image, &archive);
    assert_left(&scan, REQUIREMENT);
    assert_eq!(
        scan.signatures_found(),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );

    let image = folder.image("right", &in_clear(&[PASSWORD]));
    let wrong_check = locked().whose(|member| member.stated_check ^= 0xff);
    let scan = folder.scanned(&image, &locked_archive(&[wrong_check]));
    assert_eq!(scan.signatures_found(), [FOUND], "{REQUIREMENT}: {scan:?}");
    assert!(
        scan.named.contains(&NAMED.to_owned()),
        "{REQUIREMENT}: a wrong CRC-32: {scan:?}"
    );

    let aes = locked().whose(|member| member.method = 99);
    assert_left(
        &folder.scanned(&image, &locked_archive(&[aes])),
        &format!("{REQUIREMENT}: AES"),
    );
}

type Case = (&'static str, Locked);

type Change = fn(&mut TellsOtherwise, [u32; 3]);

fn telling(member: Locked, change: Change) -> Locked {
    let told = member.told();
    member.whose(|member| change(&mut member.tells_otherwise, told))
}

fn streamed() -> Locked {
    locked().whose(|member| member.sizes_follow = true)
}

fn stored() -> Locked {
    Locked::stored("held.txt", &text(), PASSWORD)
}

fn told_of_alike_wherever_they_are_told_of() -> Vec<Case> {
    vec![
        (
            "no mark behind its data",
            telling(streamed(), |tells, told| {
                tells.behind_its_data = Some(BehindItsData::WithoutItsMark(told));
            }),
        ),
        (
            "told in its header and behind its data",
            telling(streamed(), |tells, told| tells.in_its_header = Some(told)),
        ),
        (
            "the time it was modified in place of the CRC-32 in its header",
            telling(streamed(), |tells, [_, _, real]| {
                tells.in_its_header = Some([u32::from(MODIFIED_AT) << 16, 0, real]);
            }),
        ),
        (
            "stored, its sizes behind it",
            stored().whose(|member| member.sizes_follow = true),
        ),
    ]
}

fn told_another_check_somewhere() -> Vec<Case> {
    vec![
        (
            "the CRC-32 in its header",
            telling(locked(), |tells, [_, packed, real]| {
                tells.in_its_header = Some([7, packed, real]);
            }),
        ),
        (
            "the CRC-32 in the directory",
            telling(locked(), |tells, told| {
                tells.in_the_directory = Some(other_check(told));
            }),
        ),
        (
            "the CRC-32 in the directory, stored",
            telling(stored(), |tells, told| {
                tells.in_the_directory = Some(other_check(told));
            }),
        ),
        (
            "the CRC-32 in the directory of one whose sizes follow it",
            telling(streamed(), |tells, told| {
                tells.in_the_directory = Some(other_check(told));
            }),
        ),
        (
            "the CRC-32 in the header of one whose sizes follow it",
            telling(streamed(), |tells, told| {
                tells.in_its_header = Some(other_check(told));
            }),
        ),
        (
            "the CRC-32 behind its data",
            telling(streamed(), |tells, told| {
                tells.behind_its_data = Some(BehindItsData::WithItsMark(other_check(told)));
            }),
        ),
        (
            "the CRC-32 behind its data without a mark",
            telling(streamed(), |tells, told| {
                tells.behind_its_data = Some(BehindItsData::WithoutItsMark(other_check(told)));
            }),
        ),
    ]
}

fn told_otherwise_somewhere() -> Vec<Case> {
    vec![
        (
            "sizes of eight bytes behind its data",
            telling(streamed(), |tells, told| {
                tells.behind_its_data = Some(BehindItsData::InEightBytes(told));
            }),
        ),
        (
            "nothing behind its data",
            telling(streamed(), |tells, _| {
                tells.behind_its_data = Some(BehindItsData::Nothing);
            }),
        ),
        (
            "the length in the directory",
            telling(locked(), |tells, told| {
                tells.in_the_directory = Some(other_length(told));
            }),
        ),
        (
            "the length in its header",
            telling(locked(), |tells, told| {
                tells.in_its_header = Some(other_length(told));
            }),
        ),
        (
            "the length behind its data",
            telling(streamed(), |tells, told| {
                tells.behind_its_data = Some(BehindItsData::WithItsMark(other_length(told)));
            }),
        ),
        (
            "the length in the directory, and the time in its header",
            telling(streamed(), |tells, told| {
                tells.in_the_directory = Some(other_length(told));
                tells.modified_in_its_header_at = Some(0);
            }),
        ),
        (
            "the method in the directory",
            telling(locked(), |tells, _| tells.method_in_the_directory = Some(0)),
        ),
        (
            "another encryption in its header",
            telling(locked(), |tells, _| tells.flags_turned_in_its_header = 0x40),
        ),
        (
            "another encryption in the directory",
            telling(locked(), |tells, _| {
                tells.flags_turned_in_the_directory = 0x40;
            }),
        ),
        (
            "another encryption in the directory of one whose sizes follow it",
            telling(streamed(), |tells, _| {
                tells.flags_turned_in_the_directory = 0x40;
            }),
        ),
        (
            "encrypted fields in the directory",
            telling(locked(), |tells, _| {
                tells.flags_turned_in_the_directory = 0x2000;
            }),
        ),
        (
            "encrypted fields in the directory of one whose sizes follow it",
            telling(streamed(), |tells, _| {
                tells.flags_turned_in_the_directory = 0x2000;
            }),
        ),
    ]
}

fn marked_in_its_name() -> Locked {
    locked().whose(|member| member.name = "PK\x05\x06.txt".to_owned())
}

#[test]
fn the_name_falls_away_only_for_an_archive_in_the_plain_form_whose_every_encrypted_member_was_opened()
 {
    const REQUIREMENT: &str = "The Name Falls Away Only For An Archive In The Plain Form Whose Every Encrypted Member Was Opened";
    let folder = Folder::of("passwords-plain");
    let image = folder.image("listed", &in_clear(&[PASSWORD]));
    for (case, member) in told_of_alike_wherever_they_are_told_of() {
        let archive = locked_archive(&[member, stored()]);
        assert_opened(
            &folder.scanned(&image, &archive),
            &format!("{REQUIREMENT}: {case}"),
        );
        for (added, file) in [
            ("a byte ahead", [&b"\x90"[..], &archive].concat()),
            ("a byte behind", [&archive, &b"\x90"[..]].concat()),
        ] {
            assert_opened_and_named(
                &folder.scanned(&image, &file),
                &format!("{REQUIREMENT}: {case}, {added}"),
            );
        }
    }

    let sound = locked_archive(&[locked()]);
    let not_opened = Locked::stored("other.txt", b"other words", b"not listed");
    for (case, file) in [
        ("a second archive", [&sound[..], &sound].concat()),
        ("a mark in a name", locked_archive(&[marked_in_its_name()])),
        ("one not opened", locked_archive(&[locked(), not_opened])),
    ] {
        assert_opened_and_named(
            &folder.scanned(&image, &file),
            &format!("{REQUIREMENT}: {case}"),
        );
    }

    for (case, member) in told_another_check_somewhere()
        .into_iter()
        .chain(told_otherwise_somewhere())
    {
        let archive = locked_archive(std::slice::from_ref(&member));
        let within = listed_within_a_stored_member(&member).unwrap();
        for (where_it_lies, file) in [
            ("alone", archive.clone()),
            ("within a stored member", within),
            ("behind other bytes", [&[0x90; 600][..], &archive].concat()),
        ] {
            assert_opened_and_named(
                &folder.scanned(&image, &file),
                &format!("{REQUIREMENT}: {case}, {where_it_lies}"),
            );
        }
        for (where_it_stands, file) in wherever_its_record_stands(&member).unwrap() {
            assert_opened_and_named(
                &folder.scanned(&image, &file),
                &format!("{REQUIREMENT}: {case}, its record {where_it_stands}"),
            );
        }
    }
}

#[test]
fn a_password_that_passes_the_headers_check_by_chance_hides_no_other_in_native_mode() {
    const REQUIREMENT: &str =
        "A Password That Passes The Header's Check By Chance Hides No Other In Native Mode";
    let folder = Folder::of("passwords-by-chance");
    let later = |member: &mut Locked| member.version = 45;
    for (case, member, checked) in [
        ("two bytes", locked(), 2),
        ("one byte", locked().whose(later), 1),
        (
            "one byte, stored",
            Locked::stored("held.txt", &text(), PASSWORD).whose(later),
            1,
        ),
    ] {
        let chance = member
            .first_password_to_pass_its_check_by_chance(checked)
            .unwrap();
        let image = folder.image(case, &in_clear(&[PASSWORD, chance.as_bytes()]));
        let archive = locked_archive(&[member]);
        assert_opened(
            &folder.scanned(&image, &archive),
            &format!("{REQUIREMENT}: {case}"),
        );
        assert_eq!(
            folder.compared(&image, &archive, &["--every-match"]),
            Vec::<String>::new(),
            "{REQUIREMENT}: {case}, compared"
        );
        let unproved = ["--every-match", "--unproved-extra-content"];
        assert_eq!(
            folder.compared(&image, &archive, &unproved),
            [FOUND],
            "{REQUIREMENT}: {case}, compared with extra content"
        );
    }
}

#[test]
fn trying_passwords_is_scan_work_and_what_was_not_tried_is_named() {
    const REQUIREMENT: &str = "Trying Passwords Is Scan Work, And What Was Not Tried Is Named";
    let folder = Folder::of("passwords-work");
    let mut passwords = in_clear(&[PASSWORD]);
    for number in 0..20_000 {
        passwords.extend_from_slice(format!("Own;Engine:81-255;0;other{number}\n").as_bytes());
    }
    let image = folder.image("listed", &passwords);
    let unopened = Locked::deflated("held.txt", &text(), b"not listed");
    let archive = locked_archive(&vec![unopened; 40]);
    for (setting, named) in [
        ("--limits.scan-work=20ms", "scan-work"),
        ("--limits.scan-work=300s", NAMED),
    ] {
        let scan = native_scan(&folder.directory, &image, &archive, &[setting]).unwrap();
        assert_eq!(scan.verdict, "incomplete", "{REQUIREMENT}: {scan:?}");
        assert!(
            scan.named.contains(&named.to_owned()),
            "{REQUIREMENT}: {setting}: {scan:?}"
        );
    }

    let told_of = Locked::stored("held.txt", &[b'a'; 4_000], PASSWORD);
    let behind = Member::deflated("behind.txt", &text());
    let archive = told_of_by_many_records(&told_of, 2_000, &behind).unwrap();
    let setting = "--limits.scan-work=30s";
    let scan = native_scan(&folder.directory, &image, &archive, &[setting]).unwrap();
    let of = format!("{REQUIREMENT}: many records: {scan:?}");
    assert_opened_and_named(&scan, &of);
    for limit in ["scan-work", "extra-content-work"] {
        assert!(!scan.named.contains(&limit.to_owned()), "{of}");
    }
}

#[test]
fn a_listed_password_is_never_shown() {
    const REQUIREMENT: &str = "A Listed Password Is Never Shown";
    let folder = Folder::of("passwords-secret");
    let hidden = |said: &[u8], of: &str| {
        for form in [
            PASSWORD.to_vec(),
            lowercase_hex(PASSWORD).into_bytes(),
            lowercase_hex(PASSWORD).to_uppercase().into_bytes(),
            format!("{PASSWORD:?}").into_bytes(),
        ] {
            assert!(
                !said.windows(form.len()).any(|window| window == form),
                "{REQUIREMENT}: {of}"
            );
        }
    };
    let compiled = |case: &str, passwords: &[u8]| {
        let databases = folder.holding(
            case,
            &[("own.ndb", SIGNATURES.as_bytes()), ("own.pwdb", passwords)],
        );
        let image = folder.directory.join(format!("{case}.image"));
        let account = folder.directory.join(format!("{case}.json"));
        let output = Command::new(&release_binaries().unwrap().compiler)
            .env("RUST_LOG", "trace")
            .arg("--databases")
            .arg(&databases)
            .arg("--image")
            .arg(&image)
            .arg("--account")
            .arg(&account)
            .output()
            .unwrap();
        hidden(&output.stdout, case);
        hidden(&output.stderr, case);
        (image, account, output)
    };

    let hexadecimal = format!("Own;Engine:81-255;1;{}\n", lowercase_hex(PASSWORD));
    for (case, line) in [
        ("clear", in_clear(&[PASSWORD])),
        ("hexadecimal", hexadecimal.into_bytes()),
    ] {
        let (image, account, output) = compiled(case, &line);
        assert!(output.status.success(), "{REQUIREMENT}: {output:?}");
        hidden(&std::fs::read(account).unwrap(), "the account");
        hidden(&std::fs::read(&image).unwrap(), "the image");
        let wrong = locked().whose(|member| member.stated_check ^= 0xff);
        let input = folder.directory.join("locked.zip");
        write_file(&input, &locked_archive(&[locked(), wrong])).unwrap();
        let report = folder.directory.join(format!("{case}.jsonl"));
        for tool in ["scan", "comparison-report"] {
            let mut command = Command::new(&release_binaries().unwrap().debar);
            command
                .env("RUST_LOG", "trace")
                .args([tool, "--image"])
                .arg(&image);
            if tool == "comparison-report" {
                command.arg("--every-match").arg(&input).arg(&report);
            } else {
                command.arg(&input);
            }
            let output = command.output().unwrap();
            hidden(&output.stdout, tool);
            hidden(&output.stderr, tool);
        }
        let report = std::fs::read(&report).unwrap();
        assert!(!report.is_empty(), "{REQUIREMENT}: the report was written");
        hidden(&report, "the comparison report");
    }

    let password = String::from_utf8(PASSWORD.to_vec()).unwrap();
    for (case, line) in [
        (
            "storage",
            format!("# a comment\nOwn;Engine:81-255;x;{password}\n"),
        ),
        (
            "odd",
            format!("# a comment\nOwn;Engine:81-255;1;{password}\n"),
        ),
        (
            "attributes",
            format!("# a comment\nOwn;Engine:{password};0;{password}\n"),
        ),
        ("fields", format!("# a comment\n{password};{password}\n")),
    ] {
        let (_, _, output) = compiled(case, line.as_bytes());
        assert!(!output.status.success(), "{REQUIREMENT}: {case}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(
            said.contains("own.pwdb") && said.contains("line 2"),
            "{REQUIREMENT}: {case}: {said}"
        );
    }
}

#[test]
fn a_switch_line_against_encrypted_archives_leaves_their_members_unopened_and_named() {
    const REQUIREMENT: &str =
        "A Switch Line Against Encrypted Archives Leaves Their Members Unopened And Named";
    let folder = Folder::of("passwords-switch");
    let databases = folder.holding(
        "off",
        &[
            ("own.ndb", SIGNATURES.as_bytes()),
            ("own.pwdb", &in_clear(&[PASSWORD])),
            ("own.cfg", ENCRYPTED_ARCHIVES_OFF.as_bytes()),
        ],
    );
    let image = compile(&databases, &folder.directory, "off-image")
        .unwrap()
        .image;
    let archive = locked_archive(&[locked()]);
    let scan = folder.scanned(&image, &archive);
    assert_left(&scan, REQUIREMENT);
    assert_eq!(
        scan.signatures_found(),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    let databases = folder.holding(
        "without",
        &[
            ("own.ndb", SIGNATURES.as_bytes()),
            ("own.cfg", ENCRYPTED_ARCHIVES_OFF.as_bytes()),
        ],
    );
    let without = compile(&databases, &folder.directory, "without-image")
        .unwrap()
        .image;
    assert_eq!(scan, folder.scanned(&without, &archive), "{REQUIREMENT}");
}

#[test]
fn a_folder_holding_only_passwords_holds_no_signature() {
    const REQUIREMENT: &str = "A Folder Holding Only Passwords Holds No Signature";
    let folder = Folder::of("passwords-alone");
    let databases = folder.holding("alone", &[("own.pwdb", &in_clear(&[PASSWORD]))]);
    let refused = compile(&databases, &folder.directory, "alone-image")
        .err()
        .unwrap()
        .0;
    assert!(
        refused.contains("holds no signature"),
        "{REQUIREMENT}: {refused}"
    );
}
