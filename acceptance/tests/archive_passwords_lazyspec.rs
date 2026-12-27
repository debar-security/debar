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

fn assert_left(scan: &NativeScan, of: &str) {
    assert_eq!(scan.verdict, "incomplete", "{of}: {scan:?}");
    assert!(scan.named.contains(&NAMED.to_owned()), "{of}: {scan:?}");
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
    assert_opened(
        &folder.scanned(&image, &behind_other_bytes),
        &format!("{REQUIREMENT}: its sizes told by the directory alone"),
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
        "{REQUIREMENT}: entry facts"
    );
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
            "sizes of eight bytes behind its data",
            telling(streamed(), |tells, told| {
                tells.behind_its_data = Some(BehindItsData::InEightBytes(told));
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

#[test]
fn a_member_stays_named_where_any_statement_of_it_is_not_borne_out() {
    const REQUIREMENT: &str = "A Member Stays Named Where Any Statement Of It Is Not Borne Out";
    let folder = Folder::of("passwords-statements");
    let image = folder.image("listed", &in_clear(&[PASSWORD]));
    for (case, member) in told_of_alike_wherever_they_are_told_of() {
        let archive = locked_archive(&[member]);
        let behind_other_bytes = [&[0x90; 600][..], &archive].concat();
        for file in [archive, behind_other_bytes] {
            assert_opened(
                &folder.scanned(&image, &file),
                &format!("{REQUIREMENT}: {case}"),
            );
        }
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
            let scan = folder.scanned(&image, &file);
            let of = format!("{REQUIREMENT}: {case}, {where_it_lies}: {scan:?}");
            assert_eq!(scan.signatures_found(), [FOUND], "{of}");
            assert!(scan.named.contains(&NAMED.to_owned()), "{of}");
        }
    }
}

#[test]
fn every_record_of_the_directory_that_tells_of_a_member_is_compared() {
    const REQUIREMENT: &str =
        "Every Record Of The Directory That Tells Of A Member Is Compared, Wherever It Stands";
    let folder = Folder::of("passwords-records");
    let image = folder.image("listed", &in_clear(&[PASSWORD]));
    let told_otherwise: [(&str, Change); 4] = [
        ("another CRC-32", |tells, told| {
            tells.in_the_directory = Some(other_check(told));
        }),
        ("another length", |tells, told| {
            tells.in_the_directory = Some(other_length(told));
        }),
        ("another method", |tells, _| {
            tells.method_in_the_directory = Some(12);
        }),
        ("another encryption", |tells, _| {
            tells.flags_turned_in_the_directory = 0x0040;
        }),
    ];
    for member in [locked(), stored()] {
        for (where_it_stands, file) in wherever_its_record_stands(&member).unwrap() {
            let scan = folder.scanned(&image, &file);
            let of = format!("{REQUIREMENT}: {where_it_stands}: {scan:?}");
            assert_eq!(scan.signatures_found(), [FOUND], "{of}");
            assert!(!scan.named.contains(&NAMED.to_owned()), "{of}");
        }
        for (told, change) in told_otherwise {
            let member = telling(member.clone(), change);
            for (where_it_stands, file) in wherever_its_record_stands(&member).unwrap() {
                let scan = folder.scanned(&image, &file);
                let of = format!("{REQUIREMENT}: {told}, {where_it_stands}: {scan:?}");
                assert_eq!(scan.signatures_found(), [FOUND], "{of}");
                assert!(scan.named.contains(&NAMED.to_owned()), "{of}");
            }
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
    assert_eq!(scan.signatures_found(), [FOUND], "{of}");
    assert!(scan.named.contains(&NAMED.to_owned()), "{of}");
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
    let scan = folder.scanned(&image, &locked_archive(&[locked()]));
    assert_left(&scan, REQUIREMENT);
    assert_eq!(
        scan.signatures_found(),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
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
