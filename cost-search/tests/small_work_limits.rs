#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;

use acceptance::tar_archive::{Entry, tar_archive};
use acceptance::xml_document::base64_lines;
use acceptance::zip_archive::{Member, zip_archive};
use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{FoundBy, Image, ImageBuilder};
use debar_platform::filesystem::{read_file, regular_files_under};
use debar_scan::{
    ExtraContentLimits, FinishedObject, Limit, Limits, Matching, ObjectObserver, ScanReport,
    ScanSettings, ScanTime, scan,
};

const STEPS_OF_A_SEED: u64 = 24;
const UNITS_BETWEEN_VALUES_FOR_A_MAIL: usize = 59;
const FORMATS_WHOSE_SEEDS_HOLD_NO_EXTRA_CONTENT: [&str; 10] = [
    "bzip2",
    "cabinet",
    "cpio",
    "gzip",
    "ooxml",
    "plain_text",
    "rar",
    "rtf",
    "tar",
    "xz",
];
const SHARES_OF_THE_SCANS_WORK_KEPT_APART: u64 = 16;
const BYTES_OF_A_TAR_RECORD: usize = 10_240;
const BLANKS_BETWEEN_TWO_ARCHIVES: usize = 1 << 20;
const BYTES_BEHIND_A_PROGRAM: usize = 1 << 20;
const UNITS_TO_HAND_EXTRA_CONTENT_ON: u64 = 200;
const FORMATS_WHOSE_BYTES_BEHIND_THEM_ARE_READ_AS_AN_INSTALLERS: [&str; 3] =
    ["embedded", "executable", "packed_executable"];
const FORMATS_CLEAN_WITH_WORDS_BEHIND_THEM: [&str; 18] = [
    "7z",
    "bzip2",
    "cpio",
    "gzip",
    "html",
    "mach_o_universal",
    "ooxml",
    "others",
    "own_signatures",
    "pdf",
    "pictures",
    "plain_text",
    "rar",
    "rtf",
    "script",
    "xml_documents",
    "xz",
    "zip",
];
const WORDS: &[u8] = b"\nplain words behind the end\n";
const WORDS_PAST_THE_FIRST_BYTES: usize = 300;
const HEADERS: &str =
    "From: a@example.org\nTo: b@example.org\nSubject: a file\nMIME-Version: 1.0\n";
const SEVERAL_PARTS: &str = "Content-Type: multipart/mixed; boundary=\"part\"\n\n";
const A_TEXT: &str = "--part\nContent-Type: text/plain\n\nhello\n\n";
const THE_END: &str = "--part--\n";

fn files_in(name: &str) -> Vec<(String, Vec<u8>)> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    regular_files_under(&directory)
        .unwrap()
        .into_iter()
        .map(|path| {
            let within = path.strip_prefix(&directory).unwrap();
            (
                within.to_str().unwrap().to_owned(),
                read_file(&path).unwrap(),
            )
        })
        .collect()
}

fn seeds() -> Vec<(String, Vec<u8>)> {
    files_in("seeds")
        .into_iter()
        .filter(|(path, _)| path.contains('/'))
        .collect()
}

fn format_of(seed: &str) -> String {
    let (format, _) = seed.split_once('/').unwrap();
    format.to_owned()
}

fn image() -> Vec<u8> {
    let files = files_in("one-signature-of-each-kind");
    let databases: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    compile(&databases, &mut builder).unwrap();
    builder.finish().unwrap()
}

#[derive(Default, PartialEq, Eq)]
struct Objects {
    required: Vec<String>,
    extra: Vec<String>,
    kept_for_the_next_scan: Vec<String>,
}

impl ObjectObserver for Objects {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let described = format!(
            "{:?} of {} bytes at level {}",
            object.kind,
            object.bytes.length(),
            object.depth
        );
        if object.cacheable {
            self.kept_for_the_next_scan.push(described.clone());
        }
        match object.found_by {
            FoundBy::TheReference => self.required.push(described),
            FoundBy::DebarAlone => self.extra.push(described),
        }
    }
}

struct Scanned {
    report: ScanReport,
    objects: Objects,
}

impl Scanned {
    fn within(image: &Image<'_>, file: &[u8], limits: &Limits) -> Self {
        let mut objects = Objects::default();
        let report = scan(
            image,
            &file,
            &ScanSettings {
                matching: Matching::EveryMatch,
                limits: *limits,
                ..ScanSettings::default()
            },
            &mut objects,
        );
        Self { report, objects }
    }

    fn required_work(&self) -> u64 {
        self.report
            .work_spent
            .saturating_sub(self.report.work_spent_on_extra_content)
    }

    fn names(&self, limit: Limit) -> bool {
        self.report.limits.iter().any(|event| event.limit == limit)
    }

    fn names_the_work_of_extra_content(&self) -> bool {
        self.names(Limit::AddedScanTime)
    }

    fn limits_named(&self) -> BTreeSet<String> {
        self.report
            .limits
            .iter()
            .map(|event| format!("{:?} of {:?} content", event.limit, event.omitted))
            .collect()
    }

    fn keeps_the_file_for_the_next_scan(&self) -> bool {
        self.objects
            .kept_for_the_next_scan
            .iter()
            .any(|object| object.ends_with("at level 0"))
    }

    fn holds_all_that_is_in(&self, whole: &Self) -> bool {
        self.objects.required == whole.objects.required
            && self.objects.extra == whole.objects.extra
            && self.report.reported == whole.report.reported
            && self.limits_named() == whole.limits_named()
            && self.report.not_scanned.len() == whole.report.not_scanned.len()
    }
}

fn holding_no_produced_bytes() -> Limits {
    Limits {
        most_produced_bytes_held: Some(0),
        ..Limits::default()
    }
}

fn holding_produced_bytes() -> [Limits; 2] {
    [Limits::default(), holding_no_produced_bytes()]
}

fn with_extra_content_work(limits: &Limits, work: u64) -> Limits {
    Limits {
        extra_content: ExtraContentLimits {
            longest_added_scan: ScanTime::of_work(work),
            ..limits.extra_content
        },
        ..*limits
    }
}

fn steps_up_to(whole: u64) -> impl Iterator<Item = u64> {
    (0..STEPS_OF_A_SEED).map(move |step| whole.saturating_mul(step) / STEPS_OF_A_SEED)
}

fn leaves_no_extra_content_out_in_silence(
    image: &Image<'_>,
    name: &str,
    file: &[u8],
    limits: &Limits,
    values_up_to: impl Fn(u64) -> Box<dyn Iterator<Item = u64>>,
) {
    let whole = Scanned::within(image, file, limits);
    for work in values_up_to(whole.report.work_spent_on_extra_content) {
        let scanned = Scanned::within(image, file, &with_extra_content_work(limits, work));
        assert!(
            scanned.names_the_work_of_extra_content() || scanned.holds_all_that_is_in(&whole),
            "{name} at {work}: {:?}",
            scanned.report.limits
        );
        assert_eq!(
            scanned.objects.required, whole.objects.required,
            "{name} at {work}"
        );
        assert!(
            scanned.holds_all_that_is_in(&whole) || !scanned.keeps_the_file_for_the_next_scan(),
            "{name} at {work}: {:?}",
            scanned.objects.kept_for_the_next_scan
        );
    }
}

fn uuencoded(bytes: &[u8]) -> String {
    let digit = |value: u32| match value & 63 {
        0 => '`',
        value => char::from_u32(value.saturating_add(32)).unwrap(),
    };
    let lines: Vec<String> = bytes
        .chunks(45)
        .map(|line| {
            let digits: String = line
                .chunks(3)
                .flat_map(|group| {
                    let value = (0..3).fold(0, |value, at| {
                        (value << 8) | group.get(at).copied().map_or(0, u32::from)
                    });
                    [18, 12, 6, 0].map(|places| digit(value >> places))
                })
                .collect();
            format!("{}{digits}\n", digit(u32::try_from(line.len()).unwrap()))
        })
        .collect();
    format!("begin 644 inside.zip\n{}`\nend\n", lines.concat())
}

fn seed(path: &str) -> Vec<u8> {
    let found = seeds().into_iter().find(|(name, _)| name == path);
    found.map(|(_, bytes)| bytes).unwrap()
}

fn documents_with_content_behind_their_end() -> Vec<(&'static str, Vec<u8>)> {
    let behind_a_document =
        |stretches: &[&[u8]]| [b"{\\rtf1\\ansi hello}", stretches.concat().as_slice()].concat();
    let blanks = vec![b' '; BLANKS_BETWEEN_TWO_ARCHIVES];
    let archive = seed("zip/info_zip_stored.zip");
    let program = seed("executable/pe32_signed.exe");
    let much = vec![0x90; BYTES_BEHIND_A_PROGRAM];
    vec![
        (
            "two archives with blanks between them",
            behind_a_document(&[&archive, &blanks, &archive]),
        ),
        (
            "a program with much behind it",
            behind_a_document(&[&program, &much]),
        ),
    ]
}

fn padded_tar_archive_of(file: &[u8]) -> Vec<u8> {
    let mut archive = tar_archive(&[Entry::file("a.bin", file)]);
    let whole_records = archive.len().next_multiple_of(BYTES_OF_A_TAR_RECORD);
    archive.resize(whole_records, 0);
    archive
}

fn mails_with_extra_content() -> Vec<(&'static str, String)> {
    let archive = zip_archive(&[Member::stored("inside.txt", b"MEMBERBODY and a text")]);
    let block = base64_lines(&archive);
    let uuencoded = uuencoded(&archive);
    let attachment = |encoding: &str| {
        format!(
            "--part\nContent-Type: application/zip\nContent-Transfer-Encoding: {encoding}\n\n{block}\n"
        )
    };
    let whole = |parts: &str| format!("{HEADERS}{SEVERAL_PARTS}{A_TEXT}{parts}");
    vec![
        (
            "a block after the last part",
            whole(&format!("{THE_END}\n{block}")),
        ),
        (
            "a part after the last one",
            whole(&format!("{THE_END}\n{}", attachment("base64"))),
        ),
        (
            "an encoding with another spelling",
            whole(&format!("{}{THE_END}", attachment("base-64"))),
        ),
        (
            "two encodings",
            whole(&format!(
                "{}{THE_END}",
                attachment("7bit\nContent-Transfer-Encoding: base64")
            )),
        ),
        (
            "a block no header states",
            format!("{HEADERS}Content-Type: text/plain\n\nsee below\n\n{block}"),
        ),
        (
            "uuencoded data after the last part",
            whole(&format!("{THE_END}\n{uuencoded}")),
        ),
        (
            "a message in a text",
            format!(
                "{HEADERS}Content-Type: text/plain\n\nforwarded:\n\n{}{THE_END}",
                whole(&attachment("base64"))
            ),
        ),
        (
            "a message behind a document",
            format!(
                "{{\\rtf1\\ansi hello}}ARC-Seal: i=1\n{HEADERS}Content-Type: application/x-bzip2\n\nBZh91AY&SY"
            ),
        ),
    ]
}

#[test]
fn work_done_for_extra_content_alone_is_never_named_while_it_has_work_left() {
    let image = image();
    let image = Image::open(&image).unwrap();
    for (name, file) in seeds() {
        for limits in holding_produced_bytes() {
            let required = Scanned::within(&image, &file, &limits).required_work();
            for work in steps_up_to(required) {
                let scanned = Scanned::within(
                    &image,
                    &file,
                    &Limits {
                        longest_scan: Some(ScanTime::of_work(work)),
                        ..limits
                    },
                );
                assert!(
                    !scanned.names_the_work_of_extra_content(),
                    "{name} at {work} of {required}: {:?}",
                    scanned.report.limits
                );
            }
        }
    }
}

#[test]
fn the_limit_named_is_the_one_whose_work_ran_out() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let limits = Limits::default();
    let archive = seed("zip/info_zip_stored.zip");
    for (name, whole_file) in seeds() {
        let in_an_archive = padded_tar_archive_of(&whole_file);
        let half = whole_file.iter().take(whole_file.len() / 2).copied();
        let half_before_an_archive = half.chain(archive.iter().copied()).collect();
        for file in [whole_file, in_an_archive, half_before_an_archive] {
            let whole = Scanned::within(&image, &file, &limits);
            let until_no_share_runs_out = whole
                .report
                .work_spent
                .saturating_mul(SHARES_OF_THE_SCANS_WORK_KEPT_APART);
            for work in steps_up_to(until_no_share_runs_out) {
                let scanned = Scanned::within(
                    &image,
                    &file,
                    &Limits {
                        longest_scan: Some(ScanTime::of_work(work)),
                        ..limits
                    },
                );
                assert!(
                    !scanned.names_the_work_of_extra_content(),
                    "{name} of {} bytes, scan-work {work}: {:?}",
                    file.len(),
                    scanned.report.limits
                );
            }
            for work in steps_up_to(whole.report.work_spent_on_extra_content) {
                let scanned =
                    Scanned::within(&image, &file, &with_extra_content_work(&limits, work));
                assert!(
                    !scanned.names(Limit::ScanTime)
                        && (whole.names(Limit::ExtraContentFailed)
                            || !scanned.names(Limit::ExtraContentFailed)),
                    "{name} of {} bytes, extra-content-work {work}: {:?}",
                    file.len(),
                    scanned.report.limits
                );
            }
        }
    }
}

#[test]
fn what_stands_behind_an_end_is_never_paid_by_the_required_work() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let limits = Limits::default();
    for (name, file) in documents_with_content_behind_their_end() {
        let without = Scanned::within(&image, &file, &with_extra_content_work(&limits, 0));
        let with = Scanned::within(&image, &file, &limits);
        assert!(!with.names_the_work_of_extra_content(), "{name}");
        assert!(
            with.required_work()
                <= without
                    .required_work()
                    .saturating_add(UNITS_TO_HAND_EXTRA_CONTENT_ON),
            "{name}: {} units, {} without extra content",
            with.required_work(),
            without.required_work()
        );
    }
}

#[test]
fn a_required_member_is_left_out_only_for_the_scans_own_work_which_is_named() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let limits = Limits::default();
    for (name, file) in seeds()
        .into_iter()
        .filter(|(path, _)| Path::new(path).starts_with("alz"))
    {
        let whole = Scanned::within(&image, &file, &limits);
        let mut left_one_out = 0;
        for extra in steps_up_to(whole.report.work_spent_on_extra_content) {
            let extra_limited = with_extra_content_work(&limits, extra);
            let unlimited = Scanned::within(&image, &file, &extra_limited);
            assert_eq!(unlimited.objects.required, whole.objects.required, "{name}");
            for work in steps_up_to(unlimited.required_work()) {
                let scanned = Scanned::within(
                    &image,
                    &file,
                    &Limits {
                        longest_scan: Some(ScanTime::of_work(work)),
                        ..extra_limited
                    },
                );
                if scanned.objects.required != whole.objects.required {
                    left_one_out += 1;
                    assert!(
                        scanned.names(Limit::ScanTime),
                        "{name}, scan-work {work}, extra-content-work {extra}: {:?}",
                        scanned.report.limits
                    );
                }
            }
        }
        assert!(left_one_out > 0, "{name}");
    }
}

#[test]
fn a_file_with_no_extra_content_never_names_its_work_however_little_it_has() {
    let image = image();
    let image = Image::open(&image).unwrap();
    for format in FORMATS_WHOSE_SEEDS_HOLD_NO_EXTRA_CONTENT {
        let seeds: Vec<_> = seeds()
            .into_iter()
            .filter(|(path, _)| Path::new(path).starts_with(format))
            .collect();
        assert!(!seeds.is_empty(), "{format}");
        for (name, file) in seeds {
            let limits = Limits::default();
            let whole = Scanned::within(&image, &file, &limits);
            for work in steps_up_to(whole.report.work_spent_on_extra_content) {
                let scanned =
                    Scanned::within(&image, &file, &with_extra_content_work(&limits, work));
                assert!(
                    !scanned.names_the_work_of_extra_content(),
                    "{name} at {work}: {:?}",
                    scanned.report.limits
                );
            }
        }
    }
}

#[test]
fn words_behind_an_end_leave_a_file_clean_however_little_work_extra_content_has() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let limits = Limits::default();
    let mut clean = BTreeSet::new();
    for (name, seed) in seeds() {
        let alone = Scanned::within(&image, &seed, &with_extra_content_work(&limits, 0));
        let is_clean_alone = !alone.names_the_work_of_extra_content();
        for words in [WORDS, &WORDS.repeat(WORDS_PAST_THE_FIRST_BYTES)] {
            let file = [seed.as_slice(), words].concat();
            leaves_no_extra_content_out_in_silence(&image, &name, &file, &limits, |whole| {
                Box::new(steps_up_to(whole))
            });
            let whole = Scanned::within(&image, &file, &limits);
            let nothing_is_left = is_clean_alone
                && whole.objects.extra.is_empty()
                && !FORMATS_WHOSE_BYTES_BEHIND_THEM_ARE_READ_AS_AN_INSTALLERS
                    .contains(&format_of(&name).as_str());
            if nothing_is_left {
                clean.insert(format_of(&name));
            }
            for work in steps_up_to(whole.report.work_spent_on_extra_content) {
                let limits = with_extra_content_work(&limits, work);
                let followed = Scanned::within(&image, &file, &limits);
                assert!(
                    !nothing_is_left || !followed.names_the_work_of_extra_content(),
                    "{name} at {work}: {:?}",
                    followed.report.limits
                );
            }
        }
    }
    let clean: Vec<_> = clean.iter().map(String::as_str).collect();
    assert_eq!(clean, FORMATS_CLEAN_WITH_WORDS_BEHIND_THEM);
}

#[test]
fn a_look_behind_an_end_the_scans_share_does_not_pay_names_the_scans_work() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let seed = seed("zip/info_zip_stored.zip");
    let file = [seed.as_slice(), &WORDS.repeat(WORDS_PAST_THE_FIRST_BYTES)].concat();
    let without_extra_work = with_extra_content_work(&Limits::default(), 0);
    let whole = Scanned::within(&image, &file, &without_extra_work);
    let of_the_look = whole.report.work_spent_on_extra_content;
    let share_that_pays = of_the_look.saturating_mul(SHARES_OF_THE_SCANS_WORK_KEPT_APART);
    let required = whole.required_work();
    assert!(required < share_that_pays);
    let mut refused = 0;
    for work in steps_up_to(share_that_pays) {
        let limits = Limits {
            longest_scan: Some(ScanTime::of_work(work)),
            ..without_extra_work
        };
        let scanned = Scanned::within(&image, &file, &limits);
        assert!(
            scanned.names(Limit::ScanTime) || scanned.holds_all_that_is_in(&whole),
            "{work}: {:?}",
            scanned.report.limits
        );
        if work > required {
            assert_eq!(scanned.objects.required, whole.objects.required, "{work}");
            refused += usize::from(scanned.names(Limit::ScanTime));
        }
    }
    assert!(refused > 0);
}

#[test]
fn an_archive_behind_an_end_is_held_or_named_however_little_work_extra_content_has() {
    let image = image();
    let image = Image::open(&image).unwrap();
    let limits = Limits::default();
    let archive = seed("zip/info_zip_stored.zip");
    for (name, seed) in seeds() {
        let file = [seed.as_slice(), &archive].concat();
        leaves_no_extra_content_out_in_silence(&image, &name, &file, &limits, |whole| {
            Box::new(steps_up_to(whole))
        });
    }
}

#[test]
fn seeds_leave_no_extra_content_out_in_silence_however_little_work_it_has() {
    let image = image();
    let image = Image::open(&image).unwrap();
    for (name, seed) in seeds() {
        let in_an_archive = padded_tar_archive_of(&seed);
        for (file, limits) in [
            (&seed, Limits::default()),
            (&seed, holding_no_produced_bytes()),
            (&in_an_archive, Limits::default()),
        ] {
            leaves_no_extra_content_out_in_silence(&image, &name, file, &limits, |whole| {
                Box::new(steps_up_to(whole))
            });
        }
    }
}

#[test]
fn mails_leave_no_extra_content_out_in_silence_however_little_work_it_has() {
    let image = image();
    let image = Image::open(&image).unwrap();
    for (name, mail) in mails_with_extra_content() {
        let whole = Scanned::within(&image, mail.as_bytes(), &Limits::default());
        assert!(whole.report.work_spent_on_extra_content > 0, "{name}");
        leaves_no_extra_content_out_in_silence(
            &image,
            name,
            mail.as_bytes(),
            &Limits::default(),
            |whole| Box::new((0..=whole).step_by(UNITS_BETWEEN_VALUES_FOR_A_MAIL)),
        );
    }
}
