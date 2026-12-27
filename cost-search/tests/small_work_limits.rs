#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;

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
}

impl ObjectObserver for Objects {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let described = format!(
            "{:?} of {} bytes at level {}",
            object.kind,
            object.bytes.length(),
            object.depth
        );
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

    fn names_the_work_of_extra_content(&self) -> bool {
        self.report
            .limits
            .iter()
            .any(|event| event.limit == Limit::AddedScanTime)
    }

    fn limits_named(&self) -> BTreeSet<String> {
        self.report
            .limits
            .iter()
            .map(|event| format!("{:?} of {:?} content", event.limit, event.omitted))
            .collect()
    }

    fn holds_all_that_is_in(&self, whole: &Self) -> bool {
        self.objects == whole.objects
            && self.report.reported == whole.report.reported
            && self.limits_named() == whole.limits_named()
            && self.report.not_scanned.len() == whole.report.not_scanned.len()
    }
}

fn holding_produced_bytes() -> [Limits; 2] {
    [
        Limits::default(),
        Limits {
            most_produced_bytes_held: Some(0),
            ..Limits::default()
        },
    ]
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
fn seeds_leave_no_extra_content_out_in_silence_however_little_work_it_has() {
    let image = image();
    let image = Image::open(&image).unwrap();
    for (name, file) in seeds() {
        for limits in holding_produced_bytes() {
            leaves_no_extra_content_out_in_silence(&image, &name, &file, &limits, |whole| {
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
