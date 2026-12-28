use std::collections::BTreeSet;
use std::path::Path;

use acceptance::tar_archive::{Entry, tar_archive};
use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{FoundBy, Image, ImageBuilder};
use debar_platform::filesystem::{read_file, regular_files_under};
use debar_scan::{
    FinishedObject, Limit, Limits, Matching, ObjectObserver, ScanReport, ScanSettings, scan,
};

const BYTES_OF_A_TAR_RECORD: usize = 10_240;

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

pub fn seeds() -> Vec<(String, Vec<u8>)> {
    files_in("seeds")
        .into_iter()
        .filter(|(path, _)| path.contains('/'))
        .collect()
}

pub fn format_of(seed: &str) -> String {
    let (format, _) = seed.split_once('/').unwrap();
    format.to_owned()
}

pub fn image() -> Vec<u8> {
    let files = files_in("one-signature-of-each-kind");
    let databases: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    compile(&databases, &mut builder).unwrap();
    builder.finish().unwrap()
}

pub fn seed(path: &str) -> Vec<u8> {
    let found = seeds().into_iter().find(|(name, _)| name == path);
    found.map(|(_, bytes)| bytes).unwrap()
}

#[derive(Default, PartialEq, Eq)]
pub struct Objects {
    pub required: Vec<String>,
    pub extra: Vec<String>,
    pub kept_for_the_next_scan: Vec<String>,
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

pub struct Scanned {
    pub report: ScanReport,
    pub objects: Objects,
}

impl Scanned {
    pub fn within(image: &Image<'_>, file: &[u8], limits: &Limits) -> Self {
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

    pub fn required_work(&self) -> u64 {
        self.report
            .work_spent
            .saturating_sub(self.report.work_spent_on_extra_content)
    }

    pub fn names_the_work_of_extra_content(&self) -> bool {
        self.names(Limit::AddedScanTime)
    }

    pub fn names(&self, limit: Limit) -> bool {
        self.report.limits.iter().any(|event| event.limit == limit)
    }

    pub fn limits_named(&self) -> BTreeSet<String> {
        self.report
            .limits
            .iter()
            .map(|event| format!("{:?} of {:?} content", event.limit, event.omitted))
            .collect()
    }

    pub fn keeps_the_file_for_the_next_scan(&self) -> bool {
        self.objects
            .kept_for_the_next_scan
            .iter()
            .any(|object| object.ends_with("at level 0"))
    }

    pub fn holds_all_that_is_in(&self, whole: &Self) -> bool {
        self.objects.required == whole.objects.required
            && self.objects.extra == whole.objects.extra
            && self.report.reported == whole.report.reported
            && self.limits_named() == whole.limits_named()
            && self.report.not_scanned.len() == whole.report.not_scanned.len()
    }
}

pub fn uuencoded(bytes: &[u8]) -> String {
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

pub fn padded_tar_archive_of(file: &[u8]) -> Vec<u8> {
    let mut archive = tar_archive(&[Entry::file("a.bin", file)]);
    let whole_records = archive.len().next_multiple_of(BYTES_OF_A_TAR_RECORD);
    archive.resize(whole_records, 0);
    archive
}
