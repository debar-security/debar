#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{Image, ImageBuilder, ObjectKind};
use debar_matching::{
    ExecutableLayout, ExecutableSection, GroupSelection, ObjectContext, PatternRequest,
    PatternScan, PatternSettings, UnwantedCategories,
};

const OBJECT_SEPARATOR: &[u8] = b"\n--object--\n";

#[expect(clippy::expect_used)]
fn fuzzed(data: &[u8]) {
    let (database, object) = match data
        .windows(OBJECT_SEPARATOR.len())
        .position(|window| window == OBJECT_SEPARATOR)
        .and_then(|at| data.split_at_checked(at))
    {
        Some((database, from_the_separator)) => (
            database,
            from_the_separator
                .get(OBJECT_SEPARATOR.len()..)
                .unwrap_or_default(),
        ),
        None => (data, &b"an object to scan"[..]),
    };
    let files = [DatabaseFile {
        name: "fuzzed.ndb",
        contents: database,
    }];
    let mut builder = ImageBuilder::new();
    if compile(&files, &mut builder).is_err() {
        return;
    }
    let Ok(bytes) = builder.finish() else {
        return;
    };
    let image = Image::open(&bytes).expect("a built image opens");
    let settings = PatternSettings {
        potentially_unwanted: true,
        unwanted_categories: UnwantedCategories::Every,
        every_match: true,
        largest_object_for_regular_expressions: None,
    };
    let layout = ExecutableLayout {
        entry_point: 9,
        sections: vec![
            ExecutableSection {
                start: 0,
                length: 12,
            },
            ExecutableSection {
                start: 12,
                length: 40,
            },
        ],
        version_information: vec![3],
    };
    for kind in [
        ObjectKind::Untyped,
        ObjectKind::WindowsExecutable,
        ObjectKind::Elf,
        ObjectKind::Text,
    ] {
        let request = PatternRequest {
            selection: GroupSelection::ForKindRecognisingTypes(kind),
            settings,
            object_length: u64::try_from(object.len()).unwrap_or(u64::MAX),
            context: ObjectContext::TOP_LEVEL,
            image_fuzzy_hash: None,
        };
        let layout = layout.clone();
        let mut scan =
            PatternScan::new(&image, request, || Ok(Some(layout))).expect("the scan starts");
        for chunk in object.chunks(7) {
            scan.feed(chunk).expect("a chunk is accepted");
        }
        scan.finish()
            .and_then(debar_matching::ScanEnd::into_outcomes)
            .expect("the scan finishes");
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
