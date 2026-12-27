#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{Image, ImageBuilder, ObjectKind};
use debar_matching::{
    ExecutableLayout, ExecutableSection, GroupSelection, ObjectContext, PatternRequest,
    PatternScan, PatternSettings, UnwantedCategories,
};
use debar_platform::input::ObjectBytes;

const OBJECT_SEPARATOR: &[u8] = b"\n--object--\n";

#[expect(clippy::expect_used)]
fn opened_image(bytes: &[u8]) -> Image<'_> {
    Image::open(bytes).expect("a built image opens")
}

#[expect(clippy::expect_used)]
fn scanned_in_chunks(
    image: &Image<'_>,
    request: PatternRequest<'_>,
    layout: ExecutableLayout,
    object: &[u8],
) {
    let mut scan =
        PatternScan::new(image, request, object, || Ok(Some(layout))).expect("the scan starts");
    for chunk in object.chunks(7) {
        scan.feed(chunk).expect("a chunk is accepted");
    }
    scan.finish()
        .and_then(debar_matching::ScanEnd::into_outcomes)
        .expect("the scan finishes");
}

fn fuzzed(data: &[u8]) {
    let (database, object) = match data
        .windows(OBJECT_SEPARATOR.len())
        .position(|window| window == OBJECT_SEPARATOR)
        .and_then(|at| data.split_at_checked(at))
        .and_then(|(database, from_the_separator)| {
            let (_, object) = from_the_separator.split_at_checked(OBJECT_SEPARATOR.len())?;
            Some((database, object))
        }) {
        Some(found) => found,
        None => (data, &b"an object to scan"[..]),
    };
    for name in ["fuzzed.ndb", "fuzzed.sdb", "fuzzed.db"] {
        compiled_and_matched(name, database, object);
    }
}

fn compiled_and_matched(name: &str, database: &[u8], object: &[u8]) {
    let files = [DatabaseFile {
        name,
        contents: database,
    }];
    let mut builder = ImageBuilder::new();
    if compile(&files, &mut builder).is_err() {
        return;
    }
    let Ok(bytes) = builder.finish() else {
        return;
    };
    let image = opened_image(&bytes);
    let settings = PatternSettings {
        bounds: &debar_matching::MatchingBounds::DEFAULT,
        potentially_unwanted: true,
        unwanted_categories: UnwantedCategories::Every,
        every_match: true,
        largest_object_for_regular_expressions: None,
        most_files: None,
        most_extra_files: None,
        most_held_for_finds: None,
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
        version_information: [3].into_iter().collect(),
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
            object_length: ObjectBytes::length(object),
            context: ObjectContext::TOP_LEVEL,
            image_fuzzy_hash: None,
        };
        let layout = layout.clone();
        scanned_in_chunks(&image, request, layout, object);
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
