#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{Image, ImageBuilder};
use debar_matching::{MatchingBounds, WorkMeter};
use debar_scan::{kind_after_full_scan, kind_from_first_bytes};

const OBJECT_SEPARATOR: &[u8] = b"\n--object--\n";

#[expect(clippy::expect_used)]
fn typed_and_weighed(bytes: &[u8], object: &[u8]) {
    let image = Image::open(bytes).expect("a built image opens");
    let kind = kind_from_first_bytes(
        &image,
        object,
        &MatchingBounds::DEFAULT,
        &WorkMeter::unlimited(),
    )
    .expect("an object is typed")
    .kind;
    kind_after_full_scan(&image, kind, None, &[]).expect("a full scan's findings are weighed");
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
        None => (data, &b"<html><body>an object to type</body></html>"[..]),
    };
    let files = [DatabaseFile {
        name: "fuzzed.ftm",
        contents: database,
    }];
    let mut builder = ImageBuilder::new();
    if compile(&files, &mut builder).is_err() {
        return;
    }
    let Ok(bytes) = builder.finish() else {
        return;
    };
    typed_and_weighed(&bytes, object);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
