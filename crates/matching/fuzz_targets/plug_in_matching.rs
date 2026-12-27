#![forbid(unsafe_code)]
#![no_main]

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{Image, ImageBuilder, ObjectKind};
use debar_matching::{
    ContainerEntry, ContainerSignatureTests, GroupSelection, ObjectContext, PatternRequest,
    PatternSettings, UnwantedCategories, WorkMeter, scan_object,
};
use debar_platform::input::ObjectBytes;
use std::sync::OnceLock;

const SIGNATURES: &str = "\
Fuzz.Regular;Target:0;0&1;4142;0/a(b|c)*?d$/g
Fuzz.Anchored;Target:0;1;4142;EOF-4:0/[^\\n]{2}\\s/
Fuzz.Bounded;Target:0;1;4142;2,8:0/b.c/e
Fuzz.Binary;Target:0;1;4142;0(>>2#ib2#>256)
Fuzz.Text;Target:0;1;4142;0(<<1#al4#=0x1f)
Fuzz.Image;Target:0;0;fuzzy_img#0102030405060708
";
const CONTAINERS: &str = "\
Fuzz.Name:CL_TYPE_ZIP:*:(?i)e+vil\\.(exe|scr)$:*:*:*:*:*:*
Fuzz.Sizes:*:10-0:*:0-20:5:0:2:*:*
";

#[expect(clippy::expect_used)]
fn compiled_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let files = [
            DatabaseFile {
                name: "fuzz.ldb",
                contents: SIGNATURES.as_bytes(),
            },
            DatabaseFile {
                name: "fuzz.cdb",
                contents: CONTAINERS.as_bytes(),
            },
        ];
        let mut builder = ImageBuilder::new();
        compile(&files, &mut builder).expect("the fuzz databases compile");
        builder.finish().expect("the fuzz image builds")
    })
}

#[expect(clippy::expect_used)]
fn opened_image() -> Image<'static> {
    Image::open(compiled_image()).expect("the fuzz image opens")
}

#[expect(clippy::expect_used)]
fn matched_entry(image: &Image<'_>, entry: &ContainerEntry<'_>, potentially_unwanted: bool) {
    let mut tests = ContainerSignatureTests::of(image);
    let work = WorkMeter::unlimited();
    for _ in 0..2 {
        tests
            .of_entry(entry, potentially_unwanted, &work)
            .ended
            .expect("container entries match");
    }
}

fn fuzzed(data: &[u8]) {
    let image = opened_image();
    let Some((&choice, object)) = data.split_first() else {
        return;
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            bounds: &debar_matching::MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: (choice & 1 == 0).then_some(64),
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
        },
        object_length: ObjectBytes::length(object),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: (choice & 2 == 0).then_some(0x0102_0304_0506_0708),
    };
    let _ = scan_object(&image, request, || Ok(None), object);
    let entry = ContainerEntry {
        container: ObjectKind::Zip,
        container_size: u64::from(choice),
        name: Some(object),
        compressed_size: ObjectBytes::length(object),
        real_size: u64::from(choice >> 2),
        encrypted: choice & 4 == 0,
        position: u64::from(choice & 3),
        stated_check: None,
    };
    matched_entry(&image, &entry, choice & 8 == 0);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
