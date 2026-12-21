#![forbid(unsafe_code)]
#![no_main]

use std::ops::Range;
use std::sync::OnceLock;

use debar_clamav_signatures::{DatabaseFile, compile};
use debar_image::{
    AutomatonMalformed, Image, ImageBuilder, ImageError, InPlaceAutomaton, ObjectKind,
    PlugInSubsignatures, PlugInsMalformed, RecordedForm, SectionKind,
};
use debar_matching::{
    GroupSelection, MatchingBounds, ObjectContext, PatternRequest, PatternScanError,
    PatternSettings, UnwantedCategories, scan_object,
};
use debar_platform::input::ObjectBytes;

const SIGNATURES: &str = "\
Fuzz.Regular;Target:0;0&1;4142;0/a(b|c)*?d$/g
Fuzz.Anchored;Target:0;1;4142;EOF-4:0/[^\\n]{2}\\s/
Fuzz.Bounded;Target:0;1;4142;2,8:0/b.c/e
";
const FLIP_BYTES: usize = 4;
const MOST_FLIPS: u8 = 8;

#[expect(clippy::expect_used)]
fn compiled_image() -> &'static [u8] {
    static IMAGE: OnceLock<Vec<u8>> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let files = [DatabaseFile {
            name: "fuzz.ldb",
            contents: SIGNATURES.as_bytes(),
        }];
        let mut builder = ImageBuilder::new();
        compile(&files, &mut builder).expect("the fuzz databases compile");
        builder.finish().expect("the fuzz image builds")
    })
}

#[expect(clippy::expect_used)]
fn place_in(image: &[u8], automaton: &[u8]) -> Range<usize> {
    let start = automaton
        .as_ptr()
        .addr()
        .checked_sub(image.as_ptr().addr())
        .expect("an automaton lies in its image");
    let end = start
        .checked_add(automaton.len())
        .expect("an automaton ends in its image");
    start..end
}

#[expect(clippy::expect_used)]
fn automata_places() -> &'static [Range<usize>] {
    static PLACES: OnceLock<Vec<Range<usize>>> = OnceLock::new();
    PLACES.get_or_init(|| {
        let bytes = compiled_image();
        let image = Image::open(bytes).expect("the fuzz image opens");
        let mut places = Vec::new();
        for section in image.sections() {
            if section.kind != SectionKind::PlugInSubsignatures {
                continue;
            }
            let section_bytes = bytes
                .get(section.range.clone())
                .expect("a section lies in its image");
            let plug_ins =
                PlugInSubsignatures::read(section_bytes).expect("the fuzz plug-ins read");
            for record in plug_ins.expressions() {
                let record = record.expect("the fuzz expressions read");
                if let RecordedForm::Automata { forward, reverse } = record.form {
                    places.push(place_in(bytes, forward));
                    places.push(place_in(bytes, reverse));
                }
            }
        }
        assert!(!places.is_empty(), "the fuzz image holds automata");
        places
    })
}

fn flipped_within_the_automata(image: &mut [u8], offset: u32, flip: u8) {
    let places = automata_places();
    let total: usize = places.iter().map(ExactSizeIterator::len).sum();
    let Some(mut left) = usize::try_from(offset)
        .ok()
        .and_then(|offset| offset.checked_rem(total))
    else {
        return;
    };
    for place in places {
        if let Some(beyond) = left.checked_sub(place.len()) {
            left = beyond;
            continue;
        }
        if let Some(byte) = place
            .start
            .checked_add(left)
            .and_then(|at| image.get_mut(at))
        {
            *byte ^= flip;
        }
        return;
    }
}

fn written(automaton: &InPlaceAutomaton<'_>) -> Vec<u8> {
    let (bytes, padding) = automaton.to_bytes_native_endian();
    bytes.get(padding..).unwrap_or_default().to_vec()
}

fn read_alike(
    first: &Result<InPlaceAutomaton<'_>, AutomatonMalformed>,
    again: &Result<InPlaceAutomaton<'_>, AutomatonMalformed>,
) {
    let alike = match (first, again) {
        (Ok(first), Ok(again)) => written(first) == written(again),
        (Err(AutomatonMalformed), Err(AutomatonMalformed)) => true,
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
    };
    assert!(
        alike,
        "an automaton read again differs from its first read: {} then {}",
        first.is_ok(),
        again.is_ok()
    );
}

fn detected(image: &Image<'_>, object: &[u8]) -> Result<Vec<String>, PatternScanError> {
    let request = PatternRequest {
        selection: GroupSelection::ForKind(ObjectKind::BinaryData),
        settings: PatternSettings {
            type_finds_across_the_scan: None,
            bounds: &MatchingBounds::DEFAULT,
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::Every,
            every_match: true,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
        },
        object_length: ObjectBytes::length(object),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    scan_object(image, request, || Ok(None), object).map(|scanned| {
        scanned
            .logical
            .detections()
            .map(|detection| detection.name.clone())
            .collect()
    })
}

fn refused_as_malformed(failure: &PatternScanError) -> Option<&ImageError> {
    if let PatternScanError::Image(
        refusal @ ImageError::PlugInsMalformed {
            reason: PlugInsMalformed::Expression,
            ..
        },
    ) = failure
    {
        Some(refusal)
    } else {
        None
    }
}

fn scanned_alike(
    first: &Result<Vec<String>, PatternScanError>,
    again: &Result<Vec<String>, PatternScanError>,
    mutated: bool,
) {
    let alike = match (first, again) {
        (Ok(first), Ok(again)) => first == again,
        (Err(first), Err(again)) => {
            mutated
                && refused_as_malformed(first).is_some()
                && refused_as_malformed(first) == refused_as_malformed(again)
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
    };
    assert!(
        alike,
        "a scan reading the automata again must find what the first scan found, and only a mutated image may fail, as a malformed expression: {first:?} then {again:?}"
    );
}

fn fuzzed(data: &[u8]) {
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let flips = usize::from(count % MOST_FLIPS).saturating_mul(FLIP_BYTES);
    let Some((flips, object)) = rest.split_at_checked(flips) else {
        return;
    };
    let mut mutated = compiled_image().to_vec();
    for &[high, middle, low, change] in flips.as_chunks::<FLIP_BYTES>().0 {
        flipped_within_the_automata(
            &mut mutated,
            u32::from_be_bytes([0, high, middle, low]),
            change,
        );
    }
    let Ok(image) = Image::open(&mutated) else {
        return;
    };
    let before_any_read = detected(&image, object);
    for place in automata_places() {
        let Some(automaton) = mutated.get(place.clone()) else {
            continue;
        };
        let first = image.validated_automaton(automaton);
        assert!(
            !flips.is_empty() || first.is_ok(),
            "an automaton of the image as compiled is refused, so the read made again goes unfuzzed"
        );
        let again = image.validated_automaton(automaton);
        read_alike(&first, &again);
    }
    let read_again = detected(&image, object);
    scanned_alike(&before_any_read, &read_again, !flips.is_empty());
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}
