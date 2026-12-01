use debar_image::ObjectKind;
use debar_scan::{
    ContentDigest, DEFAULT_MOST_PRODUCED_BYTES_HELD, Limits, MatchedContent, ObjectObserver,
    ScanEnding, ScanReport, ScanSettings, Sight, Sighting, Unobserved, matched_content,
};

const NONE_HELD: u64 = 0;
const EMPTY_READ_START: &str = "a read of ";
const EMPTY_READ_FROM_THE_START: &str = " bytes at 0 reaches beyond the ";
const EMPTY_READ_END: &str = " bytes of the object";

pub fn seen_alike_however_many_produced_bytes_are_held(
    settings: &ScanSettings<'_>,
    scanning: impl Fn(&ScanSettings<'_>, &mut dyn ObjectObserver) -> ScanReport,
) {
    let holding = |most_produced_bytes_held| ScanSettings {
        limits: Limits {
            longest_scan: None,
            most_produced_bytes_held: Some(most_produced_bytes_held),
            ..settings.limits
        },
        ..*settings
    };
    let scanned_holding = |most_produced_bytes_held| {
        let settings = holding(most_produced_bytes_held);
        matched_content(&mut Unobserved, |observer| scanning(&settings, observer))
    };
    let held = scanned_holding(DEFAULT_MOST_PRODUCED_BYTES_HELD);
    let none_held = scanned_holding(NONE_HELD);
    let Some(difference) = held.first_difference_from(&none_held) else {
        return;
    };
    assert!(
        a_known_defect_explains(&held, &none_held),
        "what a signature sees depends on how many produced bytes are held: {difference}\nheld: {held:#?}\nnone held: {none_held:#?}"
    );
}

fn a_known_defect_explains(held: &MatchedContent, none_held: &MatchedContent) -> bool {
    if let ScanEnding::Incomplete(failure) = &none_held.ending
        && is_an_empty_read(failure)
    {
        return stopped_on_an_empty_pdf_stream(held, none_held, failure);
    }
    held.ending == none_held.ending
        && seen_alike_but_for_what_could_not_be_held(&held.seen, &none_held.seen)
            .and_then(|stopped_at| held.seen.get(stopped_at..))
            .is_some_and(|left| left.iter().all(could_not_be_held))
}

fn is_an_empty_read(failure: &str) -> bool {
    failure.starts_with(EMPTY_READ_START)
        && failure.contains(EMPTY_READ_FROM_THE_START)
        && failure.ends_with(EMPTY_READ_END)
}

fn stopped_on_an_empty_pdf_stream(
    held: &MatchedContent,
    none_held: &MatchedContent,
    failure: &str,
) -> bool {
    let Some((unreadable, before)) = none_held.seen.split_last() else {
        return false;
    };
    let Sight::Matched {
        matched_as,
        length,
        content: ContentDigest::Unreadable(reason),
    } = &unreadable.sight
    else {
        return false;
    };
    if reason != failure || !is_inside_a_pdf(unreadable) || held.ending != ScanEnding::Complete {
        return false;
    }
    let Some(stopped_at) = seen_alike_but_for_what_could_not_be_held(&held.seen, before) else {
        return false;
    };
    let Some((counterpart, after)) = held
        .seen
        .get(stopped_at..)
        .and_then(<[Sighting]>::split_first)
    else {
        return false;
    };
    let same_place = counterpart.depth == unreadable.depth
        && counterpart.ancestors == unreadable.ancestors
        && counterpart.within == unreadable.within
        && counterpart.kind == unreadable.kind
        && matches!(
            &counterpart.sight,
            Sight::Matched { matched_as: held_as, length: held_length, .. }
                if held_as == matched_as && held_length == length
        );
    same_place && after.iter().all(is_inside_a_pdf)
}

fn seen_alike_but_for_what_could_not_be_held(
    held: &[Sighting],
    none_held: &[Sighting],
) -> Option<usize> {
    let mut found = 0usize;
    for (index, sighting) in held.iter().enumerate() {
        if found == none_held.len() {
            return Some(index);
        }
        if none_held.get(found) == Some(sighting) {
            found = found.saturating_add(1);
        } else if !could_not_be_held(sighting) {
            return None;
        }
    }
    (found == none_held.len()).then_some(held.len())
}

fn could_not_be_held(sighting: &Sighting) -> bool {
    is_vba_project_text(sighting) || is_part_of_a_pdf(sighting)
}

fn is_vba_project_text(sighting: &Sighting) -> bool {
    sighting.kind == ObjectKind::Script && sighting.within == ObjectKind::Ole2
}

fn is_part_of_a_pdf(sighting: &Sighting) -> bool {
    sighting.ancestors.last() == Some(&ObjectKind::Pdf)
}

fn is_inside_a_pdf(sighting: &Sighting) -> bool {
    sighting.within == ObjectKind::Pdf || is_part_of_a_pdf(sighting)
}
