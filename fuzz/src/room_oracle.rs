use debar_image::ObjectKind;
use debar_scan::{
    ContentDigest, DEFAULT_MOST_PRODUCED_BYTES_HELD, HandedToMatching, Limits, MatchedContent,
    ObjectObserver, ScanEnding, ScanReport, ScanSettings, Unobserved, matched_content,
};

const NO_ROOM: u64 = 0;
const PRODUCERS_ONLY: &str = "https://github.com/debar-security/debar/issues/92";
const PDF_STREAM_REGENERATED_EMPTY: &str = "https://github.com/debar-security/debar/issues/97";

pub fn matched_alike_whatever_the_room(
    settings: &ScanSettings<'_>,
    observer: &mut dyn ObjectObserver,
    scanning: impl Fn(&ScanSettings<'_>, &mut dyn ObjectObserver) -> ScanReport,
) {
    let with_room = |most_produced_bytes_held| ScanSettings {
        limits: Limits {
            most_produced_bytes_held: Some(most_produced_bytes_held),
            ..settings.limits
        },
        ..*settings
    };
    let largest = with_room(DEFAULT_MOST_PRODUCED_BYTES_HELD);
    let largest_room = matched_content(observer, |observer| scanning(&largest, observer));
    let no_room = with_room(NO_ROOM);
    let no_room = matched_content(&mut Unobserved, |observer| scanning(&no_room, observer));
    let Some(difference) = largest_room.first_difference_from(&no_room) else {
        return;
    };
    assert!(
        known_difference(&largest_room, &no_room).is_some(),
        "what is matched depends on the memory room: {difference}\nlargest room: {largest_room:#?}\nno room: {no_room:#?}"
    );
}

fn known_difference(
    largest_room: &MatchedContent,
    no_room: &MatchedContent,
) -> Option<&'static str> {
    if let Some(before_the_stop) = stopped_on_an_empty_pdf_stream(no_room) {
        return deleted_only_where_explained(
            &largest_room.handed,
            before_the_stop,
            Leftovers::Allowed,
        )
        .then_some(PDF_STREAM_REGENERATED_EMPTY);
    }
    (largest_room.ending == no_room.ending
        && deleted_only_where_explained(&largest_room.handed, &no_room.handed, Leftovers::None))
    .then_some(PRODUCERS_ONLY)
}

fn stopped_on_an_empty_pdf_stream(no_room: &MatchedContent) -> Option<&[HandedToMatching]> {
    let ScanEnding::Incomplete(_) = no_room.ending else {
        return None;
    };
    let (last, before) = no_room.handed.split_last()?;
    (matches!(last.content, ContentDigest::Unreadable(_))
        && (last.within == ObjectKind::Pdf || last.ancestors.contains(&ObjectKind::Pdf)))
    .then_some(before)
}

fn dropped_by_a_module_deciding_the_room(handed: &HandedToMatching) -> bool {
    let vba_project_text =
        handed.matched_as == ObjectKind::Script && handed.within == ObjectKind::Ole2;
    let inside_a_pdf =
        handed.within == ObjectKind::Pdf || handed.ancestors.contains(&ObjectKind::Pdf);
    vba_project_text || inside_a_pdf
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Leftovers {
    None,
    Allowed,
}

fn deleted_only_where_explained(
    largest_room: &[HandedToMatching],
    no_room: &[HandedToMatching],
    leftovers: Leftovers,
) -> bool {
    let mut still_to_find = no_room.iter().peekable();
    for handed in largest_room {
        if still_to_find.peek() == Some(&handed) {
            still_to_find.next();
        } else if still_to_find.peek().is_none() && leftovers == Leftovers::Allowed {
            return true;
        } else if !dropped_by_a_module_deciding_the_room(handed) {
            return false;
        }
    }
    still_to_find.peek().is_none()
}
