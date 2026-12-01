use debar_image::ObjectKind;
use debar_scan::{
    DEFAULT_MOST_PRODUCED_BYTES_HELD, Facts, Limits, MatchedContent, Matching, ObjectObserver,
    ScanEnding, ScanReport, ScanSettings, Sight, Sighting, matched_content,
};

const NONE_HELD: u64 = 0;
const EMPTY_READ_START: &str = "a read of ";
const EMPTY_READ_FROM_THE_START: &str = " bytes at 0 reaches beyond the ";
const EMPTY_READ_END: &str = " bytes of the object";

pub fn seen_alike_however_many_produced_bytes_are_held(
    settings: &ScanSettings<'_>,
    scanning: impl Fn(&ScanSettings<'_>, &mut dyn ObjectObserver) -> ScanReport,
) {
    let scanned_holding = |most_produced_bytes_held| {
        let settings = ScanSettings {
            matching: Matching::EveryMatch,
            facts: Facts::Gathered,
            limits: Limits {
                most_produced_bytes_held: Some(most_produced_bytes_held),
                ..settings.limits
            },
            ..*settings
        };
        matched_content(|observer| scanning(&settings, observer))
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
        && let Some(stream_length) = empty_read_length(failure)
    {
        return stopped_on_an_empty_pdf_stream(held, none_held, stream_length);
    }
    if held.ending != none_held.ending {
        return false;
    }
    let Some(walk) = dropped_while_alike(&held.seen, &none_held.seen) else {
        return false;
    };
    let left = held.seen.get(walk.found_through..).unwrap_or_default();
    walk.found == none_held.seen.len()
        && left.iter().all(could_not_be_held)
        && report_differs_only_by(held, none_held, walk.dropped.into_iter().chain(left))
}

struct Walk<'s> {
    dropped: Vec<&'s Sighting>,
    found: usize,
    found_through: usize,
}

fn dropped_while_alike<'s>(held: &'s [Sighting], none_held: &[Sighting]) -> Option<Walk<'s>> {
    let mut walk = Walk {
        dropped: Vec::new(),
        found: 0,
        found_through: 0,
    };
    for (index, sighting) in held.iter().enumerate() {
        if walk.found == none_held.len() {
            break;
        }
        if none_held.get(walk.found) == Some(sighting) {
            walk.found = walk.found.saturating_add(1);
        } else if could_not_be_held(sighting) {
            walk.dropped.push(sighting);
        } else {
            return None;
        }
        walk.found_through = index.saturating_add(1);
    }
    Some(walk)
}

fn stopped_on_an_empty_pdf_stream(
    held: &MatchedContent,
    none_held: &MatchedContent,
    stream_length: u64,
) -> bool {
    let stopped_at = none_held.seen.len();
    if held.ending != ScanEnding::Complete
        || held.seen.get(..stopped_at) != Some(none_held.seen.as_slice())
    {
        return false;
    }
    let Some((stream, after)) = held
        .seen
        .get(stopped_at..)
        .and_then(<[Sighting]>::split_first)
    else {
        return false;
    };
    let a_pdf_part_of_that_length = matches!(
        stream.sight,
        Sight::Matched { length, .. } if length == stream_length
    ) && is_part_of_a_pdf(stream);
    a_pdf_part_of_that_length
        && after
            .iter()
            .all(|sighting| is_inside_the_pdf_holding(stream, sighting))
        && report_differs_only_by(held, none_held, std::iter::once(stream).chain(after))
}

fn report_differs_only_by<'s>(
    held: &MatchedContent,
    none_held: &MatchedContent,
    lost: impl Iterator<Item = &'s Sighting>,
) -> bool {
    let mut lost_alerts = Vec::new();
    let mut lost_limits = Vec::new();
    for sighting in lost {
        match &sighting.sight {
            Sight::Alert(name) => lost_alerts.push(name.as_str()),
            Sight::Limit(limit) => lost_limits.push(*limit),
            Sight::Matched { .. } | Sight::Entry(_) | Sight::Fact(_) => {}
        }
    }
    let reported_explained = only_these_extra(
        held.reported.iter().map(String::as_str),
        &none_held
            .reported
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        &lost_alerts,
    );
    let limits_explained =
        only_these_extra(held.limits.iter().copied(), &none_held.limits, &lost_limits);
    let verdict_explained = held.verdict == none_held.verdict
        || held.reported != none_held.reported
        || held.limits != none_held.limits;
    reported_explained && limits_explained && verdict_explained
}

fn only_these_extra<T: PartialEq + Copy>(
    held: impl Iterator<Item = T>,
    none_held: &[T],
    lost: &[T],
) -> bool {
    let mut not_yet_found = none_held.to_vec();
    for item in held {
        if let Some(at) = not_yet_found.iter().position(|found| *found == item) {
            not_yet_found.remove(at);
        } else if !lost.contains(&item) {
            return false;
        }
    }
    not_yet_found.is_empty()
}

fn empty_read_length(failure: &str) -> Option<u64> {
    let rest = failure.strip_prefix(EMPTY_READ_START)?;
    let (_, rest) = rest.split_once(EMPTY_READ_FROM_THE_START)?;
    rest.strip_suffix(EMPTY_READ_END)?.parse().ok()
}

fn could_not_be_held(sighting: &Sighting) -> bool {
    is_vba_project_text(sighting) || is_part_of_a_pdf(sighting) || is_a_fact_of_a_pdf(sighting)
}

fn is_vba_project_text(sighting: &Sighting) -> bool {
    sighting.kind == ObjectKind::Script && sighting.within == ObjectKind::Ole2
}

fn is_part_of_a_pdf(sighting: &Sighting) -> bool {
    sighting.ancestors.first() == Some(&ObjectKind::Pdf)
}

fn is_a_fact_of_a_pdf(sighting: &Sighting) -> bool {
    sighting.within == ObjectKind::Pdf && matches!(sighting.sight, Sight::Fact(_))
}

fn is_inside_the_pdf_holding(part: &Sighting, sighting: &Sighting) -> bool {
    let holding_the_pdf = part.ancestors.get(1..).unwrap_or_default();
    let is_the_pdf_itself =
        sighting.within == ObjectKind::Pdf && sighting.ancestors == holding_the_pdf;
    is_the_pdf_itself || sighting.ancestors.ends_with(&part.ancestors)
}

#[cfg(test)]
mod tests {
    use debar_image::ObjectKind;
    use debar_scan::{ContentRead, MatchedContent, ScanEnding, Sight, Sighting, Verdict};

    use super::a_known_defect_explains;

    fn matched(depth: u32, ancestors: &[ObjectKind], within: ObjectKind, mark: u8) -> Sighting {
        Sighting {
            depth,
            ancestors: ancestors.to_vec(),
            within,
            kind: within,
            sight: Sight::Matched {
                matched_as: within,
                length: 7,
                read: ContentRead {
                    through: 7,
                    sha256: [mark; 32],
                },
            },
        }
    }

    fn scanned(seen: Vec<Sighting>) -> MatchedContent {
        MatchedContent {
            seen,
            verdict: Verdict::NothingFound,
            reported: Vec::new(),
            limits: Vec::new(),
            ending: ScanEnding::Complete,
        }
    }

    #[test]
    fn a_part_of_a_pdf_inside_a_zip_dropped_with_none_held_is_a_known_defect() {
        let zip = matched(0, &[], ObjectKind::Zip, 1);
        let pdf = matched(1, &[ObjectKind::Zip], ObjectKind::Pdf, 2);
        let script = matched(
            2,
            &[ObjectKind::Pdf, ObjectKind::Zip],
            ObjectKind::Untyped,
            3,
        );

        assert!(a_known_defect_explains(
            &scanned(vec![zip.clone(), pdf.clone(), script]),
            &scanned(vec![zip, pdf]),
        ));
    }

    #[test]
    fn a_zip_member_inside_a_pdf_attachment_dropped_with_none_held_is_not_a_known_defect() {
        let pdf = matched(0, &[], ObjectKind::Pdf, 1);
        let attachment = matched(1, &[ObjectKind::Pdf], ObjectKind::Zip, 2);
        let member = matched(
            2,
            &[ObjectKind::Zip, ObjectKind::Pdf],
            ObjectKind::Untyped,
            3,
        );

        assert!(!a_known_defect_explains(
            &scanned(vec![pdf.clone(), attachment.clone(), member]),
            &scanned(vec![pdf, attachment]),
        ));
    }
}
