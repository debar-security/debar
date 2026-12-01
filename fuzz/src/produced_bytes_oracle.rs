use debar_formats::Fact;
use debar_image::ObjectKind;
use debar_scan::{
    DEFAULT_MOST_PRODUCED_BYTES_HELD, Facts, Limits, MatchedContent, Matching, ObjectObserver,
    ScanEnding, ScanReport, ScanSettings, Sight, Sighting, Verdict, matched_content,
};

const NONE_HELD: u64 = 0;
const PRODUCED_SHORT_START: &str = "content produced again ended after ";
const PRODUCED_SHORT_MIDDLE: &str = " of its ";
const PRODUCED_SHORT_END: &str = " bytes";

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
        && let Some(stream_length) = produced_short_length(failure)
    {
        return stopped_on_a_pdf_stream_produced_short(held, none_held, stream_length);
    }
    held.ending == none_held.ending
        && dropped_only_what_could_not_be_held(&held.seen, &none_held.seen)
            .is_some_and(|lost| report_differs_only_by(held, none_held, &lost))
}

fn dropped_only_what_could_not_be_held<'s>(
    held: &'s [Sighting],
    none_held: &[Sighting],
) -> Option<Vec<&'s Sighting>> {
    let mut lost: Vec<&Sighting> = Vec::new();
    let mut found = 0usize;
    for sighting in held {
        if none_held.get(found) == Some(sighting) {
            found = found.saturating_add(1);
        } else if could_not_be_held(held, &lost, sighting) {
            lost.push(sighting);
        } else {
            return None;
        }
    }
    (found == none_held.len() && !lost.is_empty()).then_some(lost)
}

fn could_not_be_held(held: &[Sighting], lost: &[&Sighting], sighting: &Sighting) -> bool {
    let in_a_lost_part = lost
        .iter()
        .any(|part| is_a_part_of_a_pdf(part) && is_inside_the_object(part, sighting));
    let a_triggered_pdf_part =
        is_a_part_of_a_pdf(sighting) && a_script_was_seen_in_the_pdf_holding(held, sighting);
    let a_fact_of_a_pdf_that_lost_a_part = is_a_fact_of_a_pdf(sighting)
        && lost
            .iter()
            .any(|part| is_a_part_of_a_pdf(part) && is_the_pdf_holding(part, sighting));
    is_vba_project_text(sighting)
        || in_a_lost_part
        || a_triggered_pdf_part
        || a_fact_of_a_pdf_that_lost_a_part
}

fn stopped_on_a_pdf_stream_produced_short(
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
    ) && is_a_part_of_a_pdf(stream);
    let lost: Vec<&Sighting> = std::iter::once(stream).chain(after).collect();
    a_pdf_part_of_that_length
        && after
            .iter()
            .all(|sighting| is_inside_the_outermost_pdf_holding(stream, sighting))
        && report_differs_only_by(held, none_held, &lost)
}

fn report_differs_only_by(
    held: &MatchedContent,
    none_held: &MatchedContent,
    lost: &[&Sighting],
) -> bool {
    let mut lost_alerts = Vec::new();
    let mut lost_limits = Vec::new();
    for sighting in lost {
        match &sighting.sight {
            Sight::Alert(name) => lost_alerts.push(name.as_str()),
            Sight::Limit(limit) => lost_limits.push(*limit),
            Sight::Matched { .. } | Sight::Hashed(_) | Sight::Entry(_) | Sight::Fact(_) => {}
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
    reported_explained && limits_explained && the_verdict_the_lost_names_leave(held, none_held)
}

fn the_verdict_the_lost_names_leave(held: &MatchedContent, none_held: &MatchedContent) -> bool {
    let every_name_lost = none_held.reported.is_empty() && !held.reported.is_empty();
    held.verdict == none_held.verdict
        || (every_name_lost
            && none_held.verdict == Verdict::NothingFound
            && matches!(
                held.verdict,
                Verdict::StrongIndicator | Verdict::PotentiallyUnwanted
            ))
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

fn produced_short_length(failure: &str) -> Option<u64> {
    let rest = failure.strip_prefix(PRODUCED_SHORT_START)?;
    let (_, rest) = rest.split_once(PRODUCED_SHORT_MIDDLE)?;
    rest.strip_suffix(PRODUCED_SHORT_END)?.parse().ok()
}

fn is_vba_project_text(sighting: &Sighting) -> bool {
    sighting.kind == ObjectKind::Script && sighting.within == ObjectKind::Ole2
}

fn is_a_part_of_a_pdf(sighting: &Sighting) -> bool {
    sighting.ancestors.first() == Some(&ObjectKind::Pdf)
}

fn is_a_fact_of_a_pdf(sighting: &Sighting) -> bool {
    sighting.within == ObjectKind::Pdf && matches!(sighting.sight, Sight::Fact(_))
}

fn is_the_pdf_holding(part: &Sighting, sighting: &Sighting) -> bool {
    sighting.within == ObjectKind::Pdf
        && sighting.depth.saturating_add(1) == part.depth
        && part.ancestors.get(1..) == Some(sighting.ancestors.as_slice())
}

fn a_script_was_seen_in_the_pdf_holding(held: &[Sighting], part: &Sighting) -> bool {
    held.iter().any(|sighting| {
        matches!(sighting.sight, Sight::Fact(Fact::Script(_))) && is_the_pdf_holding(part, sighting)
    })
}

fn is_inside_the_object(object: &Sighting, sighting: &Sighting) -> bool {
    let object_and_its_holders: Vec<ObjectKind> = std::iter::once(object.within)
        .chain(object.ancestors.iter().copied())
        .collect();
    let a_view_of_it = sighting.within == object.within && sighting.ancestors == object.ancestors;
    sighting.depth > object.depth
        && (a_view_of_it || sighting.ancestors.ends_with(&object_and_its_holders))
}

fn is_inside_the_outermost_pdf_holding(part: &Sighting, sighting: &Sighting) -> bool {
    let pdfs_around_the_part = part
        .ancestors
        .iter()
        .take_while(|kind| **kind == ObjectKind::Pdf)
        .count();
    let Some(outermost_and_its_holders) = pdfs_around_the_part
        .checked_sub(1)
        .and_then(|outermost| part.ancestors.get(outermost..))
    else {
        return false;
    };
    let holders_of_the_outermost = outermost_and_its_holders.get(1..).unwrap_or_default();
    let is_the_outermost_itself =
        sighting.within == ObjectKind::Pdf && sighting.ancestors == holders_of_the_outermost;
    is_the_outermost_itself || sighting.ancestors.ends_with(outermost_and_its_holders)
}

#[cfg(test)]
mod tests {
    use debar_formats::{Fact, ScriptLanguage};
    use debar_image::ObjectKind;
    use debar_scan::{ContentRead, MatchedContent, ScanEnding, Sight, Sighting, Verdict};

    use super::a_known_defect_explains;

    const PDF: ObjectKind = ObjectKind::Pdf;
    const ZIP: ObjectKind = ObjectKind::Zip;
    const UNTYPED: ObjectKind = ObjectKind::Untyped;
    const STREAM_LENGTH: u64 = 70_000;

    fn matched(depth: u32, ancestors: &[ObjectKind], within: ObjectKind, length: u64) -> Sighting {
        Sighting {
            depth,
            ancestors: ancestors.to_vec(),
            within,
            kind: within,
            sight: Sight::Matched {
                matched_as: within,
                length,
                reads: vec![ContentRead {
                    offset: 0,
                    length,
                    sha256: [u8::try_from(depth).unwrap_or(0); 32],
                }],
            },
        }
    }

    fn script_fact(depth: u32, ancestors: &[ObjectKind]) -> Sighting {
        Sighting {
            depth,
            ancestors: ancestors.to_vec(),
            within: PDF,
            kind: PDF,
            sight: Sight::Fact(Fact::Script(ScriptLanguage::JavaScript)),
        }
    }

    fn scanned(seen: Vec<Sighting>, ending: ScanEnding) -> MatchedContent {
        MatchedContent {
            seen,
            verdict: Verdict::NothingFound,
            reported: Vec::new(),
            limits: Vec::new(),
            ending,
        }
    }

    fn complete(seen: Vec<Sighting>) -> MatchedContent {
        scanned(seen, ScanEnding::Complete)
    }

    fn produced_short() -> ScanEnding {
        ScanEnding::Incomplete(format!(
            "content produced again ended after 65536 of its {STREAM_LENGTH} bytes"
        ))
    }

    #[test]
    fn a_script_part_of_a_pdf_inside_a_zip_dropped_with_none_held_is_a_known_defect() {
        let zip = matched(0, &[], ZIP, 7);
        let pdf = matched(1, &[ZIP], PDF, 7);
        let script = matched(2, &[PDF, ZIP], UNTYPED, 7);
        let fact = script_fact(1, &[ZIP]);

        assert!(a_known_defect_explains(
            &complete(vec![zip.clone(), pdf.clone(), script, fact.clone()]),
            &complete(vec![zip, pdf, fact]),
        ));
    }

    #[test]
    fn a_zip_member_inside_a_pdf_attachment_dropped_with_none_held_is_not_a_known_defect() {
        let pdf = matched(0, &[], PDF, 7);
        let attachment = matched(1, &[PDF], ZIP, 7);
        let member = matched(2, &[ZIP, PDF], UNTYPED, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![pdf.clone(), attachment.clone(), member]),
            &complete(vec![pdf, attachment]),
        ));
    }

    #[test]
    fn a_part_of_a_pdf_without_a_script_dropped_with_none_held_is_not_a_known_defect() {
        let pdf = matched(0, &[], PDF, 7);
        let stream = matched(1, &[PDF], UNTYPED, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![pdf.clone(), stream]),
            &complete(vec![pdf]),
        ));
    }

    #[test]
    fn what_lies_inside_a_dropped_pdf_part_is_dropped_with_it() {
        let pdf = matched(0, &[], PDF, 7);
        let part = matched(1, &[PDF], ZIP, 7);
        let member = matched(2, &[ZIP, PDF], UNTYPED, 7);
        let fact = script_fact(0, &[]);

        assert!(a_known_defect_explains(
            &complete(vec![pdf.clone(), part, member, fact.clone()]),
            &complete(vec![pdf, fact]),
        ));
    }

    #[test]
    fn a_view_of_a_dropped_pdf_part_is_dropped_with_it() {
        let pdf = matched(0, &[], PDF, 7);
        let script = matched(1, &[PDF], UNTYPED, 7);
        let view = Sighting {
            depth: 2,
            kind: ObjectKind::Text,
            ..script.clone()
        };
        let fact = script_fact(0, &[]);

        assert!(a_known_defect_explains(
            &complete(vec![pdf.clone(), script, view, fact.clone()]),
            &complete(vec![pdf, fact]),
        ));
    }

    #[test]
    fn a_stop_on_a_stream_of_a_pdf_inside_a_pdf_may_lose_the_rest_of_both() {
        let outer = matched(0, &[], PDF, 7);
        let inner = matched(1, &[PDF], PDF, 7);
        let stream = matched(2, &[PDF, PDF], UNTYPED, STREAM_LENGTH);
        let later_in_the_outer = matched(1, &[PDF], UNTYPED, 7);
        let outer_fact = script_fact(0, &[]);

        assert!(a_known_defect_explains(
            &complete(vec![
                outer.clone(),
                inner.clone(),
                stream,
                later_in_the_outer,
                outer_fact,
            ]),
            &scanned(vec![outer, inner], produced_short()),
        ));
    }

    #[test]
    fn a_stop_that_loses_what_follows_the_pdf_is_not_a_known_defect() {
        let zip = matched(0, &[], ZIP, 7);
        let pdf = matched(1, &[ZIP], PDF, 7);
        let stream = matched(2, &[PDF, ZIP], UNTYPED, STREAM_LENGTH);
        let next_member = matched(1, &[ZIP], UNTYPED, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![zip.clone(), pdf.clone(), stream, next_member]),
            &scanned(vec![zip, pdf], produced_short()),
        ));
    }

    #[test]
    fn a_stop_on_any_other_short_read_is_not_a_known_defect() {
        let pdf = matched(0, &[], PDF, 7);
        let stream = matched(1, &[PDF], UNTYPED, STREAM_LENGTH);
        let short_read = ScanEnding::Incomplete(format!(
            "a read of 131072 bytes at 0 reaches beyond the {STREAM_LENGTH} bytes of the object"
        ));

        assert!(!a_known_defect_explains(
            &complete(vec![pdf.clone(), stream]),
            &scanned(vec![pdf], short_read),
        ));
    }

    #[test]
    fn a_verdict_lost_with_some_names_still_reported_is_not_a_known_defect() {
        let pdf = matched(0, &[], PDF, 7);
        let script = matched(1, &[PDF], UNTYPED, 7);
        let alert = Sighting {
            sight: Sight::Alert("Test.Script".to_owned()),
            ..script.clone()
        };
        let fact = script_fact(0, &[]);
        let mut held = complete(vec![pdf.clone(), script, alert, fact.clone()]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Other".to_owned(), "Test.Script".to_owned()];
        let mut none_held = complete(vec![pdf, fact]);
        none_held.reported = vec!["Test.Other".to_owned()];

        assert!(!a_known_defect_explains(&held, &none_held));
    }
}
