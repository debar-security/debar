use debar_formats::Limit;
use debar_image::ObjectKind;
use debar_scan::{
    DEFAULT_MOST_PRODUCED_BYTES_HELD, Facts, Limits, MatchedContent, Matching, ObjectObserver,
    ScanEnding, ScanReport, ScanSettings, Sight, Sighting, Verdict, matched_content,
};

const NONE_HELD: u64 = 0;
const ALLOWANCE_SPENT_START: &str = "scanning read more than the ";
const ALLOWANCE_SPENT_END: &str = " bytes this scan is allowed to read";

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
        && is_the_read_allowance_spent(failure)
    {
        return stopped_on_the_read_allowance(held, none_held);
    }
    left_out_and_named(held, none_held)
}

fn left_out_and_named(held: &MatchedContent, none_held: &MatchedContent) -> bool {
    let ends_on_the_limit =
        held.ending == ScanEnding::Complete && none_held.ending == ScanEnding::LimitReached;
    if held.ending != none_held.ending && !ends_on_the_limit {
        return false;
    }
    let mut named: Vec<(&Sighting, usize)> = Vec::new();
    let mut lost: Vec<usize> = Vec::new();
    let mut found = 0usize;
    for (index, sighting) in held.seen.iter().enumerate() {
        while let Some(next) = none_held.seen.get(found)
            && next != sighting
            && is_the_held_bytes_limit(next)
        {
            named.push((next, index));
            found = found.saturating_add(1);
        }
        if none_held.seen.get(found) == Some(sighting) {
            found = found.saturating_add(1);
        } else {
            lost.push(index);
        }
    }
    for left in none_held.seen.get(found..).unwrap_or_default() {
        if !is_the_held_bytes_limit(left) {
            return false;
        }
        named.push((left, held.seen.len()));
    }
    let left_out_of_a_named_object = |index: usize| {
        named.iter().any(|(limit, named_before)| {
            held.seen.get(index).is_some_and(|sighting| {
                is_left_out_of(limit, sighting)
                    && in_the_same_object(&held.seen, limit, *named_before, index)
            })
        })
    };
    if lost.is_empty() || !lost.iter().all(|index| left_out_of_a_named_object(*index)) {
        return false;
    }
    let lost: Vec<&Sighting> = lost
        .iter()
        .filter_map(|index| held.seen.get(*index))
        .collect();
    report_differs_only_by(held, none_held, &lost, !named.is_empty())
}

fn is_left_out_of(limit: &Sighting, sighting: &Sighting) -> bool {
    let a_fact_of_it =
        matches!(sighting.sight, Sight::Fact(_)) && is_the_same_object(sighting, limit);
    a_fact_of_it || is_inside_the_object(limit, sighting)
}

fn in_the_same_object(
    held: &[Sighting],
    limit: &Sighting,
    named_before: usize,
    lost: usize,
) -> bool {
    let between = if lost >= named_before {
        held.get(named_before..lost)
    } else {
        held.get(lost.saturating_add(1)..named_before)
    };
    between.is_some_and(|between| {
        !between.iter().any(|sighting| {
            sighting.depth < limit.depth
                || (matches!(sighting.sight, Sight::Matched { .. })
                    && is_the_same_object(sighting, limit))
        })
    })
}

fn stopped_on_the_read_allowance(held: &MatchedContent, none_held: &MatchedContent) -> bool {
    let stopped_at = none_held.seen.len();
    let lost: Vec<&Sighting> = held
        .seen
        .get(stopped_at..)
        .unwrap_or_default()
        .iter()
        .collect();
    !matches!(held.ending, ScanEnding::Incomplete(_))
        && held.seen.get(..stopped_at) == Some(none_held.seen.as_slice())
        && report_differs_only_by(held, none_held, &lost, false)
}

fn report_differs_only_by(
    held: &MatchedContent,
    none_held: &MatchedContent,
    lost: &[&Sighting],
    held_bytes_named: bool,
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
    let none_held_limits: Vec<Limit> = none_held
        .limits
        .iter()
        .copied()
        .filter(|limit| {
            !(held_bytes_named
                && *limit == Limit::MostProducedBytesHeld
                && !held.limits.contains(limit))
        })
        .collect();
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
        only_these_extra(held.limits.iter().copied(), &none_held_limits, &lost_limits);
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

fn is_the_read_allowance_spent(failure: &str) -> bool {
    failure
        .strip_prefix(ALLOWANCE_SPENT_START)
        .and_then(|rest| rest.strip_suffix(ALLOWANCE_SPENT_END))
        .is_some_and(|allowance| allowance.parse::<u64>().is_ok())
}

fn is_the_held_bytes_limit(sighting: &Sighting) -> bool {
    sighting.sight == Sight::Limit(Limit::MostProducedBytesHeld)
}

fn is_the_same_object(sighting: &Sighting, other: &Sighting) -> bool {
    sighting.within == other.within
        && sighting.depth == other.depth
        && sighting.ancestors == other.ancestors
}

fn is_inside_the_object(object: &Sighting, sighting: &Sighting) -> bool {
    let object_and_its_holders: Vec<ObjectKind> = std::iter::once(object.within)
        .chain(object.ancestors.iter().copied())
        .collect();
    let a_view_of_it = sighting.within == object.within && sighting.ancestors == object.ancestors;
    sighting.depth > object.depth
        && (a_view_of_it || sighting.ancestors.ends_with(&object_and_its_holders))
}

#[cfg(test)]
mod tests {
    use debar_formats::{Fact, Limit, ScriptLanguage};
    use debar_image::ObjectKind;
    use debar_scan::{ContentRead, MatchedContent, ScanEnding, Sight, Sighting, Verdict};

    use super::a_known_defect_explains;

    const OLE2: ObjectKind = ObjectKind::Ole2;
    const PDF: ObjectKind = ObjectKind::Pdf;
    const ZIP: ObjectKind = ObjectKind::Zip;
    const TEXT: ObjectKind = ObjectKind::Text;
    const BZIP2: ObjectKind = ObjectKind::Bzip2;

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

    fn vba_project_text() -> Sighting {
        Sighting {
            kind: ObjectKind::Script,
            ..matched(1, &[], OLE2, 7)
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

    fn held_bytes_named(depth: u32, ancestors: &[ObjectKind], within: ObjectKind) -> Sighting {
        Sighting {
            depth,
            ancestors: ancestors.to_vec(),
            within,
            kind: within,
            sight: Sight::Limit(Limit::MostProducedBytesHeld),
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

    fn held_bytes_reached(seen: Vec<Sighting>) -> MatchedContent {
        MatchedContent {
            limits: vec![Limit::MostProducedBytesHeld],
            ..scanned(seen, ScanEnding::LimitReached)
        }
    }

    fn read_allowance_spent(seen: Vec<Sighting>) -> MatchedContent {
        scanned(
            seen,
            ScanEnding::Incomplete(
                "scanning read more than the 3355443200 bytes this scan is allowed to read"
                    .to_owned(),
            ),
        )
    }

    #[test]
    fn vba_project_text_left_out_where_the_ole2_names_the_held_bytes_limit_is_a_known_defect() {
        let stream = matched(1, &[OLE2], ObjectKind::BinaryData, 7);
        let document = matched(0, &[], OLE2, 7);

        assert!(a_known_defect_explains(
            &complete(vec![vba_project_text(), stream.clone(), document.clone()]),
            &held_bytes_reached(vec![held_bytes_named(0, &[], OLE2), stream, document]),
        ));
    }

    #[test]
    fn content_left_out_where_nothing_names_the_held_bytes_limit_is_not_a_known_defect() {
        let document = matched(0, &[], OLE2, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![vba_project_text(), document.clone()]),
            &complete(vec![document]),
        ));
    }

    #[test]
    fn a_pdf_object_and_script_fact_left_out_where_the_pdf_names_the_held_bytes_limit_is_a_known_defect()
     {
        let pdf = matched(0, &[], PDF, 7);
        let stream = matched(1, &[PDF], TEXT, 64);
        let object = matched(1, &[PDF], TEXT, 17);
        let view = matched(2, &[PDF], TEXT, 17);

        assert!(a_known_defect_explains(
            &complete(vec![
                pdf.clone(),
                stream.clone(),
                object,
                view,
                script_fact(0, &[]),
            ]),
            &held_bytes_reached(vec![pdf, held_bytes_named(0, &[], PDF), stream]),
        ));
    }

    #[test]
    fn a_limit_named_by_one_pdf_does_not_excuse_what_a_sibling_pdf_leaves_out() {
        let zip = matched(0, &[], ZIP, 7);
        let naming = matched(1, &[ZIP], PDF, 7);
        let sibling = matched(1, &[ZIP], PDF, 8);
        let its_object = matched(2, &[PDF, ZIP], TEXT, 9);

        assert!(!a_known_defect_explains(
            &complete(vec![
                zip.clone(),
                naming.clone(),
                sibling.clone(),
                its_object,
                script_fact(1, &[ZIP]),
            ]),
            &held_bytes_reached(vec![zip, naming, held_bytes_named(1, &[ZIP], PDF), sibling]),
        ));
    }

    #[test]
    fn a_zip_member_left_out_where_a_pdf_names_the_held_bytes_limit_is_not_a_known_defect() {
        let pdf = matched(0, &[], PDF, 7);
        let member = matched(1, &[ZIP], TEXT, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![pdf.clone(), member]),
            &held_bytes_reached(vec![pdf, held_bytes_named(0, &[], PDF)]),
        ));
    }

    #[test]
    fn a_stop_on_the_read_allowance_that_sees_the_same_up_to_it_is_a_known_defect() {
        let archive = matched(0, &[], BZIP2, 7);
        let member = matched(1, &[BZIP2], TEXT, 7);

        assert!(a_known_defect_explains(
            &complete(vec![archive.clone(), member]),
            &read_allowance_spent(vec![archive]),
        ));
    }

    #[test]
    fn a_stop_on_the_read_allowance_after_the_scans_part_is_not_a_known_defect() {
        let archive = matched(0, &[], BZIP2, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![archive.clone(), matched(1, &[BZIP2], TEXT, 7)]),
            &read_allowance_spent(vec![archive, matched(1, &[BZIP2], TEXT, 8)]),
        ));
    }

    #[test]
    fn a_stop_on_any_other_failure_is_not_a_known_defect() {
        let archive = matched(0, &[], BZIP2, 7);
        let short_read = ScanEnding::Incomplete(
            "a read of 131072 bytes at 0 reaches beyond the 70000 bytes of the object".to_owned(),
        );

        assert!(!a_known_defect_explains(
            &complete(vec![archive.clone(), matched(1, &[BZIP2], TEXT, 70_000)]),
            &scanned(vec![archive], short_read),
        ));
    }

    #[test]
    fn a_verdict_lost_with_some_names_still_reported_is_not_a_known_defect() {
        let archive = matched(0, &[], BZIP2, 7);
        let member = matched(1, &[BZIP2], TEXT, 7);
        let alert = Sighting {
            sight: Sight::Alert("Test.Member".to_owned()),
            ..member.clone()
        };
        let mut held = complete(vec![archive.clone(), member, alert]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Other".to_owned(), "Test.Member".to_owned()];
        let mut none_held = read_allowance_spent(vec![archive]);
        none_held.reported = vec!["Test.Other".to_owned()];

        assert!(!a_known_defect_explains(&held, &none_held));
    }
}
