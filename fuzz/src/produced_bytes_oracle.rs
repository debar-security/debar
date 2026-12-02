use debar_formats::{Fact, Limit};
use debar_image::ObjectKind;
use debar_scan::{
    DEFAULT_MOST_PRODUCED_BYTES_HELD, Facts, Limits, MatchedContent, Matching, ObjectObserver,
    ScanEnding, ScanReport, ScanSettings, Sight, Sighting, Verdict, matched_content,
};

const NONE_HELD: u64 = 0;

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
    let explains = |(limit, named_before): &(&Sighting, usize), index: usize| {
        held.seen.get(index).is_some_and(|sighting| {
            is_left_out_of(limit, sighting)
                && in_the_same_object(&held.seen, limit, *named_before, index)
        })
    };
    let every_loss_explained = lost
        .iter()
        .all(|index| named.iter().any(|limit| explains(limit, *index)));
    let every_limit_explains_a_loss = named
        .iter()
        .all(|limit| lost.iter().any(|index| explains(limit, *index)));
    if lost.is_empty() || !every_loss_explained || !every_limit_explains_a_loss {
        return false;
    }
    let lost: Vec<&Sighting> = lost
        .iter()
        .filter_map(|index| held.seen.get(*index))
        .collect();
    report_differs_only_by(
        held,
        none_held,
        &lost,
        objects_naming_the_limit(&held.seen, &named),
    )
}

fn objects_naming_the_limit(held: &[Sighting], named: &[(&Sighting, usize)]) -> usize {
    named
        .iter()
        .enumerate()
        .filter(|(at, (limit, named_before))| {
            !named
                .get(..*at)
                .unwrap_or_default()
                .iter()
                .any(|(earlier, earlier_named_before)| {
                    is_the_same_object(earlier, limit)
                        && in_the_same_object(held, limit, *earlier_named_before, *named_before)
                })
        })
        .count()
}

fn is_left_out_of(limit: &Sighting, sighting: &Sighting) -> bool {
    match limit.within {
        ObjectKind::Ole2 => is_vba_project_text_of(limit, sighting),
        ObjectKind::Pdf => {
            is_an_object_stream_object_of(limit, sighting) || is_a_script_fact_of(limit, sighting)
        }
        _ => false,
    }
}

fn is_vba_project_text_of(ole2: &Sighting, sighting: &Sighting) -> bool {
    sighting.kind == ObjectKind::Script
        && sighting.within == ObjectKind::Ole2
        && sighting.depth > ole2.depth
        && sighting.ancestors == ole2.ancestors
}

fn is_an_object_stream_object_of(pdf: &Sighting, sighting: &Sighting) -> bool {
    matches!(
        sighting.sight,
        Sight::Matched { .. } | Sight::Hashed(_) | Sight::Alert(_)
    ) && sighting.depth > pdf.depth
        && sighting.ancestors.first() == Some(&ObjectKind::Pdf)
        && sighting.ancestors.get(1..) == Some(pdf.ancestors.as_slice())
        && !is_a_view_of_a_producer_inside(pdf, sighting)
}

fn is_a_view_of_a_producer_inside(pdf: &Sighting, sighting: &Sighting) -> bool {
    sighting.depth > pdf.depth.saturating_add(1)
        && matches!(sighting.within, ObjectKind::Ole2 | ObjectKind::Pdf)
}

fn is_a_script_fact_of(pdf: &Sighting, sighting: &Sighting) -> bool {
    matches!(sighting.sight, Sight::Fact(Fact::Script(_))) && is_the_same_object(sighting, pdf)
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

fn report_differs_only_by(
    held: &MatchedContent,
    none_held: &MatchedContent,
    lost: &[&Sighting],
    objects_naming_the_held_bytes_limit: usize,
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
    let held_bytes_limits = |limits: &[Limit]| {
        limits
            .iter()
            .filter(|limit| **limit == Limit::MostProducedBytesHeld)
            .count()
    };
    let mut named_only_with_none_held = held_bytes_limits(&none_held.limits)
        .saturating_sub(held_bytes_limits(&held.limits))
        .min(objects_naming_the_held_bytes_limit);
    let none_held_limits: Vec<Limit> = none_held
        .limits
        .iter()
        .copied()
        .filter(|limit| {
            let named_by_an_object =
                *limit == Limit::MostProducedBytesHeld && named_only_with_none_held > 0;
            if named_by_an_object {
                named_only_with_none_held = named_only_with_none_held.saturating_sub(1);
            }
            !named_by_an_object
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
    let mut lost_not_yet_used = lost.to_vec();
    for item in held {
        if let Some(at) = not_yet_found.iter().position(|found| *found == item) {
            not_yet_found.remove(at);
        } else if let Some(at) = lost_not_yet_used.iter().position(|lost| *lost == item) {
            lost_not_yet_used.remove(at);
        } else {
            return false;
        }
    }
    not_yet_found.is_empty()
}

fn is_the_held_bytes_limit(sighting: &Sighting) -> bool {
    sighting.sight == Sight::Limit(Limit::MostProducedBytesHeld)
}

fn is_the_same_object(sighting: &Sighting, other: &Sighting) -> bool {
    sighting.within == other.within
        && sighting.depth == other.depth
        && sighting.ancestors == other.ancestors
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
    fn an_archive_left_out_where_an_ole2_names_the_held_bytes_limit_is_not_a_known_defect() {
        let archive = matched(1, &[OLE2], ZIP, 7);
        let member = matched(2, &[ZIP, OLE2], TEXT, 7);
        let stream = matched(1, &[OLE2], ObjectKind::BinaryData, 7);
        let document = matched(0, &[], OLE2, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![
                archive,
                member,
                vba_project_text(),
                stream.clone(),
                document.clone(),
            ]),
            &held_bytes_reached(vec![held_bytes_named(0, &[], OLE2), stream, document]),
        ));
    }

    #[test]
    fn what_lies_inside_a_part_of_a_pdf_that_names_the_held_bytes_limit_is_not_a_known_defect() {
        let pdf = matched(0, &[], PDF, 7);
        let attachment = matched(1, &[PDF], ZIP, 7);
        let member = matched(2, &[ZIP, PDF], TEXT, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![
                pdf.clone(),
                attachment.clone(),
                member,
                script_fact(0, &[]),
            ]),
            &held_bytes_reached(vec![pdf, held_bytes_named(0, &[], PDF), attachment]),
        ));
    }

    #[test]
    fn a_fact_other_than_a_script_left_out_where_a_pdf_names_the_held_bytes_limit_is_not_a_known_defect()
     {
        let pdf = matched(0, &[], PDF, 7);
        let action = Sighting {
            sight: Sight::Fact(Fact::ExternalLink),
            ..script_fact(0, &[])
        };

        assert!(!a_known_defect_explains(
            &complete(vec![pdf.clone(), action]),
            &held_bytes_reached(vec![pdf, held_bytes_named(0, &[], PDF)]),
        ));
    }

    #[test]
    fn a_changed_sighting_is_never_a_known_defect() {
        let document = matched(0, &[], OLE2, 7);
        let changed = Sighting {
            kind: ObjectKind::Script,
            ..matched(1, &[], OLE2, 8)
        };

        assert!(!a_known_defect_explains(
            &complete(vec![vba_project_text(), document.clone()]),
            &held_bytes_reached(vec![held_bytes_named(0, &[], OLE2), changed, document]),
        ));
    }

    #[test]
    fn a_loss_is_charged_to_the_object_it_belongs_to_when_sightings_repeat() {
        let in_the_zip = |sighting: Sighting| Sighting {
            depth: sighting.depth + 1,
            ancestors: [sighting.ancestors.as_slice(), &[ZIP]].concat(),
            ..sighting
        };
        let text = in_the_zip(vba_project_text());
        let naming = in_the_zip(matched(0, &[], OLE2, 7));
        let silent = in_the_zip(matched(0, &[], OLE2, 8));

        assert!(!a_known_defect_explains(
            &complete(vec![
                text.clone(),
                naming.clone(),
                text.clone(),
                silent.clone()
            ]),
            &held_bytes_reached(vec![
                held_bytes_named(1, &[ZIP], OLE2),
                text,
                naming,
                silent,
            ]),
        ));
    }

    #[test]
    fn a_verdict_lost_with_some_names_still_reported_is_not_a_known_defect() {
        let text = vba_project_text();
        let alert = Sighting {
            sight: Sight::Alert("Test.Macro".to_owned()),
            ..text.clone()
        };
        let document = matched(0, &[], OLE2, 7);
        let mut held = complete(vec![text, alert, document.clone()]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Other".to_owned(), "Test.Macro".to_owned()];
        let mut none_held = held_bytes_reached(vec![held_bytes_named(0, &[], OLE2), document]);
        none_held.reported = vec!["Test.Other".to_owned()];

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_fact_of_a_part_left_out_where_a_pdf_names_the_held_bytes_limit_is_not_a_known_defect() {
        let pdf = matched(0, &[], PDF, 7);
        let part = matched(1, &[PDF], TEXT, 17);
        let its_fact = Sighting {
            sight: Sight::Fact(Fact::ExternalLink),
            ..part.clone()
        };

        assert!(!a_known_defect_explains(
            &complete(vec![pdf.clone(), part, its_fact, script_fact(0, &[])]),
            &held_bytes_reached(vec![pdf, held_bytes_named(0, &[], PDF)]),
        ));
    }

    #[test]
    fn any_part_of_a_pdf_that_names_the_held_bytes_limit_may_be_left_out_since_kinds_cannot_tell_an_object_stream_object_apart()
     {
        let pdf = matched(0, &[], PDF, 7);
        let page_stream = matched(1, &[PDF], TEXT, 999);
        let object = matched(1, &[PDF], TEXT, 17);

        assert!(a_known_defect_explains(
            &complete(vec![pdf.clone(), page_stream, object, script_fact(0, &[])]),
            &held_bytes_reached(vec![pdf, held_bytes_named(0, &[], PDF)]),
        ));
    }

    #[test]
    fn one_lost_alert_explains_one_lost_report_not_two() {
        let text = vba_project_text();
        let alert = Sighting {
            sight: Sight::Alert("Test.Macro".to_owned()),
            ..text.clone()
        };
        let document = matched(0, &[], OLE2, 7);
        let mut held = complete(vec![text, alert, document.clone()]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Macro".to_owned(), "Test.Macro".to_owned()];
        let none_held = held_bytes_reached(vec![held_bytes_named(0, &[], OLE2), document]);

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_held_bytes_limit_named_by_an_object_whose_loss_it_explains_nothing_is_not_a_known_defect()
    {
        let pdf = matched(0, &[], PDF, 7);
        let archive = matched(0, &[], ZIP, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![pdf.clone(), script_fact(0, &[]), archive.clone()]),
            &held_bytes_reached(vec![
                pdf,
                held_bytes_named(0, &[], PDF),
                archive,
                held_bytes_named(0, &[], ZIP),
            ]),
        ));
    }

    #[test]
    fn vba_text_of_an_ole2_in_a_pdf_left_out_where_the_ole2_names_the_held_bytes_limit_is_a_known_defect()
     {
        let pdf = matched(0, &[], PDF, 7);
        let document = matched(1, &[PDF], OLE2, 7);

        assert!(a_known_defect_explains(
            &complete(vec![
                pdf.clone(),
                vba_project_text_of_an_ole2_in(&[PDF]),
                document.clone(),
            ]),
            &held_bytes_reached(vec![pdf, held_bytes_named(1, &[PDF], OLE2), document]),
        ));
    }

    #[test]
    fn a_pdf_s_held_bytes_limit_does_not_borrow_the_loss_of_an_ole2_inside_it() {
        let pdf = matched(0, &[], PDF, 7);
        let document = matched(1, &[PDF], OLE2, 7);

        assert!(!a_known_defect_explains(
            &complete(vec![
                pdf.clone(),
                vba_project_text_of_an_ole2_in(&[PDF]),
                document.clone(),
            ]),
            &held_bytes_reached(vec![
                pdf,
                held_bytes_named(0, &[], PDF),
                held_bytes_named(1, &[PDF], OLE2),
                document,
            ]),
        ));
    }

    #[test]
    fn a_second_pdf_naming_the_held_bytes_limit_without_a_loss_of_its_own_is_not_a_known_defect() {
        let zip = matched(0, &[], ZIP, 7);
        let naming = matched(1, &[ZIP], PDF, 7);
        let idle = matched(1, &[ZIP], PDF, 8);

        assert!(!a_known_defect_explains(
            &complete(vec![
                zip.clone(),
                naming.clone(),
                matched(2, &[PDF, ZIP], TEXT, 17),
                script_fact(1, &[ZIP]),
                idle.clone(),
            ]),
            &held_bytes_reached(vec![
                zip,
                naming,
                held_bytes_named(1, &[ZIP], PDF),
                idle,
                held_bytes_named(1, &[ZIP], PDF),
            ]),
        ));
    }

    #[test]
    fn one_pdf_naming_the_held_bytes_limit_once_per_object_stream_is_one_object() {
        let pdf = matched(0, &[], PDF, 7);
        let stream = matched(1, &[PDF], TEXT, 64);

        assert!(a_known_defect_explains(
            &complete(vec![
                pdf.clone(),
                stream.clone(),
                matched(1, &[PDF], TEXT, 17),
                script_fact(0, &[]),
            ]),
            &held_bytes_reached(vec![
                pdf,
                held_bytes_named(0, &[], PDF),
                stream,
                held_bytes_named(0, &[], PDF),
            ]),
        ));
    }

    #[test]
    fn a_second_object_naming_the_held_bytes_limit_beside_one_the_held_scan_reports_is_a_known_defect()
     {
        let zip = matched(0, &[], ZIP, 7);
        let reaching = matched(1, &[ZIP], OLE2, 7);
        let naming = matched(1, &[ZIP], OLE2, 8);
        let mut held = complete(vec![
            zip.clone(),
            held_bytes_named(1, &[ZIP], OLE2),
            reaching.clone(),
            vba_project_text_of_an_ole2_in(&[ZIP]),
            naming.clone(),
        ]);
        held.limits = vec![Limit::MostProducedBytesHeld];
        let mut none_held = held_bytes_reached(vec![
            zip,
            held_bytes_named(1, &[ZIP], OLE2),
            reaching,
            held_bytes_named(1, &[ZIP], OLE2),
            naming,
        ]);
        none_held.limits = vec![Limit::MostProducedBytesHeld, Limit::MostProducedBytesHeld];

        assert!(a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn more_held_bytes_limits_reported_than_objects_naming_it_is_not_a_known_defect() {
        let document = matched(0, &[], OLE2, 7);
        let mut none_held =
            held_bytes_reached(vec![held_bytes_named(0, &[], OLE2), document.clone()]);
        none_held.limits = vec![Limit::MostProducedBytesHeld, Limit::MostProducedBytesHeld];

        assert!(!a_known_defect_explains(
            &complete(vec![vba_project_text(), document]),
            &none_held,
        ));
    }

    fn vba_project_text_of_an_ole2_in(ancestors: &[ObjectKind]) -> Sighting {
        Sighting {
            kind: ObjectKind::Script,
            ..matched(2, ancestors, OLE2, 7)
        }
    }
}
