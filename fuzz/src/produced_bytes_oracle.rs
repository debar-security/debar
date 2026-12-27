use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use debar_formats::{Fact, Limit};
use debar_image::ObjectKind;
use debar_platform::threads::ThreadCount;
use debar_scan::{
    AlertClass, DEFAULT_MOST_PRODUCED_BYTES_HELD, Facts, Limits, MatchedContent, Matching,
    ObjectObserver, ProcessSpill, ScanEnding, ScanReport, ScanSettings, ScanTime, Sight, Sighting,
    SpillOfTheProcess, Verdict, matched_content,
};

use crate::held_bytes_losses::{
    Holder, Seen, Sighted, losses_the_held_bytes_limit_explains, objects_correspond,
};
use crate::scan_time_stop::{
    AlertKind, DerivedEnding, DerivedReport, DerivedVerdict, Noted, ScanTimeStop,
    reads_cut_short_by_the_stop, the_report_sightings_leave,
};

const NONE_HELD: u64 = 0;
const SCAN_TIME: &str = "ScanTime";
const WIDER_SCAN_TIMES_FOR_THE_TOTALS: [u64; 3] = [4, 16, 64];
const SPILL_DIRECTORY: &str = "/tmp";

fn spill_of_the_process() -> &'static Arc<ProcessSpill> {
    static SPILL: OnceLock<Arc<ProcessSpill>> = OnceLock::new();
    SPILL.get_or_init(|| ProcessSpill::in_directory(Path::new(SPILL_DIRECTORY), ThreadCount::ONE))
}

static ONE_RUN_AT_A_TIME_FOR_THE_SPILL_S_ONE_SCAN: Mutex<()> = Mutex::new(());

pub fn seen_alike_however_many_produced_bytes_are_held(
    settings: &ScanSettings<'_>,
    scanning: impl Fn(&ScanSettings<'_>, &mut dyn ObjectObserver) -> ScanReport,
) {
    let _spill_taken = ONE_RUN_AT_A_TIME_FOR_THE_SPILL_S_ONE_SCAN
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let holding =
        |most_produced_bytes_held: Option<u64>, longest_scan: Option<ScanTime>| ScanSettings {
            matching: Matching::EveryMatch,
            facts: Facts::Gathered,
            limits: Limits {
                most_produced_bytes_held,
                longest_scan,
                ..settings.limits
            },
            spill: SpillOfTheProcess(spill_of_the_process()),
            ..*settings
        };
    let scanned_holding = |most_produced_bytes_held: Option<u64>| {
        let settings = holding(most_produced_bytes_held, settings.limits.longest_scan);
        matched_content(|observer| scanning(&settings, observer))
    };
    let probed_within = |most_produced_bytes_held: Option<u64>, longest_scan: ScanTime| {
        let settings = holding(most_produced_bytes_held, Some(longest_scan));
        let mut work_spent = 0;
        let seen = matched_content(|observer| {
            let report = scanning(&settings, observer);
            work_spent = report.work_spent;
            report
        });
        Probe { seen, work_spent }
    };
    let work_spent_within_a_wider_scan_time = |room: u64| {
        let longest_scan = settings.limits.longest_scan?;
        let (held_work_spent, fewer_held_work_spent) =
            work_compared_within_a_wider(longest_scan, |bounded, wider| {
                probed_within(bounded.then_some(room), wider)
            })?;
        Some((longest_scan, held_work_spent, fewer_held_work_spent))
    };
    let the_stop_comes_from_producing_again = |room: u64, stopped: &MatchedContent| {
        a_web_page_was_seen(stopped)
            && work_spent_within_a_wider_scan_time(room).is_some_and(
                |(longest_scan, held_work_spent, fewer_held_work_spent)| {
                    producing_again_crossed_the_scan_time(
                        longest_scan,
                        held_work_spent,
                        fewer_held_work_spent,
                    ) && first_difference(stopped, &scanned_holding(Some(room))).is_none()
                },
            )
    };
    let the_stop_comes_sooner_from_the_spill = |room: u64, stopped: &MatchedContent| {
        let Some(longest_scan) = settings.limits.longest_scan else {
            return false;
        };
        let again = probed_within(Some(room), longest_scan);
        let spent_more_in_all = || {
            work_spent_within_a_wider_scan_time(room).is_some_and(
                |(_, held_work_spent, fewer_held_work_spent)| {
                    fewer_held_work_spent > held_work_spent
                },
            )
        };
        first_difference(stopped, &again.seen).is_none()
            && (spent_more_on_the_bytes_it_read(&again, longest_scan, |longest_scan| {
                probed_within(None, longest_scan)
            }) || spent_more_in_all())
    };
    let unbounded = scanned_holding(None);
    let given = settings
        .limits
        .most_produced_bytes_held
        .filter(|room| ![NONE_HELD, DEFAULT_MOST_PRODUCED_BYTES_HELD].contains(room));
    for room in [
        Some(NONE_HELD),
        Some(DEFAULT_MOST_PRODUCED_BYTES_HELD),
        given,
    ]
    .into_iter()
    .flatten()
    {
        let fewer_held = scanned_holding(Some(room));
        let Some(difference) = first_difference(&unbounded, &fewer_held) else {
            continue;
        };
        assert!(
            a_known_defect_explains(&unbounded, &fewer_held)
                || (room == NONE_HELD
                    && damage_named_once_more_on_the_holder_explains(&unbounded, &fewer_held))
                || (the_scan_work_limit_reached_sooner_explains(&unbounded, &fewer_held)
                    && (the_stop_comes_from_producing_again(room, &fewer_held)
                        || (fewer_held.pages_opened_from_the_spill
                            > unbounded.pages_opened_from_the_spill
                            && the_stop_comes_sooner_from_the_spill(room, &fewer_held))))
                || (both_stopped_by_the_scan_time_the_bounded_sooner(&unbounded, &fewer_held)
                    && the_stop_comes_sooner_from_the_spill(room, &fewer_held)),
            "what a signature sees depends on how many produced bytes are held: {difference}\nunbounded: {unbounded:#?}\nholding {room} bytes: {fewer_held:#?}"
        );
    }
}

struct Probe {
    seen: MatchedContent,
    work_spent: u64,
}

fn spent_more_on_the_bytes_it_read(
    stopped: &Probe,
    longest_scan: ScanTime,
    holding_every_byte_within: impl Fn(ScanTime) -> Probe,
) -> bool {
    let reads_further = |longest_scan: ScanTime| {
        bytes_read(&holding_every_byte_within(longest_scan).seen) > bytes_read(&stopped.seen)
    };
    if !reads_further(longest_scan) {
        return false;
    }
    let on_the_same_bytes =
        holding_every_byte_within(longest_scan_before(longest_scan, reads_further));
    first_difference(&on_the_same_bytes.seen, &stopped.seen).is_none()
        && stopped.work_spent > on_the_same_bytes.work_spent
}

fn longest_scan_before(
    one_that_reads_further: ScanTime,
    reads_further: impl Fn(ScanTime) -> bool,
) -> ScanTime {
    let mut no_further = 0u64;
    let mut further = one_that_reads_further.milliseconds();
    while further.saturating_sub(no_further) > 1 {
        let between = no_further.midpoint(further);
        if reads_further(ScanTime::from_milliseconds(between)) {
            further = between;
        } else {
            no_further = between;
        }
    }
    ScanTime::from_milliseconds(no_further)
}

fn bytes_read(scanned: &MatchedContent) -> u64 {
    scanned
        .seen
        .iter()
        .filter_map(|sighting| match &sighting.sight {
            Sight::Matched { reads, .. } => Some(reads),
            _ => None,
        })
        .flatten()
        .fold(0u64, |bytes, read| bytes.saturating_add(read.length))
}

fn work_compared_within_a_wider(
    longest_scan: ScanTime,
    probed: impl Fn(bool, ScanTime) -> Probe,
) -> Option<(u64, u64)> {
    WIDER_SCAN_TIMES_FOR_THE_TOTALS.iter().find_map(|widening| {
        let wider =
            ScanTime::from_milliseconds(longest_scan.milliseconds().saturating_mul(*widening));
        let held = probed(false, wider);
        if !finished_within_the_scan_time(&held) {
            return None;
        }
        work_compared_by_probes(&held, &probed(true, wider))
    })
}

fn work_compared_by_probes(held: &Probe, fewer_held: &Probe) -> Option<(u64, u64)> {
    let the_same_job_done = match (&held.seen.ending, &fewer_held.seen.ending) {
        (ScanEnding::Complete, ScanEnding::Complete) => true,
        (ScanEnding::LimitReached, ScanEnding::LimitReached)
        | (ScanEnding::Incomplete(_), ScanEnding::Incomplete(_)) => {
            first_difference(&held.seen, &fewer_held.seen).is_none()
        }
        (ScanEnding::Complete | ScanEnding::LimitReached | ScanEnding::Incomplete(_), _) => false,
    };
    (finished_within_the_scan_time(held)
        && finished_within_the_scan_time(fewer_held)
        && the_same_job_done)
        .then_some((held.work_spent, fewer_held.work_spent))
}

fn finished_within_the_scan_time(probe: &Probe) -> bool {
    !probe.seen.limits.contains(&Limit::ScanTime)
}

fn first_difference(held: &MatchedContent, none_held: &MatchedContent) -> Option<String> {
    held.first_difference_from(none_held).or_else(|| {
        let kept: Vec<(usize, usize)> = (0..held.seen.len().min(none_held.seen.len()))
            .map(|index| (index, index))
            .collect();
        objects_correspond(&sighted(&held.seen), &sighted(&none_held.seen), &kept).err()
    })
}

fn sighted(seen: &[Sighting]) -> Vec<Sighted> {
    seen.iter().map(as_sighted).collect()
}

fn a_known_defect_explains(held: &MatchedContent, none_held: &MatchedContent) -> bool {
    let ends_on_the_limit =
        held.ending == ScanEnding::Complete && none_held.ending == ScanEnding::LimitReached;
    if held.ending != none_held.ending && !ends_on_the_limit {
        return false;
    }
    let Ok(losses) = losses_the_held_bytes_limit_explains(
        &sighted(&held.seen),
        &sighted(&none_held.seen),
        |index, found| {
            matches!(
                (held.seen.get(index), none_held.seen.get(found)),
                (Some(here), Some(there)) if here.seen_alike(there)
            )
        },
    ) else {
        return false;
    };
    let lost: Vec<&Sighting> = losses
        .lost
        .iter()
        .filter_map(|index| held.seen.get(*index))
        .collect();
    report_differs_only_by(held, none_held, &lost, losses.objects_adding_the_limit)
}

fn damage_named_once_more_on_the_holder_explains(
    held: &MatchedContent,
    none_held: &MatchedContent,
) -> bool {
    let damage_is_named =
        |sighting: &Sighting| matches!(sighting.sight, Sight::Limit(Limit::DamagedStructure));
    let Some(at) = none_held
        .seen
        .iter()
        .enumerate()
        .position(|(index, there)| {
            held.seen
                .get(index)
                .is_none_or(|here| !here.seen_alike(there))
        })
    else {
        return false;
    };
    let mut without_it = none_held.clone();
    let once_more = without_it.seen.remove(at);
    let a_part_names_it_already = none_held
        .seen
        .iter()
        .take(at)
        .any(|sighting| damage_is_named(sighting) && sighting.parent == Some(once_more.object));
    let Some(in_the_report) = without_it
        .limits
        .iter()
        .rposition(|limit| *limit == Limit::DamagedStructure)
    else {
        return false;
    };
    without_it.limits.remove(in_the_report);
    damage_is_named(&once_more)
        && a_part_names_it_already
        && first_difference(held, &without_it).is_none()
}

fn the_scan_work_limit_reached_sooner_explains(
    held: &MatchedContent,
    fewer_held: &MatchedContent,
) -> bool {
    let Some((
        Sighting {
            object: stopped_in,
            sight: Sight::Limit(Limit::ScanTime),
            ..
        },
        before_the_stop,
    )) = fewer_held.seen.split_last()
    else {
        return false;
    };
    let kept: Vec<(usize, usize)> = (0..before_the_stop.len())
        .map(|index| (index, index))
        .collect();
    let all_noted = |seen: &[Sighting]| seen.iter().map(noted).collect::<Vec<_>>();
    let the_report_the_held_sightings_leave =
        the_report_sightings_leave(&all_noted(&held.seen), None);
    let the_report_the_stop_leaves = the_report_sightings_leave(
        &all_noted(before_the_stop),
        Some(ScanTimeStop {
            limit: SCAN_TIME,
            object: stopped_in.0,
        }),
    );
    !held.limits.contains(&Limit::ScanTime)
        && fewer_held.ending == ScanEnding::LimitReached
        && seen_alike_up_to_the_stop(&held.seen, before_the_stop)
        && objects_correspond(&sighted(&held.seen), &sighted(before_the_stop), &kept).is_ok()
        && reports(held, &the_report_the_held_sightings_leave)
        && reports(fewer_held, &the_report_the_stop_leaves)
}

fn both_stopped_by_the_scan_time_the_bounded_sooner(
    held: &MatchedContent,
    fewer_held: &MatchedContent,
) -> bool {
    let (Some((held_stop, held_before)), Some((fewer_held_stop, fewer_held_before))) =
        (held.seen.split_last(), fewer_held.seen.split_last())
    else {
        return false;
    };
    let (Some((held_cut, held_alike)), Some((fewer_held_cut, fewer_held_alike))) =
        (held_before.split_last(), fewer_held_before.split_last())
    else {
        return false;
    };
    let kept: Vec<(usize, usize)> = (0..fewer_held.seen.len())
        .map(|index| (index, index))
        .collect();
    stopped_by_the_scan_time(held, held_stop)
        && stopped_by_the_scan_time(fewer_held, fewer_held_stop)
        && held_stop.object == fewer_held_stop.object
        && held_stop.seen_alike(fewer_held_stop)
        && held_alike.len() == fewer_held_alike.len()
        && held_alike
            .iter()
            .zip(fewer_held_alike)
            .all(|(there, here)| here.seen_alike(there))
        && held_cut.object == fewer_held_cut.object
        && the_same_pass_cut_short_by_the_stop(held_cut, fewer_held_cut)
        && fewer_held.pages_opened_from_the_spill > held.pages_opened_from_the_spill
        && held.verdict == fewer_held.verdict
        && held.reported == fewer_held.reported
        && held.limits == fewer_held.limits
        && objects_correspond(&sighted(&held.seen), &sighted(&fewer_held.seen), &kept).is_ok()
}

fn stopped_by_the_scan_time(scanned: &MatchedContent, last: &Sighting) -> bool {
    matches!(last.sight, Sight::Limit(Limit::ScanTime))
        && scanned.limits.contains(&Limit::ScanTime)
        && scanned.ending == ScanEnding::LimitReached
}

fn seen_alike_up_to_the_stop(held: &[Sighting], before_the_stop: &[Sighting]) -> bool {
    let Some((last, alike)) = before_the_stop.split_last() else {
        return true;
    };
    alike
        .iter()
        .zip(held)
        .all(|(here, there)| here.seen_alike(there))
        && held.get(alike.len()).is_some_and(|whole| {
            last.seen_alike(whole) || the_same_pass_cut_short_by_the_stop(whole, last)
        })
}

fn the_same_pass_cut_short_by_the_stop(whole: &Sighting, cut_short: &Sighting) -> bool {
    let (
        Sight::Matched {
            matched_as,
            length,
            reads,
        },
        Sight::Matched {
            matched_as: matched_as_cut_short,
            length: length_cut_short,
            reads: reads_cut_short,
        },
    ) = (&whole.sight, &cut_short.sight)
    else {
        return false;
    };
    whole.depth == cut_short.depth
        && whole.ancestors == cut_short.ancestors
        && whole.within == cut_short.within
        && whole.kind == cut_short.kind
        && matched_as == matched_as_cut_short
        && length == length_cut_short
        && reads_cut_short_by_the_stop(reads, reads_cut_short, |read| {
            Some((read.offset, read.length))
        })
}

fn noted(sighting: &Sighting) -> Noted {
    match &sighting.sight {
        Sight::Alert {
            name,
            class,
            trusted,
        } => Noted::Alert {
            name: name.clone(),
            kind: match class {
                AlertClass::Weak => AlertKind::Weak,
                AlertClass::Strong => AlertKind::Strong,
                AlertClass::PotentiallyUnwanted => AlertKind::PotentiallyUnwanted,
            },
            trusted: *trusted,
        },
        Sight::Limit(limit) => Noted::Limit {
            limit: format!("{limit:?}"),
            object: sighting.object.0,
        },
        Sight::Matched { .. }
        | Sight::Hashed(_)
        | Sight::TrustTested(_)
        | Sight::SectionHashed { .. }
        | Sight::Fact(_)
        | Sight::Entry(_) => Noted::Other,
    }
}

fn reports(scanned: &MatchedContent, derived: &DerivedReport) -> bool {
    let ending = match scanned.ending {
        ScanEnding::Complete => DerivedEnding::Complete,
        ScanEnding::LimitReached => DerivedEnding::LimitReached,
        ScanEnding::Incomplete(_) => return false,
    };
    let verdict = match scanned.verdict {
        Verdict::StrongIndicator => DerivedVerdict::StrongIndicator,
        Verdict::PotentiallyUnwanted => DerivedVerdict::PotentiallyUnwanted,
        Verdict::NotWhollyScanned => DerivedVerdict::NotWhollyScanned,
        Verdict::NothingFound => DerivedVerdict::NothingFound,
        Verdict::Trusted => return false,
    };
    let report = DerivedReport::of(
        verdict,
        scanned.reported.clone(),
        scanned
            .limits
            .iter()
            .map(|limit| format!("{limit:?}"))
            .collect(),
    );
    ending == derived.ending() && report == *derived
}

fn a_web_page_was_seen(scanned: &MatchedContent) -> bool {
    scanned.seen.iter().any(|sighting| {
        sighting.kind == ObjectKind::Html || sighting.ancestors.contains(&ObjectKind::Html)
    })
}

fn producing_again_crossed_the_scan_time(
    longest_scan: ScanTime,
    held_work_spent: u64,
    fewer_held_work_spent: u64,
) -> bool {
    let allowed = longest_scan.work_allowed();
    held_work_spent <= allowed
        && fewer_held_work_spent >= allowed
        && fewer_held_work_spent > held_work_spent
}

fn as_sighted(sighting: &Sighting) -> Sighted {
    Sighted {
        object: sighting.object.0,
        parent: sighting.parent.map(|parent| parent.0),
        within: match sighting.within {
            ObjectKind::Ole2 => Holder::Ole2,
            _ => Holder::Other,
        },
        a_script: sighting.kind == ObjectKind::Script,
        seen: match &sighting.sight {
            Sight::Matched { .. } => Seen::Matched,
            Sight::Hashed(_) | Sight::TrustTested(_) => Seen::Hashed,
            Sight::SectionHashed { .. } => Seen::SectionHashed,
            Sight::Alert { .. } => Seen::Alert,
            Sight::Fact(Fact::Script(_)) => Seen::ScriptFact,
            Sight::Fact(_) => Seen::OtherFact,
            Sight::Entry(_) => Seen::Entry,
            Sight::Limit(Limit::MostProducedBytesHeld) => Seen::HeldBytesLimit,
            Sight::Limit(_) => Seen::OtherLimit,
        },
    }
}

fn report_differs_only_by(
    held: &MatchedContent,
    none_held: &MatchedContent,
    lost: &[&Sighting],
    objects_adding_the_limit: usize,
) -> bool {
    let mut lost_alerts = Vec::new();
    let mut lost_limits = Vec::new();
    for sighting in lost {
        match &sighting.sight {
            Sight::Alert { name, .. } => lost_alerts.push(name.as_str()),
            Sight::Limit(limit) => lost_limits.push(*limit),
            Sight::Matched { .. }
            | Sight::Hashed(_)
            | Sight::TrustTested(_)
            | Sight::SectionHashed { .. }
            | Sight::Entry(_)
            | Sight::Fact(_) => {}
        }
    }
    let held_bytes_limits = |limits: &[Limit]| {
        limits
            .iter()
            .filter(|limit| **limit == Limit::MostProducedBytesHeld)
            .count()
    };
    let mut named_only_with_none_held = objects_adding_the_limit;
    let mut held_limits_not_yet_found = held.limits.clone();
    for limit in &none_held.limits {
        if let Some(at) = held_limits_not_yet_found
            .iter()
            .position(|held_limit| held_limit == limit)
        {
            held_limits_not_yet_found.remove(at);
        } else if *limit == Limit::MostProducedBytesHeld && named_only_with_none_held > 0 {
            named_only_with_none_held = named_only_with_none_held.saturating_sub(1);
        } else {
            return false;
        }
    }
    if named_only_with_none_held > 0 {
        return false;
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
        only_these_extra(held_limits_not_yet_found.iter().copied(), &[], &lost_limits);
    let none_held_named_the_held_bytes_limit = held_bytes_limits(&none_held.limits) > 0;
    reported_explained
        && limits_explained
        && the_verdict_the_lost_names_leave(
            held,
            none_held,
            lost,
            none_held_named_the_held_bytes_limit,
        )
}

fn the_verdict_the_lost_names_leave(
    held: &MatchedContent,
    none_held: &MatchedContent,
    lost: &[&Sighting],
    a_limit_explains_not_wholly_scanned: bool,
) -> bool {
    let counting_toward_the_verdict = |sighting: &Sighting, wanted: AlertClass| {
        matches!(
            sighting.sight,
            Sight::Alert {
                class,
                trusted: Some(false),
                ..
            } if class == wanted
        )
    };
    let a_strong_alert_lost = lost
        .iter()
        .any(|sighting| counting_toward_the_verdict(sighting, AlertClass::Strong));
    let a_strong_alert_kept = none_held
        .seen
        .iter()
        .any(|sighting| counting_toward_the_verdict(sighting, AlertClass::Strong));
    let a_potentially_unwanted_alert_kept = none_held
        .seen
        .iter()
        .any(|sighting| counting_toward_the_verdict(sighting, AlertClass::PotentiallyUnwanted));
    let some_name_lost = none_held.reported.len() < held.reported.len();
    let every_name_lost = none_held.reported.is_empty() && !held.reported.is_empty();
    if none_held.verdict == Verdict::NothingFound {
        return false;
    }
    let none_held_found_nothing =
        none_held.verdict == Verdict::NotWhollyScanned && a_limit_explains_not_wholly_scanned;
    let unchanged_with_the_names_that_remain = held.verdict == none_held.verdict
        && match none_held.verdict {
            Verdict::StrongIndicator => a_strong_alert_kept,
            Verdict::PotentiallyUnwanted => a_potentially_unwanted_alert_kept,
            Verdict::NothingFound | Verdict::NotWhollyScanned | Verdict::Trusted => true,
        };
    unchanged_with_the_names_that_remain
        || (held.verdict == Verdict::NothingFound && none_held_found_nothing)
        || (every_name_lost
            && none_held_found_nothing
            && matches!(
                held.verdict,
                Verdict::StrongIndicator | Verdict::PotentiallyUnwanted
            ))
        || (some_name_lost
            && !none_held.reported.is_empty()
            && a_strong_alert_lost
            && !a_strong_alert_kept
            && a_potentially_unwanted_alert_kept
            && held.verdict == Verdict::StrongIndicator
            && none_held.verdict == Verdict::PotentiallyUnwanted)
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

#[cfg(test)]
mod tests {
    use debar_formats::{Fact, Limit, ScriptLanguage};
    use debar_image::ObjectKind;
    use debar_matching::ObjectDigests;
    use debar_scan::{
        AlertClass, ContentRead, LayerId, MatchedContent, ScanEnding, ScanTime, Sight, Sighting,
        Verdict,
    };

    use super::{
        a_known_defect_explains, both_stopped_by_the_scan_time_the_bounded_sooner,
        damage_named_once_more_on_the_holder_explains, first_difference,
        producing_again_crossed_the_scan_time, report_differs_only_by,
        the_scan_work_limit_reached_sooner_explains,
    };

    const OLE2: ObjectKind = ObjectKind::Ole2;
    const PDF: ObjectKind = ObjectKind::Pdf;
    const ZIP: ObjectKind = ObjectKind::Zip;
    const TEXT: ObjectKind = ObjectKind::Text;
    const SCRIPT: ObjectKind = ObjectKind::Script;
    const BINARY: ObjectKind = ObjectKind::BinaryData;

    #[derive(Clone)]
    struct Object {
        id: u64,
        parent: Option<u64>,
        depth: u32,
        ancestors: Vec<ObjectKind>,
        kind: ObjectKind,
    }

    fn top_level(id: u64, kind: ObjectKind) -> Object {
        Object {
            id,
            parent: None,
            depth: 0,
            ancestors: Vec::new(),
            kind,
        }
    }

    fn part_of(container: &Object, id: u64, kind: ObjectKind) -> Object {
        Object {
            id,
            parent: Some(container.id),
            depth: container.depth.saturating_add(1),
            ancestors: [&[container.kind], container.ancestors.as_slice()].concat(),
            kind,
        }
    }

    fn numbered(object: &Object, id: u64) -> Object {
        Object {
            id,
            ..object.clone()
        }
    }

    fn sighted(object: &Object, depth: u32, kind: ObjectKind, sight: Sight) -> Sighting {
        Sighting {
            object: LayerId(object.id),
            parent: object.parent.map(LayerId),
            depth,
            ancestors: object.ancestors.clone(),
            within: object.kind,
            kind,
            sight,
        }
    }

    fn read_of(kind: ObjectKind, length: u64) -> Sight {
        Sight::Matched {
            matched_as: kind,
            length,
            reads: vec![ContentRead {
                offset: 0,
                length,
                sha256: [u8::try_from(length % 256).unwrap_or(0); 32],
            }],
        }
    }

    fn matched(object: &Object, length: u64) -> Sighting {
        sighted(
            object,
            object.depth,
            object.kind,
            read_of(object.kind, length),
        )
    }

    fn hashed(object: &Object) -> Sighting {
        sighted(
            object,
            object.depth,
            object.kind,
            Sight::Hashed(ObjectDigests::default()),
        )
    }

    fn alert(object: &Object, name: &str, class: AlertClass) -> Sighting {
        alert_sighted(object, name, class, false)
    }

    fn trusted_alert(object: &Object, name: &str, class: AlertClass) -> Sighting {
        alert_sighted(object, name, class, true)
    }

    fn alert_sighted(object: &Object, name: &str, class: AlertClass, trusted: bool) -> Sighting {
        sighted(
            object,
            object.depth,
            object.kind,
            Sight::Alert {
                name: name.to_owned(),
                class,
                trusted: Some(trusted),
            },
        )
    }

    fn section_hashed(object: &Object, start: u32, md5_first_byte: u8) -> Sighting {
        sighted(
            object,
            object.depth,
            object.kind,
            Sight::SectionHashed {
                start,
                length: 0x200,
                digests: ObjectDigests {
                    md5: Some([md5_first_byte; 16]),
                    ..ObjectDigests::default()
                },
            },
        )
    }

    fn view(object: &Object, kind: ObjectKind, length: u64) -> Sighting {
        sighted(
            object,
            object.depth.saturating_add(1),
            kind,
            read_of(kind, length),
        )
    }

    fn vba_project_text(document: &Object) -> Sighting {
        view(document, SCRIPT, 7)
    }

    fn fact(object: &Object, fact: Fact) -> Sighting {
        sighted(object, object.depth, object.kind, Sight::Fact(fact))
    }

    fn script_fact(pdf: &Object) -> Sighting {
        fact(pdf, Fact::Script(ScriptLanguage::JavaScript))
    }

    fn held_bytes_named(object: &Object) -> Sighting {
        sighted(
            object,
            object.depth,
            object.kind,
            Sight::Limit(Limit::MostProducedBytesHeld),
        )
    }

    fn scanned(seen: Vec<Sighting>, ending: ScanEnding) -> MatchedContent {
        MatchedContent {
            seen,
            verdict: Verdict::NothingFound,
            reported: Vec::new(),
            limits: Vec::new(),
            ending,
            pages_opened_from_the_spill: 0,
        }
    }

    fn complete(seen: Vec<Sighting>) -> MatchedContent {
        scanned(seen, ScanEnding::Complete)
    }

    fn held_bytes_reached(seen: Vec<Sighting>) -> MatchedContent {
        MatchedContent {
            verdict: Verdict::NotWhollyScanned,
            limits: vec![Limit::MostProducedBytesHeld],
            ..scanned(seen, ScanEnding::LimitReached)
        }
    }

    fn with_limits(mut scanned: MatchedContent, limits: usize) -> MatchedContent {
        scanned.limits = vec![Limit::MostProducedBytesHeld; limits];
        scanned
    }

    fn scan_time_named(object: &Object) -> Sighting {
        sighted(
            object,
            object.depth,
            object.kind,
            Sight::Limit(Limit::ScanTime),
        )
    }

    fn stopped_on_scan_time(seen: Vec<Sighting>) -> MatchedContent {
        MatchedContent {
            verdict: Verdict::NotWhollyScanned,
            limits: vec![Limit::ScanTime],
            ..scanned(seen, ScanEnding::LimitReached)
        }
    }

    fn a_decoded_member() -> (Object, Object) {
        let archive = top_level(0, ObjectKind::Bzip2);
        let member = part_of(&archive, 1, BINARY);
        (archive, member)
    }

    #[test]
    fn the_scan_work_limit_reached_only_holding_fewer_bytes_after_the_same_sightings_is_explained()
    {
        let (archive, member) = a_decoded_member();

        assert!(the_scan_work_limit_reached_sooner_explains(
            &complete(vec![
                matched(&member, 9),
                hashed(&member),
                matched(&archive, 7)
            ]),
            &stopped_on_scan_time(vec![
                matched(&member, 9),
                hashed(&member),
                matched(&archive, 7),
                scan_time_named(&archive),
            ]),
        ));
    }

    #[test]
    fn a_detection_lost_after_the_scan_time_stop_leaves_the_scan_not_wholly_scanned() {
        let (archive, member) = a_decoded_member();
        let held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Body".to_owned()],
            ..complete(vec![
                matched(&member, 9),
                alert(&member, "Test.Body", AlertClass::Strong),
            ])
        };

        assert!(the_scan_work_limit_reached_sooner_explains(
            &held,
            &stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)]),
        ));
    }

    #[test]
    fn a_sighting_changed_before_the_scan_time_stop_is_not_explained() {
        let (archive, member) = a_decoded_member();

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &complete(vec![matched(&member, 9), matched(&archive, 7)]),
            &stopped_on_scan_time(vec![matched(&member, 8), scan_time_named(&archive)]),
        ));
    }

    #[test]
    fn a_sighting_after_the_scan_work_limit_is_not_explained() {
        let (archive, member) = a_decoded_member();

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &complete(vec![matched(&member, 9), matched(&archive, 7)]),
            &stopped_on_scan_time(vec![
                matched(&member, 9),
                scan_time_named(&archive),
                matched(&archive, 7),
            ]),
        ));
    }

    #[test]
    fn the_scan_work_limit_reached_only_holding_more_bytes_is_not_explained() {
        let (archive, member) = a_decoded_member();

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)]),
            &complete(vec![matched(&member, 9), matched(&archive, 7)]),
        ));
    }

    #[test]
    fn a_limit_named_before_the_scan_time_stop_that_the_held_scan_does_not_name_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let fewer_held = MatchedContent {
            limits: vec![Limit::LargestFile, Limit::ScanTime],
            ..stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &complete(vec![matched(&member, 9), matched(&archive, 7)]),
            &fewer_held,
        ));
    }

    fn a_member_matched_then_the_archive(archive: &Object, member: &Object) -> MatchedContent {
        complete(vec![matched(member, 9), matched(archive, 7)])
    }

    #[test]
    fn a_clean_verdict_over_a_scan_stopped_on_scan_time_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let fewer_held = MatchedContent {
            verdict: Verdict::NothingFound,
            ..stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &a_member_matched_then_the_archive(&archive, &member),
            &fewer_held,
        ));
    }

    #[test]
    fn a_detection_lost_to_the_scan_time_stop_with_a_clean_verdict_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Body".to_owned()],
            ..complete(vec![
                matched(&member, 9),
                alert(&member, "Test.Body", AlertClass::Strong),
            ])
        };
        let fewer_held = MatchedContent {
            verdict: Verdict::NothingFound,
            ..stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_detection_verdict_kept_by_an_alert_before_the_scan_time_stop_is_explained() {
        let (archive, member) = a_decoded_member();
        let found = alert(&member, "Test.Body", AlertClass::Strong);
        let held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Body".to_owned()],
            ..complete(vec![
                matched(&member, 9),
                found.clone(),
                matched(&archive, 7),
            ])
        };
        let fewer_held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Body".to_owned()],
            ..stopped_on_scan_time(vec![matched(&member, 9), found, scan_time_named(&archive)])
        };

        assert!(the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn the_scan_work_limit_reached_on_both_sides_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let held = stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)]);
        let fewer_held = stopped_on_scan_time(vec![scan_time_named(&archive)]);

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_scan_time_sighting_in_a_scan_that_did_not_end_on_a_limit_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let fewer_held = MatchedContent {
            ending: ScanEnding::Complete,
            ..stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &a_member_matched_then_the_archive(&archive, &member),
            &fewer_held,
        ));
    }

    #[test]
    fn a_scan_time_stop_beside_a_held_scan_that_did_not_end_whole_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let held = scanned(
            vec![matched(&member, 9), matched(&archive, 7)],
            ScanEnding::Incomplete("an object could not be read".to_owned()),
        );

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)]),
        ));
    }

    #[test]
    fn a_name_reported_only_holding_fewer_bytes_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let fewer_held = MatchedContent {
            reported: vec!["Test.Body".to_owned()],
            ..stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &a_member_matched_then_the_archive(&archive, &member),
            &fewer_held,
        ));
    }

    #[test]
    fn sightings_before_the_scan_time_stop_that_belong_to_other_objects_are_not_explained() {
        let (archive, member) = a_decoded_member();
        let sibling = part_of(&archive, 2, BINARY);

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &complete(vec![
                matched(&member, 9),
                matched(&sibling, 9),
                matched(&archive, 7)
            ]),
            &stopped_on_scan_time(vec![
                matched(&member, 9),
                matched(&member, 9),
                scan_time_named(&archive),
            ]),
        ));
    }

    #[test]
    fn producing_again_crosses_the_scan_time_only_where_the_allowance_lies_between_the_spends() {
        let longest = ScanTime::from_milliseconds(5);
        let allowed = longest.work_allowed();

        assert!(producing_again_crossed_the_scan_time(
            longest,
            allowed.saturating_sub(1),
            allowed.saturating_add(1)
        ));
        assert!(!producing_again_crossed_the_scan_time(
            longest,
            allowed.saturating_add(1),
            allowed.saturating_add(2)
        ));
        assert!(!producing_again_crossed_the_scan_time(
            longest,
            allowed.saturating_sub(2),
            allowed.saturating_sub(1)
        ));
    }

    #[test]
    fn a_name_reported_before_the_scan_time_stop_and_missing_from_the_report_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let found = alert(&member, "Test.Body", AlertClass::Strong);
        let later = part_of(&archive, 2, BINARY);
        let held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Body".to_owned(), "Test.Later".to_owned()],
            ..complete(vec![
                matched(&member, 9),
                found.clone(),
                alert(&later, "Test.Later", AlertClass::Strong),
            ])
        };
        let fewer_held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Later".to_owned()],
            ..stopped_on_scan_time(vec![matched(&member, 9), found, scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn content_left_out_under_the_held_bytes_limit_with_a_clean_verdict_is_not_a_known_defect() {
        let document = top_level(0, OLE2);
        let stream = part_of(&document, 2, BINARY);
        let fewer_held = MatchedContent {
            verdict: Verdict::NothingFound,
            ..held_bytes_reached(vec![
                held_bytes_named(&document),
                matched(&numbered(&stream, 1), 7),
                matched(&document, 7),
            ])
        };

        assert!(!a_known_defect_explains(
            &complete(vec![
                vba_project_text(&document),
                matched(&stream, 7),
                matched(&document, 7),
            ]),
            &fewer_held,
        ));
    }

    #[test]
    fn a_name_reported_whose_alert_lies_after_the_scan_time_stop_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let later = part_of(&archive, 2, BINARY);
        let held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Later".to_owned()],
            ..complete(vec![
                matched(&member, 9),
                alert(&later, "Test.Later", AlertClass::Strong),
            ])
        };
        let fewer_held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Later".to_owned()],
            ..stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_limit_reached_before_the_scan_time_stop_is_carried_into_the_report() {
        let (archive, member) = a_decoded_member();
        let held = held_bytes_reached(vec![
            held_bytes_named(&member),
            matched(&member, 9),
            matched(&archive, 7),
        ]);
        let fewer_held = MatchedContent {
            limits: vec![Limit::MostProducedBytesHeld, Limit::ScanTime],
            ..stopped_on_scan_time(vec![
                held_bytes_named(&member),
                matched(&member, 9),
                scan_time_named(&archive),
            ])
        };

        assert!(the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_limit_reached_before_the_scan_time_stop_and_dropped_from_the_report_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let held = held_bytes_reached(vec![
            held_bytes_named(&member),
            matched(&member, 9),
            matched(&archive, 7),
        ]);
        let fewer_held = stopped_on_scan_time(vec![
            held_bytes_named(&member),
            matched(&member, 9),
            scan_time_named(&archive),
        ]);

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_trusted_alert_before_the_scan_time_stop_reports_no_name_and_no_detection() {
        let (archive, member) = a_decoded_member();
        let trusted = trusted_alert(&member, "Test.Body", AlertClass::Strong);
        let held = complete(vec![
            matched(&member, 9),
            trusted.clone(),
            matched(&archive, 7),
        ]);
        let reporting_it = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Body".to_owned()],
            ..stopped_on_scan_time(vec![
                matched(&member, 9),
                trusted.clone(),
                scan_time_named(&archive),
            ])
        };
        let reporting_nothing = stopped_on_scan_time(vec![
            matched(&member, 9),
            trusted,
            scan_time_named(&archive),
        ]);

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &reporting_it
        ));
        assert!(the_scan_work_limit_reached_sooner_explains(
            &held,
            &reporting_nothing
        ));
    }

    #[test]
    fn a_scan_time_stop_left_out_of_the_report_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let fewer_held = MatchedContent {
            limits: Vec::new(),
            ..stopped_on_scan_time(vec![matched(&member, 9), scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &a_member_matched_then_the_archive(&archive, &member),
            &fewer_held,
        ));
    }

    fn matched_in_runs(object: &Object, runs: &[(u64, u64, u8)]) -> Sighting {
        matched_as_in_runs(object, object.kind, object.kind, 9, runs)
    }

    fn matched_as_in_runs(
        object: &Object,
        kind: ObjectKind,
        matched_as: ObjectKind,
        length: u64,
        runs: &[(u64, u64, u8)],
    ) -> Sighting {
        sighted(
            object,
            object.depth,
            kind,
            Sight::Matched {
                matched_as,
                length,
                reads: runs
                    .iter()
                    .map(|(offset, length, digest)| ContentRead {
                        offset: *offset,
                        length: *length,
                        sha256: [*digest; 32],
                    })
                    .collect(),
            },
        )
    }

    #[test]
    fn a_pass_cut_short_by_the_scan_time_stop_after_reads_the_held_scan_makes_is_explained() {
        let (archive, member) = a_decoded_member();
        let held = complete(vec![
            matched_in_runs(&member, &[(0, 4, 1), (4, 5, 2)]),
            matched(&archive, 7),
        ]);
        let fewer_held = stopped_on_scan_time(vec![
            matched_in_runs(&member, &[(0, 4, 1)]),
            scan_time_named(&archive),
        ]);

        assert!(the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_pass_whose_last_read_the_scan_time_stop_cut_shorter_is_explained() {
        let (archive, member) = a_decoded_member();
        let held = complete(vec![
            matched_in_runs(&member, &[(0, 4, 1), (4, 5, 2)]),
            matched(&archive, 7),
        ]);
        let fewer_held = stopped_on_scan_time(vec![
            matched_in_runs(&member, &[(0, 4, 1), (4, 3, 7)]),
            scan_time_named(&archive),
        ]);

        assert!(the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_pass_cut_short_by_the_scan_time_stop_with_a_read_the_held_scan_does_not_make_is_not_explained()
     {
        let (archive, member) = a_decoded_member();
        let held = complete(vec![
            matched_in_runs(&member, &[(0, 4, 1), (4, 5, 2)]),
            matched(&archive, 7),
        ]);
        let fewer_held = stopped_on_scan_time(vec![
            matched_in_runs(&member, &[(0, 4, 3)]),
            scan_time_named(&archive),
        ]);

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_name_the_held_scan_drops_from_its_own_report_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let found = alert(&member, "Test.Body", AlertClass::Strong);
        let held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: Vec::new(),
            ..complete(vec![
                matched(&member, 9),
                found.clone(),
                matched(&archive, 7),
            ])
        };
        let fewer_held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Body".to_owned()],
            ..stopped_on_scan_time(vec![matched(&member, 9), found, scan_time_named(&archive)])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_limit_the_held_scan_drops_from_its_own_report_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let held = complete(vec![
            held_bytes_named(&member),
            matched(&member, 9),
            matched(&archive, 7),
        ]);
        let fewer_held = MatchedContent {
            limits: vec![Limit::MostProducedBytesHeld, Limit::ScanTime],
            ..stopped_on_scan_time(vec![
                held_bytes_named(&member),
                matched(&member, 9),
                scan_time_named(&archive),
            ])
        };

        assert!(!the_scan_work_limit_reached_sooner_explains(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn vba_project_text_left_out_where_the_ole2_names_the_held_bytes_limit_is_a_known_defect() {
        let document = top_level(0, OLE2);
        let stream = part_of(&document, 2, BINARY);

        assert!(a_known_defect_explains(
            &complete(vec![
                vba_project_text(&document),
                matched(&stream, 7),
                matched(&document, 7),
            ]),
            &held_bytes_reached(vec![
                held_bytes_named(&document),
                matched(&numbered(&stream, 1), 7),
                matched(&document, 7),
            ]),
        ));
    }

    #[test]
    fn content_left_out_where_nothing_names_the_held_bytes_limit_is_not_a_known_defect() {
        let document = top_level(0, OLE2);

        assert!(!a_known_defect_explains(
            &complete(vec![vba_project_text(&document), matched(&document, 7)]),
            &complete(vec![matched(&document, 7)]),
        ));
    }

    fn damage_named(object: &Object) -> Sighting {
        sighted(
            object,
            object.depth,
            object.kind,
            Sight::Limit(Limit::DamagedStructure),
        )
    }

    fn damaged(seen: Vec<Sighting>) -> MatchedContent {
        let limits = seen
            .iter()
            .filter(|sighting| matches!(sighting.sight, Sight::Limit(_)))
            .map(|_| Limit::DamagedStructure)
            .collect();
        MatchedContent {
            verdict: Verdict::NotWhollyScanned,
            limits,
            ..scanned(seen, ScanEnding::LimitReached)
        }
    }

    fn a_universal_binary_and_its_slice() -> (Object, Object) {
        let binary = top_level(0, ObjectKind::MachOUniversal);
        let slice = part_of(&binary, 1, BINARY);
        (binary, slice)
    }

    fn a_damaged_slice(binary: &Object, slice: &Object) -> Vec<Sighting> {
        vec![matched(slice, 29), damage_named(slice), matched(binary, 57)]
    }

    #[test]
    fn damage_of_a_part_named_once_more_on_its_holder_is_explained() {
        let (binary, slice) = a_universal_binary_and_its_slice();
        let held = a_damaged_slice(&binary, &slice);
        let once_more = [held.clone(), vec![damage_named(&binary)]].concat();

        assert!(damage_named_once_more_on_the_holder_explains(
            &damaged(held.clone()),
            &damaged(once_more.clone()),
        ));
        assert!(!damage_named_once_more_on_the_holder_explains(
            &damaged(once_more),
            &damaged(held),
        ));
    }

    #[test]
    fn damage_named_twice_more_is_not_explained() {
        let (binary, slice) = a_universal_binary_and_its_slice();
        let held = a_damaged_slice(&binary, &slice);
        let twice_more = [
            held.clone(),
            vec![damage_named(&binary), damage_named(&binary)],
        ]
        .concat();

        assert!(!damage_named_once_more_on_the_holder_explains(
            &damaged(held),
            &damaged(twice_more),
        ));
    }

    #[test]
    fn damage_named_on_an_object_whose_parts_name_none_is_not_explained() {
        let (binary, slice) = a_universal_binary_and_its_slice();
        let sibling = part_of(&binary, 2, BINARY);
        let whole = vec![matched(&slice, 29), matched(&binary, 57)];
        let held = a_damaged_slice(&binary, &slice);

        for (held, on) in [(whole, &binary), (held.clone(), &sibling), (held, &slice)] {
            let once_more = [held.clone(), vec![damage_named(on)]].concat();
            assert!(!damage_named_once_more_on_the_holder_explains(
                &damaged(held),
                &damaged(once_more),
            ));
        }
    }

    #[test]
    fn another_limit_named_once_more_on_the_holder_is_not_explained() {
        let (binary, slice) = a_universal_binary_and_its_slice();
        let held = a_damaged_slice(&binary, &slice);
        let once_more = [held.clone(), vec![scan_time_named(&binary)]].concat();

        assert!(!damage_named_once_more_on_the_holder_explains(
            &damaged(held),
            &damaged(once_more),
        ));
    }

    #[test]
    fn damage_named_once_more_beside_any_other_difference_is_not_explained() {
        let (binary, slice) = a_universal_binary_and_its_slice();
        let found = alert(&binary, "Eicar", AlertClass::Strong);
        let held = [a_damaged_slice(&binary, &slice), vec![found]].concat();
        let detected = |seen: Vec<Sighting>| MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Eicar".to_owned()],
            ..damaged(seen)
        };
        let once_more = detected([held.clone(), vec![damage_named(&binary)]].concat());
        let held = detected(held);
        let without_the_alert = MatchedContent {
            seen: once_more
                .seen
                .iter()
                .filter(|sighting| !matches!(sighting.sight, Sight::Alert { .. }))
                .cloned()
                .collect(),
            ..once_more.clone()
        };

        assert!(damage_named_once_more_on_the_holder_explains(
            &held, &once_more
        ));
        for changed in [
            without_the_alert,
            MatchedContent {
                verdict: Verdict::NotWhollyScanned,
                ..once_more.clone()
            },
            MatchedContent {
                reported: Vec::new(),
                ..once_more.clone()
            },
            MatchedContent {
                ending: ScanEnding::Complete,
                ..once_more.clone()
            },
            MatchedContent {
                limits: held.limits.clone(),
                ..once_more
            },
        ] {
            assert!(!damage_named_once_more_on_the_holder_explains(
                &held, &changed
            ));
        }
    }

    fn the_pdf_left_out_not_wholly_scanned(limits: Vec<Limit>) -> (MatchedContent, MatchedContent) {
        let pdf = top_level(0, PDF);
        let stream = part_of(&pdf, 1, TEXT);
        let object = part_of(&pdf, 2, TEXT);
        let held = complete(vec![
            matched(&pdf, 7),
            matched(&stream, 64),
            matched(&object, 17),
            view(&object, TEXT, 17),
            script_fact(&pdf),
        ]);
        let none_held = MatchedContent {
            verdict: Verdict::NotWhollyScanned,
            limits,
            ..scanned(
                vec![
                    matched(&pdf, 7),
                    held_bytes_named(&pdf),
                    matched(&stream, 64),
                ],
                ScanEnding::LimitReached,
            )
        };
        (held, none_held)
    }

    #[test]
    fn not_wholly_scanned_where_the_scan_holding_none_names_no_limit_is_not_a_known_defect() {
        let (held, none_held) = the_pdf_left_out_not_wholly_scanned(Vec::new());

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn not_wholly_scanned_where_both_scans_name_the_held_bytes_limit_is_left_by_an_alert_lost_to_it()
     {
        let held = MatchedContent {
            verdict: Verdict::StrongIndicator,
            reported: vec!["Test.Vba".to_owned()],
            limits: vec![Limit::MostProducedBytesHeld],
            ..scanned(Vec::new(), ScanEnding::LimitReached)
        };
        let none_held = MatchedContent {
            verdict: Verdict::NotWhollyScanned,
            limits: vec![Limit::MostProducedBytesHeld],
            ..scanned(Vec::new(), ScanEnding::LimitReached)
        };
        let document = top_level(0, OLE2);
        let lost_alert = sighted(
            &document,
            0,
            OLE2,
            Sight::Alert {
                name: "Test.Vba".to_owned(),
                class: AlertClass::Strong,
                trusted: Some(false),
            },
        );

        assert!(report_differs_only_by(&held, &none_held, &[&lost_alert], 0));
    }

    #[test]
    fn a_limit_named_by_one_pdf_does_not_excuse_what_a_sibling_pdf_leaves_out() {
        let zip = top_level(0, ZIP);
        let naming = part_of(&zip, 1, PDF);
        let sibling = part_of(&zip, 2, PDF);
        let its_object = part_of(&sibling, 3, TEXT);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&zip, 7),
                matched(&naming, 7),
                matched(&sibling, 8),
                matched(&its_object, 9),
                script_fact(&sibling),
            ]),
            &held_bytes_reached(vec![
                matched(&zip, 7),
                matched(&naming, 7),
                held_bytes_named(&naming),
                matched(&sibling, 8),
            ]),
        ));
    }

    #[test]
    fn a_page_stream_of_a_pdf_that_names_the_held_bytes_limit_left_out_is_not_a_known_defect() {
        let pdf = top_level(0, PDF);
        let page_stream = part_of(&pdf, 1, TEXT);
        let attachment = part_of(&pdf, 2, BINARY);

        for lost in [&page_stream, &attachment] {
            let both = complete(vec![
                matched(&pdf, 7),
                matched(&page_stream, 64),
                view(&page_stream, TEXT, 64),
                matched(&attachment, 9),
            ]);
            let one_lost = held_bytes_reached(
                [
                    matched(&pdf, 7),
                    held_bytes_named(&pdf),
                    matched(&page_stream, 64),
                    view(&page_stream, TEXT, 64),
                    matched(&attachment, 9),
                ]
                .into_iter()
                .filter(|sighting| sighting.object != LayerId(lost.id))
                .collect(),
            );

            assert!(!a_known_defect_explains(&both, &one_lost));
        }
    }

    #[test]
    fn a_zip_member_left_out_where_a_pdf_names_the_held_bytes_limit_is_not_a_known_defect() {
        let pdf = top_level(0, PDF);
        let archive = part_of(&pdf, 1, ZIP);
        let member = part_of(&archive, 2, TEXT);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                matched(&archive, 7),
                matched(&member, 7),
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&pdf),
                matched(&archive, 7),
            ]),
        ));
    }

    #[test]
    fn an_archive_left_out_where_an_ole2_names_the_held_bytes_limit_is_not_a_known_defect() {
        let document = top_level(0, OLE2);
        let archive = part_of(&document, 1, ZIP);
        let member = part_of(&archive, 2, TEXT);
        let stream = part_of(&document, 3, BINARY);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&archive, 7),
                matched(&member, 7),
                vba_project_text(&document),
                matched(&stream, 7),
                matched(&document, 7),
            ]),
            &held_bytes_reached(vec![
                held_bytes_named(&document),
                matched(&numbered(&stream, 1), 7),
                matched(&document, 7),
            ]),
        ));
    }

    #[test]
    fn what_lies_inside_a_part_of_a_pdf_that_names_the_held_bytes_limit_is_not_a_known_defect() {
        let pdf = top_level(0, PDF);
        let attachment = part_of(&pdf, 1, ZIP);
        let member = part_of(&attachment, 2, TEXT);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                matched(&attachment, 7),
                matched(&member, 7),
                script_fact(&pdf),
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&pdf),
                matched(&attachment, 7),
            ]),
        ));
    }

    #[test]
    fn a_fact_other_than_a_script_left_out_where_a_pdf_names_the_held_bytes_limit_is_not_a_known_defect()
     {
        let pdf = top_level(0, PDF);

        assert!(!a_known_defect_explains(
            &complete(vec![matched(&pdf, 7), fact(&pdf, Fact::ExternalLink)]),
            &held_bytes_reached(vec![matched(&pdf, 7), held_bytes_named(&pdf)]),
        ));
    }

    #[test]
    fn a_changed_sighting_is_never_a_known_defect() {
        let document = top_level(0, OLE2);

        assert!(!a_known_defect_explains(
            &complete(vec![vba_project_text(&document), matched(&document, 7)]),
            &held_bytes_reached(vec![
                held_bytes_named(&document),
                view(&document, SCRIPT, 8),
                matched(&document, 7),
            ]),
        ));
    }

    #[test]
    fn a_loss_is_charged_to_the_object_it_belongs_to_when_sightings_repeat() {
        let zip = top_level(0, ZIP);
        let naming = part_of(&zip, 1, OLE2);
        let silent = part_of(&zip, 3, OLE2);

        assert!(!a_known_defect_explains(
            &complete(vec![
                vba_project_text(&naming),
                matched(&naming, 7),
                vba_project_text(&silent),
                matched(&silent, 8),
            ]),
            &held_bytes_reached(vec![
                held_bytes_named(&naming),
                vba_project_text(&numbered(&silent, 2)),
                matched(&naming, 7),
                matched(&numbered(&silent, 2), 8),
            ]),
        ));
    }

    #[test]
    fn a_verdict_lost_with_some_names_still_reported_is_not_a_known_defect() {
        let document = top_level(0, OLE2);
        let mut held = complete(vec![
            vba_project_text(&document),
            sighted(
                &document,
                1,
                SCRIPT,
                Sight::Alert {
                    name: "Test.Macro".to_owned(),
                    class: AlertClass::Strong,
                    trusted: Some(false),
                },
            ),
            matched(&document, 7),
        ]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Other".to_owned(), "Test.Macro".to_owned()];
        let mut none_held =
            held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]);
        none_held.reported = vec!["Test.Other".to_owned()];

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_fact_of_a_part_left_out_where_a_pdf_names_the_held_bytes_limit_is_not_a_known_defect() {
        let pdf = top_level(0, PDF);
        let part = part_of(&pdf, 1, TEXT);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                matched(&part, 17),
                fact(&part, Fact::ExternalLink),
                script_fact(&pdf),
            ]),
            &held_bytes_reached(vec![matched(&pdf, 7), held_bytes_named(&pdf)]),
        ));
    }

    #[test]
    fn one_lost_alert_explains_one_lost_report_not_two() {
        let document = top_level(0, OLE2);
        let mut held = complete(vec![
            vba_project_text(&document),
            sighted(
                &document,
                1,
                SCRIPT,
                Sight::Alert {
                    name: "Test.Macro".to_owned(),
                    class: AlertClass::Strong,
                    trusted: Some(false),
                },
            ),
            matched(&document, 7),
        ]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Macro".to_owned(), "Test.Macro".to_owned()];
        let none_held =
            held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]);

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_held_bytes_limit_named_by_an_object_whose_loss_it_explains_nothing_is_not_a_known_defect()
    {
        let pdf = top_level(0, PDF);
        let archive = top_level(1, ZIP);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                script_fact(&pdf),
                matched(&archive, 7)
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&pdf),
                matched(&archive, 7),
                held_bytes_named(&archive),
            ]),
        ));
    }

    #[test]
    fn vba_text_of_an_ole2_in_a_pdf_left_out_where_the_ole2_names_the_held_bytes_limit_is_a_known_defect()
     {
        let pdf = top_level(0, PDF);
        let document = part_of(&pdf, 1, OLE2);

        assert!(a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                vba_project_text(&document),
                matched(&document, 7),
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&document),
                matched(&document, 7),
            ]),
        ));
    }

    #[test]
    fn a_pdf_s_held_bytes_limit_does_not_borrow_the_loss_of_an_ole2_inside_it() {
        let pdf = top_level(0, PDF);
        let document = part_of(&pdf, 1, OLE2);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                vba_project_text(&document),
                matched(&document, 7),
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&pdf),
                held_bytes_named(&document),
                matched(&document, 7),
            ]),
        ));
    }

    #[test]
    fn a_second_pdf_naming_the_held_bytes_limit_without_a_loss_of_its_own_is_not_a_known_defect() {
        let zip = top_level(0, ZIP);
        let naming = part_of(&zip, 1, PDF);
        let idle = part_of(&zip, 3, PDF);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&zip, 7),
                matched(&naming, 7),
                matched(&part_of(&naming, 2, TEXT), 17),
                script_fact(&naming),
                matched(&idle, 8),
            ]),
            &held_bytes_reached(vec![
                matched(&zip, 7),
                matched(&naming, 7),
                held_bytes_named(&naming),
                matched(&numbered(&idle, 2), 8),
                held_bytes_named(&numbered(&idle, 2)),
            ]),
        ));
    }

    #[test]
    fn a_second_object_naming_the_held_bytes_limit_beside_one_the_held_scan_reports_is_a_known_defect()
     {
        let zip = top_level(0, ZIP);
        let reaching = part_of(&zip, 1, OLE2);
        let naming = part_of(&zip, 2, OLE2);

        assert!(a_known_defect_explains(
            &with_limits(
                complete(vec![
                    matched(&zip, 7),
                    held_bytes_named(&reaching),
                    matched(&reaching, 7),
                    vba_project_text(&naming),
                    matched(&naming, 8),
                ]),
                1
            ),
            &with_limits(
                held_bytes_reached(vec![
                    matched(&zip, 7),
                    held_bytes_named(&reaching),
                    matched(&reaching, 7),
                    held_bytes_named(&naming),
                    matched(&naming, 8),
                ]),
                2
            ),
        ));
    }

    #[test]
    fn more_held_bytes_limits_reported_than_objects_naming_it_is_not_a_known_defect() {
        let document = top_level(0, OLE2);

        assert!(!a_known_defect_explains(
            &complete(vec![vba_project_text(&document), matched(&document, 7)]),
            &with_limits(
                held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]),
                2
            ),
        ));
    }

    #[test]
    fn an_ole2_naming_the_held_bytes_limit_twice_is_one_object_and_adds_the_limit_once() {
        let document = top_level(0, OLE2);

        assert!(!a_known_defect_explains(
            &complete(vec![
                vba_project_text(&document),
                vba_project_text(&document),
                matched(&document, 7),
            ]),
            &with_limits(
                held_bytes_reached(vec![
                    held_bytes_named(&document),
                    held_bytes_named(&document),
                    matched(&document, 7),
                ]),
                2
            ),
        ));
    }

    #[test]
    fn an_object_the_held_scan_already_reports_at_the_held_bytes_limit_adds_it_no_second_time() {
        let document = top_level(0, OLE2);

        assert!(!a_known_defect_explains(
            &with_limits(
                complete(vec![
                    held_bytes_named(&document),
                    vba_project_text(&document),
                    matched(&document, 7),
                ]),
                1
            ),
            &with_limits(
                held_bytes_reached(vec![
                    held_bytes_named(&document),
                    held_bytes_named(&document),
                    matched(&document, 7),
                ]),
                2
            ),
        ));
    }

    #[test]
    fn two_sibling_ole2s_of_one_depth_naming_the_held_bytes_limit_are_two_objects() {
        let zip = top_level(0, ZIP);
        let first = part_of(&zip, 1, OLE2);
        let second = part_of(&zip, 2, OLE2);

        assert!(a_known_defect_explains(
            &complete(vec![
                matched(&zip, 7),
                vba_project_text(&first),
                vba_project_text(&second),
                matched(&first, 7),
                matched(&second, 8),
            ]),
            &with_limits(
                held_bytes_reached(vec![
                    matched(&zip, 7),
                    held_bytes_named(&first),
                    held_bytes_named(&second),
                    matched(&first, 7),
                    matched(&second, 8),
                ]),
                2
            ),
        ));
    }

    #[test]
    fn a_pdf_part_whose_hash_is_still_seen_is_not_left_out() {
        let pdf = top_level(0, PDF);
        let object = part_of(&pdf, 1, TEXT);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                matched(&object, 17),
                alert(&object, "Test.Object", AlertClass::Strong),
                hashed(&object),
                script_fact(&pdf),
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&pdf),
                hashed(&object),
            ]),
        ));
    }

    #[test]
    fn a_pdf_part_whose_view_is_still_seen_is_not_left_out() {
        let pdf = top_level(0, PDF);
        let object = part_of(&pdf, 1, TEXT);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                matched(&object, 17),
                view(&object, TEXT, 17),
                script_fact(&pdf),
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&pdf),
                view(&object, TEXT, 17),
            ]),
        ));
    }

    #[test]
    fn a_kept_sighting_charged_to_another_object_with_none_held_is_never_a_known_defect() {
        let zip = top_level(0, ZIP);
        let first = part_of(&zip, 1, OLE2);
        let second = part_of(&zip, 2, OLE2);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&zip, 7),
                vba_project_text(&first),
                matched(&first, 7),
                matched(&second, 7),
            ]),
            &held_bytes_reached(vec![
                matched(&zip, 7),
                held_bytes_named(&first),
                matched(&second, 7),
                matched(&first, 7),
            ]),
        ));
    }

    #[test]
    fn a_pdf_part_lost_while_a_child_embedded_in_it_is_still_scanned_is_not_left_out() {
        let pdf = top_level(0, PDF);
        let stream = part_of(&pdf, 1, TEXT);
        let embedded = part_of(&stream, 2, BINARY);

        assert!(!a_known_defect_explains(
            &complete(vec![
                matched(&pdf, 7),
                matched(&stream, 17),
                hashed(&stream),
                matched(&embedded, 9),
                hashed(&embedded),
                script_fact(&pdf),
            ]),
            &held_bytes_reached(vec![
                matched(&pdf, 7),
                held_bytes_named(&pdf),
                matched(&embedded, 9),
                hashed(&embedded),
            ]),
        ));
    }

    #[test]
    fn vba_project_text_lost_while_its_digests_are_still_tested_is_not_left_out() {
        let document = top_level(0, OLE2);
        let text_hashed = sighted(
            &document,
            1,
            SCRIPT,
            Sight::Hashed(ObjectDigests::default()),
        );

        assert!(!a_known_defect_explains(
            &complete(vec![
                vba_project_text(&document),
                text_hashed.clone(),
                matched(&document, 7),
            ]),
            &held_bytes_reached(vec![
                held_bytes_named(&document),
                text_hashed,
                matched(&document, 7),
            ]),
        ));
    }

    fn vba_text_with_its_alert_lost(
        kept_class: AlertClass,
        none_held_verdict: Verdict,
        none_held_reported: &[&str],
    ) -> (MatchedContent, MatchedContent) {
        let document = top_level(0, OLE2);
        let mut held = complete(vec![
            vba_project_text(&document),
            sighted(
                &document,
                1,
                SCRIPT,
                Sight::Alert {
                    name: "Test.Macro".to_owned(),
                    class: AlertClass::Strong,
                    trusted: Some(false),
                },
            ),
            matched(&document, 7),
            alert(&document, "Test.Unwanted", kept_class),
        ]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Macro".to_owned(), "Test.Unwanted".to_owned()];
        let mut none_held = held_bytes_reached(vec![
            held_bytes_named(&document),
            matched(&document, 7),
            alert(&document, "Test.Unwanted", kept_class),
        ]);
        none_held.verdict = none_held_verdict;
        none_held.reported = none_held_reported
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        (held, none_held)
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_as_a_lost_alert_takes_its_name_is_a_known_defect()
     {
        let (held, none_held) = vba_text_with_its_alert_lost(
            AlertClass::PotentiallyUnwanted,
            Verdict::PotentiallyUnwanted,
            &["Test.Unwanted"],
        );

        assert!(a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_with_no_name_lost_is_not_a_known_defect() {
        let (held, none_held) = vba_text_with_its_alert_lost(
            AlertClass::PotentiallyUnwanted,
            Verdict::PotentiallyUnwanted,
            &["Test.Macro", "Test.Unwanted"],
        );

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn one_child_matched_where_two_siblings_are_matched_with_none_held_is_a_difference() {
        let zip = top_level(0, ZIP);
        let child = part_of(&zip, 1, TEXT);
        let sibling = part_of(&zip, 2, TEXT);
        let held = complete(vec![matched(&zip, 7), matched(&child, 9), hashed(&child)]);
        let none_held = complete(vec![matched(&zip, 7), matched(&child, 9), hashed(&sibling)]);

        assert!(first_difference(&held, &none_held).is_some());
    }

    #[test]
    fn the_same_sightings_numbered_otherwise_with_none_held_are_no_difference() {
        let zip = top_level(0, ZIP);
        let child = part_of(&zip, 1, TEXT);
        let held = complete(vec![matched(&zip, 7), matched(&child, 9), hashed(&child)]);
        let renumbered = numbered(&child, 5);
        let none_held = complete(vec![
            matched(&zip, 7),
            matched(&renumbered, 9),
            hashed(&renumbered),
        ]);

        assert!(first_difference(&held, &none_held).is_none());
    }

    #[test]
    fn vba_text_lost_where_both_scans_name_the_held_bytes_limit_is_a_known_defect() {
        let document = top_level(0, OLE2);

        assert!(a_known_defect_explains(
            &with_limits(
                complete(vec![
                    vba_project_text(&document),
                    held_bytes_named(&document),
                    matched(&document, 7),
                ]),
                1
            ),
            &held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]),
        ));
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_while_a_strong_alert_is_kept_is_not_a_known_defect()
     {
        let (held, none_held) = vba_text_with_its_alert_lost(
            AlertClass::Strong,
            Verdict::PotentiallyUnwanted,
            &["Test.Unwanted"],
        );

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_scan_holding_none_that_names_the_limit_in_a_sighting_but_not_in_its_report_is_not_a_known_defect()
     {
        let document = top_level(0, OLE2);
        let stream = part_of(&document, 2, BINARY);
        let held = complete(vec![
            vba_project_text(&document),
            matched(&stream, 7),
            matched(&document, 7),
        ]);
        let seen = vec![
            held_bytes_named(&document),
            matched(&numbered(&stream, 1), 7),
            matched(&document, 7),
        ];

        assert!(a_known_defect_explains(
            &held,
            &held_bytes_reached(seen.clone())
        ));
        assert!(!a_known_defect_explains(
            &held,
            &MatchedContent {
                limits: Vec::new(),
                ..held_bytes_reached(seen)
            }
        ));
    }

    #[test]
    fn an_object_naming_the_limit_beside_one_the_held_scan_reports_adds_it_to_the_report_of_the_scan_holding_none()
     {
        let zip = top_level(0, ZIP);
        let first = part_of(&zip, 1, OLE2);
        let second = part_of(&zip, 3, OLE2);
        let held = with_limits(
            complete(vec![
                vba_project_text(&first),
                held_bytes_named(&first),
                vba_project_text(&second),
                matched(&second, 8),
            ]),
            1,
        );
        let seen = vec![
            held_bytes_named(&first),
            held_bytes_named(&numbered(&second, 2)),
            matched(&numbered(&second, 2), 8),
        ];

        assert!(a_known_defect_explains(
            &held,
            &with_limits(held_bytes_reached(seen.clone()), 2)
        ));
        assert!(!a_known_defect_explains(
            &held,
            &with_limits(held_bytes_reached(seen), 1)
        ));
    }

    fn vba_text_with_a_strong_alert_lost(
        kept: Vec<Sighting>,
        none_held_verdict: Verdict,
        none_held_reported: &[&str],
    ) -> (MatchedContent, MatchedContent) {
        let document = top_level(0, OLE2);
        let mut held = complete(vec![
            vba_project_text(&document),
            alert_in_script(&document),
            matched(&document, 7),
        ]);
        held.seen.extend(kept.clone());
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Macro".to_owned()];
        held.reported
            .extend(none_held_reported.iter().map(|name| (*name).to_owned()));
        let mut seen = vec![held_bytes_named(&document), matched(&document, 7)];
        seen.extend(kept);
        let mut none_held = held_bytes_reached(seen);
        none_held.verdict = none_held_verdict;
        none_held.reported = none_held_reported
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        (held, none_held)
    }

    fn alert_in_script(document: &Object) -> Sighting {
        sighted(
            document,
            1,
            SCRIPT,
            Sight::Alert {
                name: "Test.Macro".to_owned(),
                class: AlertClass::Strong,
                trusted: Some(false),
            },
        )
    }

    #[test]
    fn an_unchanged_strong_verdict_after_the_only_strong_name_is_lost_is_not_a_known_defect() {
        let (held, none_held) =
            vba_text_with_a_strong_alert_lost(Vec::new(), Verdict::StrongIndicator, &[]);

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn an_unchanged_strong_verdict_while_a_strong_name_remains_is_a_known_defect() {
        let document = top_level(0, OLE2);
        let (held, none_held) = vba_text_with_a_strong_alert_lost(
            vec![alert(&document, "Test.Other", AlertClass::Strong)],
            Verdict::StrongIndicator,
            &["Test.Other"],
        );

        assert!(a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn an_unchanged_strong_verdict_whose_only_remaining_strong_alert_is_trusted_is_not_a_known_defect()
     {
        let document = top_level(0, OLE2);
        let (held, none_held) = vba_text_with_a_strong_alert_lost(
            vec![trusted_alert(&document, "Test.Other", AlertClass::Strong)],
            Verdict::StrongIndicator,
            &[],
        );

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    fn vba_text_with_a_potentially_unwanted_alert_lost(
        kept: Vec<Sighting>,
        none_held_reported: &[&str],
    ) -> (MatchedContent, MatchedContent) {
        let document = top_level(0, OLE2);
        let mut held = complete(vec![
            vba_project_text(&document),
            sighted(
                &document,
                1,
                SCRIPT,
                Sight::Alert {
                    name: "Test.Unwanted".to_owned(),
                    class: AlertClass::PotentiallyUnwanted,
                    trusted: Some(false),
                },
            ),
            matched(&document, 7),
        ]);
        held.seen.extend(kept.clone());
        held.verdict = Verdict::PotentiallyUnwanted;
        held.reported = vec!["Test.Unwanted".to_owned()];
        held.reported
            .extend(none_held_reported.iter().map(|name| (*name).to_owned()));
        let mut seen = vec![held_bytes_named(&document), matched(&document, 7)];
        seen.extend(kept);
        let mut none_held = held_bytes_reached(seen);
        none_held.verdict = Verdict::PotentiallyUnwanted;
        none_held.reported = none_held_reported
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        (held, none_held)
    }

    #[test]
    fn an_unchanged_potentially_unwanted_verdict_after_the_only_such_name_is_lost_is_not_a_known_defect()
     {
        let (held, none_held) = vba_text_with_a_potentially_unwanted_alert_lost(Vec::new(), &[]);

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn an_unchanged_potentially_unwanted_verdict_while_such_a_name_remains_is_a_known_defect() {
        let document = top_level(0, OLE2);
        let (held, none_held) = vba_text_with_a_potentially_unwanted_alert_lost(
            vec![alert(
                &document,
                "Test.Other",
                AlertClass::PotentiallyUnwanted,
            )],
            &["Test.Other"],
        );

        assert!(a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_beside_a_kept_trusted_strong_alert_is_a_known_defect()
     {
        let document = top_level(0, OLE2);
        let (mut held, mut none_held) = vba_text_with_its_alert_lost(
            AlertClass::PotentiallyUnwanted,
            Verdict::PotentiallyUnwanted,
            &["Test.Unwanted"],
        );
        let trusted = trusted_alert(&document, "Test.Trusted", AlertClass::Strong);
        held.seen.insert(1, trusted.clone());
        none_held.seen.insert(1, trusted);

        assert!(a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_as_the_lost_strong_alert_was_trusted_is_not_a_known_defect()
     {
        let document = top_level(0, OLE2);
        let mut held = complete(vec![
            vba_project_text(&document),
            sighted(
                &document,
                1,
                SCRIPT,
                Sight::Alert {
                    name: "Test.Macro".to_owned(),
                    class: AlertClass::Strong,
                    trusted: Some(true),
                },
            ),
            matched(&document, 7),
            alert(&document, "Test.Unwanted", AlertClass::PotentiallyUnwanted),
        ]);
        held.verdict = Verdict::StrongIndicator;
        held.reported = vec!["Test.Macro".to_owned(), "Test.Unwanted".to_owned()];
        let mut none_held = held_bytes_reached(vec![
            held_bytes_named(&document),
            matched(&document, 7),
            alert(&document, "Test.Unwanted", AlertClass::PotentiallyUnwanted),
        ]);
        none_held.verdict = Verdict::PotentiallyUnwanted;
        none_held.reported = vec!["Test.Unwanted".to_owned()];

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn section_digests_that_differ_with_none_held_are_a_difference() {
        let executable = top_level(0, ObjectKind::WindowsExecutable);
        let held = complete(vec![
            matched(&executable, 7),
            section_hashed(&executable, 0x200, 1),
        ]);
        let none_held = complete(vec![
            matched(&executable, 7),
            section_hashed(&executable, 0x200, 2),
        ]);

        assert!(first_difference(&held, &none_held).is_some());
        assert!(first_difference(&held, &held.clone()).is_none());
    }

    #[test]
    fn a_section_digest_lost_with_none_held_is_not_a_known_defect_even_where_a_vba_loss_is() {
        let document = top_level(0, OLE2);
        let held = complete(vec![
            vba_project_text(&document),
            section_hashed(&document, 0x200, 1),
            matched(&document, 7),
        ]);
        let vba_alone = held_bytes_reached(vec![
            held_bytes_named(&document),
            section_hashed(&document, 0x200, 1),
            matched(&document, 7),
        ]);
        let with_the_digest_lost =
            held_bytes_reached(vec![held_bytes_named(&document), matched(&document, 7)]);

        assert!(a_known_defect_explains(&held, &vba_alone));
        assert!(!a_known_defect_explains(&held, &with_the_digest_lost));
    }

    fn vba_view_losing_strong_and_unwanted_alerts_beside(
        kept_unwanted: Sighting,
    ) -> (MatchedContent, MatchedContent) {
        let document = top_level(0, OLE2);
        let lost = |name: &str, class: AlertClass| {
            sighted(
                &document,
                1,
                SCRIPT,
                Sight::Alert {
                    name: name.to_owned(),
                    class,
                    trusted: Some(false),
                },
            )
        };
        let kept = vec![
            trusted_alert(&document, "Test.TrustedStrong", AlertClass::Strong),
            kept_unwanted,
        ];
        let mut held = complete(
            [
                vba_project_text(&document),
                lost("Test.Macro", AlertClass::Strong),
                lost("Test.Unwanted", AlertClass::PotentiallyUnwanted),
                matched(&document, 7),
            ]
            .into_iter()
            .chain(kept.clone())
            .collect(),
        );
        held.verdict = Verdict::StrongIndicator;
        held.reported = ["Test.Macro", "Test.Retained", "Test.Unwanted"]
            .map(str::to_owned)
            .to_vec();
        let mut none_held = held_bytes_reached(
            [held_bytes_named(&document), matched(&document, 7)]
                .into_iter()
                .chain(kept)
                .collect(),
        );
        none_held.verdict = Verdict::PotentiallyUnwanted;
        none_held.reported = vec!["Test.Retained".to_owned()];
        (held, none_held)
    }

    #[test]
    fn a_strong_verdict_falling_to_potentially_unwanted_needs_an_untrusted_potentially_unwanted_alert_to_remain()
     {
        let document = top_level(0, OLE2);
        let (held, none_held) = vba_view_losing_strong_and_unwanted_alerts_beside(alert(
            &document,
            "Test.Kept",
            AlertClass::PotentiallyUnwanted,
        ));
        assert!(a_known_defect_explains(&held, &none_held));

        let (held, none_held) = vba_view_losing_strong_and_unwanted_alerts_beside(trusted_alert(
            &document,
            "Test.TrustedUnwanted",
            AlertClass::PotentiallyUnwanted,
        ));
        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn an_unchanged_strong_verdict_whose_only_remaining_alert_is_weak_and_never_trust_checked_is_not_a_known_defect()
     {
        let document = top_level(0, OLE2);
        let weak = sighted(
            &document,
            document.depth,
            document.kind,
            Sight::Alert {
                name: "Test.Weak".to_owned(),
                class: AlertClass::Weak,
                trusted: None,
            },
        );
        let (held, none_held) =
            vba_text_with_a_strong_alert_lost(vec![weak], Verdict::StrongIndicator, &[]);

        assert!(!a_known_defect_explains(&held, &none_held));
    }

    #[test]
    fn a_lost_held_bytes_limit_sighting_cannot_stand_in_for_the_limit_an_object_adds_to_the_report_of_none_held()
     {
        let document = top_level(0, OLE2);
        let lost_limit = held_bytes_named(&document);
        let held = with_limits(complete(Vec::new()), 1);

        assert!(!report_differs_only_by(
            &held,
            &with_limits(held_bytes_reached(Vec::new()), 1),
            &[&lost_limit],
            1
        ));
        assert!(report_differs_only_by(
            &held,
            &with_limits(held_bytes_reached(Vec::new()), 2),
            &[&lost_limit],
            1
        ));
    }

    fn stopped_after_reads(object: &Object, runs: &[(u64, u64, u8)], pages: u64) -> MatchedContent {
        MatchedContent {
            pages_opened_from_the_spill: pages,
            ..stopped_on_scan_time(vec![matched_in_runs(object, runs), scan_time_named(object)])
        }
    }

    const WHOLE_READS: [(u64, u64, u8); 2] = [(0, 4, 1), (4, 5, 2)];
    const CUT_SHORTER: [(u64, u64, u8); 2] = [(0, 4, 1), (4, 3, 7)];
    const SPILL_PAGES: u64 = 640;

    #[test]
    fn both_stopped_by_the_scan_time_the_bounded_sooner_after_opening_spill_pages_is_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after_reads(&member, &CUT_SHORTER, SPILL_PAGES);

        assert!(both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn both_stopped_with_no_more_spill_pages_than_the_unbounded_run_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, SPILL_PAGES);
        let fewer_held = stopped_after_reads(&member, &CUT_SHORTER, SPILL_PAGES);

        assert!(!both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn both_stopped_sooner_without_opening_spill_pages_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after_reads(&member, &CUT_SHORTER, 0);

        assert!(!both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn both_stopped_with_a_read_before_the_last_that_differs_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after_reads(&member, &[(0, 4, 9), (4, 3, 7)], SPILL_PAGES);

        assert!(!both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn both_stopped_with_the_bounded_run_reading_further_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &CUT_SHORTER, 0);
        let fewer_held = stopped_after_reads(&member, &WHOLE_READS, SPILL_PAGES);

        assert!(!both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn both_stopped_in_different_objects_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let held = MatchedContent {
            pages_opened_from_the_spill: 0,
            ..stopped_on_scan_time(vec![
                matched_in_runs(&member, &WHOLE_READS),
                scan_time_named(&archive),
            ])
        };
        let fewer_held = stopped_after_reads(&member, &CUT_SHORTER, SPILL_PAGES);

        assert!(!both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }

    #[test]
    fn a_stop_only_the_bounded_run_reports_is_not_explained_here() {
        let (_, member) = a_decoded_member();
        let held = complete(vec![matched_in_runs(&member, &WHOLE_READS)]);
        let fewer_held = stopped_after_reads(&member, &CUT_SHORTER, SPILL_PAGES);

        assert!(!both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }

    fn stopped_after(seen: Vec<Sighting>, pages: u64) -> MatchedContent {
        MatchedContent {
            pages_opened_from_the_spill: pages,
            ..stopped_on_scan_time(seen)
        }
    }

    fn the_bounded_sooner_explains(held: &MatchedContent, fewer_held: &MatchedContent) -> bool {
        both_stopped_by_the_scan_time_the_bounded_sooner(held, fewer_held)
    }

    #[test]
    fn both_stopped_with_an_earlier_sighting_that_differs_is_not_explained() {
        let (archive, member) = a_decoded_member();
        let held = stopped_after(
            vec![
                matched(&archive, 7),
                matched_in_runs(&member, &WHOLE_READS),
                scan_time_named(&member),
            ],
            0,
        );
        let fewer_held = stopped_after(
            vec![
                matched(&archive, 8),
                matched_in_runs(&member, &CUT_SHORTER),
                scan_time_named(&member),
            ],
            SPILL_PAGES,
        );

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_the_pass_cut_short_in_another_object_is_not_explained() {
        let (_, member) = a_decoded_member();
        let another = numbered(&member, 2);
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after(
            vec![
                matched_in_runs(&another, &CUT_SHORTER),
                scan_time_named(&member),
            ],
            SPILL_PAGES,
        );

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_the_pass_cut_short_of_another_kind_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after(
            vec![
                matched_as_in_runs(&member, ObjectKind::Script, member.kind, 9, &CUT_SHORTER),
                scan_time_named(&member),
            ],
            SPILL_PAGES,
        );

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_the_pass_cut_short_matched_as_another_kind_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after(
            vec![
                matched_as_in_runs(&member, member.kind, ObjectKind::Script, 9, &CUT_SHORTER),
                scan_time_named(&member),
            ],
            SPILL_PAGES,
        );

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_the_pass_cut_short_of_another_length_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after(
            vec![
                matched_as_in_runs(&member, member.kind, member.kind, 10, &CUT_SHORTER),
                scan_time_named(&member),
            ],
            SPILL_PAGES,
        );

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_the_last_read_at_another_offset_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = stopped_after_reads(&member, &[(0, 4, 1), (5, 3, 7)], SPILL_PAGES);

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_another_verdict_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = MatchedContent {
            verdict: Verdict::NothingFound,
            ..stopped_after_reads(&member, &CUT_SHORTER, SPILL_PAGES)
        };

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_other_limits_reached_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = stopped_after_reads(&member, &WHOLE_READS, 0);
        let fewer_held = MatchedContent {
            limits: vec![Limit::ScanTime, Limit::MostProducedBytesHeld],
            ..stopped_after_reads(&member, &CUT_SHORTER, SPILL_PAGES)
        };

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_by_a_limit_other_than_the_scan_time_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held_bytes_named = |object: &Object| {
            sighted(
                object,
                object.depth,
                object.kind,
                Sight::Limit(Limit::MostProducedBytesHeld),
            )
        };
        let held = held_bytes_reached(vec![
            matched_in_runs(&member, &WHOLE_READS),
            held_bytes_named(&member),
        ]);
        let fewer_held = MatchedContent {
            pages_opened_from_the_spill: SPILL_PAGES,
            ..held_bytes_reached(vec![
                matched_in_runs(&member, &CUT_SHORTER),
                held_bytes_named(&member),
            ])
        };

        assert!(!the_bounded_sooner_explains(&held, &fewer_held));
    }

    #[test]
    fn both_stopped_with_different_names_reported_is_not_explained() {
        let (_, member) = a_decoded_member();
        let held = MatchedContent {
            reported: vec!["Test.Found".to_owned()],
            ..stopped_after_reads(&member, &WHOLE_READS, 0)
        };
        let fewer_held = stopped_after_reads(&member, &CUT_SHORTER, SPILL_PAGES);

        assert!(!both_stopped_by_the_scan_time_the_bounded_sooner(
            &held,
            &fewer_held
        ));
    }
}

#[cfg(test)]
mod a_container_trusted_by_its_signature {
    use debar_formats::FormatModule;
    use debar_image::Image;
    use debar_scan::{FormatModules, ScanSettings, scan_with_modules};

    use crate::seen_alike_however_many_produced_bytes_are_held;
    use crate::test_container::{
        ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, add_body,
        signed_test_container_image_builder,
    };

    const MODULES: &[&dyn FormatModule] = &[&SIGNED_TEST_CONTAINER_MODULE];

    type Outcome = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_one_byte_certificate_table_is_seen_alike_however_many_produced_bytes_are_held() -> Outcome
    {
        let mut builder = signed_test_container_image_builder()?;
        add_body(&mut builder, "Test.Body", b"BODY")?;
        let image = builder.finish()?;
        let image = Image::open(&image)?;
        let container = ContainerWriter::new()
            .trusted_by_its_signature(&[0])
            .end()
            .finish();

        seen_alike_however_many_produced_bytes_are_held(
            &ScanSettings::default(),
            |settings, observer| {
                scan_with_modules(
                    &image,
                    &container.as_slice(),
                    settings,
                    FormatModules::new(MODULES),
                    observer,
                )
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod a_text_too_long_to_finish_within_four_times_the_scan_time {
    use debar_formats::FormatModule;
    use debar_image::Image;
    use debar_scan::{
        DeepestLevel, Facts, FormatModules, Limits, Matching, ScanSettings, ScanTime,
        scan_with_modules,
    };

    use crate::seen_alike_however_many_produced_bytes_are_held;
    use crate::test_container::{
        MAGIC, TEST_CONTAINER_MODULE, add_body, add_program_reading_every_byte,
        test_container_image_builder,
    };

    const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    const CONTAINER_BODY: [u8; 15] = [
        0x55, 0x55, 0x05, 0x06, 0x55, 0x00, 0x00, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x55,
    ];
    const LONGEST_SCAN_MILLISECONDS: u64 = 42;
    const LARGEST_FILE: u64 = 32 * 1024 * 252;
    const LARGEST_SCAN: u64 = 128 * 1024 * 51;
    const MOST_FILES: u64 = 43;
    const DEEPEST_LEVEL: u32 = 11;

    type Outcome = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn both_runs_stopping_on_the_scan_time_the_bounded_one_sooner_after_spilling_are_seen_alike()
    -> Outcome {
        let mut builder = test_container_image_builder()?;
        add_body(&mut builder, "Test.Body", b"BODY")?;
        add_program_reading_every_byte(&mut builder, "Test.Program", b"PROG")?;
        let image = builder.finish()?;
        let image = Image::open(&image)?;
        let mut container = MAGIC.to_vec();
        container.extend_from_slice(&[0; 4]);
        container.extend_from_slice(&CONTAINER_BODY);
        let settings = ScanSettings {
            matching: Matching::EveryMatch,
            alert_on_limits: true,
            facts: Facts::Gathered,
            limits: Limits {
                longest_scan: Some(ScanTime::from_milliseconds(LONGEST_SCAN_MILLISECONDS)),
                largest_file: Some(LARGEST_FILE),
                largest_scan: Some(LARGEST_SCAN),
                most_files: Some(MOST_FILES),
                deepest_level: DeepestLevel::new(DEEPEST_LEVEL).ok_or("no such deepest level")?,
                ..Limits::default()
            },
            ..ScanSettings::default()
        };

        seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
            scan_with_modules(
                &image,
                &container.as_slice(),
                settings,
                FormatModules::new(MODULES),
                observer,
            )
        });
        Ok(())
    }
}

#[cfg(test)]
mod a_text_whose_wider_scans_end_on_a_kind_the_image_does_not_describe {
    use debar_formats::FormatModule;
    use debar_image::Image;
    use debar_scan::{
        DeepestLevel, Facts, FormatModules, Limits, Matching, ScanSettings, ScanTime,
        scan_with_modules,
    };

    use crate::seen_alike_however_many_produced_bytes_are_held;
    use crate::test_container::{
        MAGIC, TEST_CONTAINER_MODULE, add_body, add_program_reading_every_byte,
        test_container_image_builder,
    };

    const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    const CONTAINER_BODY: [u8; 24] = [
        0x55, 0x55, 0x05, 0x06, 0x55, 0x00, 0x55, 0x05, 0x06, 0x55, 0x00, 0x00, 0x63, 0x63, 0x63,
        0x63, 0x63, 0x63, 0x63, 0x55, 0x80, 0x00, 0x00, 0x00,
    ];
    const LONGEST_SCAN_MILLISECONDS: u64 = 42;
    const LARGEST_FILE: u64 = 32 * 1024 * 252;
    const LARGEST_SCAN: u64 = 128 * 1024 * 51;
    const MOST_FILES: u64 = 43;
    const DEEPEST_LEVEL: u32 = 11;

    type Outcome = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn both_runs_stopping_on_the_scan_time_the_bounded_one_sooner_after_spilling_are_seen_alike()
    -> Outcome {
        let mut builder = test_container_image_builder()?;
        add_body(&mut builder, "Test.Body", b"BODY")?;
        add_program_reading_every_byte(&mut builder, "Test.Program", b"PROG")?;
        let image = builder.finish()?;
        let image = Image::open(&image)?;
        let mut container = MAGIC.to_vec();
        container.extend_from_slice(&[0; 4]);
        container.extend_from_slice(&CONTAINER_BODY);
        let settings = ScanSettings {
            matching: Matching::FirstMatch,
            alert_on_limits: true,
            facts: Facts::Gathered,
            limits: Limits {
                longest_scan: Some(ScanTime::from_milliseconds(LONGEST_SCAN_MILLISECONDS)),
                largest_file: Some(LARGEST_FILE),
                largest_scan: Some(LARGEST_SCAN),
                most_files: Some(MOST_FILES),
                deepest_level: DeepestLevel::new(DEEPEST_LEVEL).ok_or("no such deepest level")?,
                ..Limits::default()
            },
            ..ScanSettings::default()
        };

        seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
            scan_with_modules(
                &image,
                &container.as_slice(),
                settings,
                FormatModules::new(MODULES),
                observer,
            )
        });
        Ok(())
    }
}

#[cfg(test)]
mod probes_compare_work_only_when_both_scans_did_the_same_job {
    use debar_formats::Limit;
    use debar_scan::{MatchedContent, ScanEnding, Verdict};

    use super::{Probe, work_compared_by_probes};

    const HELD_WORK_SPENT: u64 = 7;
    const FEWER_HELD_WORK_SPENT: u64 = 9;
    const KIND_NOT_DESCRIBED: &str = "the image does not describe the kind Untyped";

    fn probe(ending: ScanEnding, limits: Vec<Limit>, work_spent: u64) -> Probe {
        Probe {
            seen: MatchedContent {
                seen: Vec::new(),
                verdict: Verdict::NotWhollyScanned,
                reported: Vec::new(),
                limits,
                ending,
                pages_opened_from_the_spill: 0,
            },
            work_spent,
        }
    }

    fn incomplete(failure: &str) -> ScanEnding {
        ScanEnding::Incomplete(failure.to_owned())
    }

    #[test]
    fn two_complete_scans_within_the_scan_time_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(ScanEnding::Complete, Vec::new(), HELD_WORK_SPENT),
                &probe(ScanEnding::Complete, Vec::new(), FEWER_HELD_WORK_SPENT),
            ),
            Some((HELD_WORK_SPENT, FEWER_HELD_WORK_SPENT))
        );
    }

    #[test]
    fn a_scan_that_reached_the_scan_time_does_not_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(ScanEnding::Complete, Vec::new(), HELD_WORK_SPENT),
                &probe(
                    ScanEnding::Complete,
                    vec![Limit::ScanTime],
                    FEWER_HELD_WORK_SPENT
                ),
            ),
            None
        );
        assert_eq!(
            work_compared_by_probes(
                &probe(
                    ScanEnding::LimitReached,
                    vec![Limit::ScanTime],
                    HELD_WORK_SPENT
                ),
                &probe(ScanEnding::Complete, Vec::new(), FEWER_HELD_WORK_SPENT),
            ),
            None
        );
    }

    #[test]
    fn two_scans_reaching_the_same_other_limit_after_seeing_alike_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(
                    ScanEnding::LimitReached,
                    vec![Limit::LargestVbaModule],
                    HELD_WORK_SPENT
                ),
                &probe(
                    ScanEnding::LimitReached,
                    vec![Limit::LargestVbaModule],
                    FEWER_HELD_WORK_SPENT
                ),
            ),
            Some((HELD_WORK_SPENT, FEWER_HELD_WORK_SPENT))
        );
    }

    #[test]
    fn two_scans_reaching_different_limits_do_not_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(
                    ScanEnding::LimitReached,
                    vec![Limit::LargestVbaModule],
                    HELD_WORK_SPENT
                ),
                &probe(
                    ScanEnding::LimitReached,
                    vec![Limit::LargestVbaModule, Limit::MostProducedBytesHeld],
                    FEWER_HELD_WORK_SPENT
                ),
            ),
            None
        );
    }

    #[test]
    fn a_scan_reaching_another_limit_against_a_complete_one_does_not_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(ScanEnding::Complete, Vec::new(), HELD_WORK_SPENT),
                &probe(
                    ScanEnding::LimitReached,
                    vec![Limit::LargestVbaModule],
                    FEWER_HELD_WORK_SPENT
                ),
            ),
            None
        );
    }

    #[test]
    fn two_scans_ending_incomplete_alike_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(incomplete(KIND_NOT_DESCRIBED), Vec::new(), HELD_WORK_SPENT),
                &probe(
                    incomplete(KIND_NOT_DESCRIBED),
                    Vec::new(),
                    FEWER_HELD_WORK_SPENT
                ),
            ),
            Some((HELD_WORK_SPENT, FEWER_HELD_WORK_SPENT))
        );
    }

    #[test]
    fn a_scan_ending_incomplete_against_a_complete_one_does_not_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(ScanEnding::Complete, Vec::new(), HELD_WORK_SPENT),
                &probe(
                    incomplete(KIND_NOT_DESCRIBED),
                    Vec::new(),
                    FEWER_HELD_WORK_SPENT
                ),
            ),
            None
        );
    }

    #[test]
    fn two_scans_ending_incomplete_for_different_failures_do_not_compare() {
        assert_eq!(
            work_compared_by_probes(
                &probe(incomplete(KIND_NOT_DESCRIBED), Vec::new(), HELD_WORK_SPENT),
                &probe(
                    incomplete("the spill could not be read"),
                    Vec::new(),
                    FEWER_HELD_WORK_SPENT
                ),
            ),
            None
        );
    }

    #[test]
    fn two_scans_ending_incomplete_after_seeing_differently_do_not_compare() {
        let held = probe(incomplete(KIND_NOT_DESCRIBED), Vec::new(), HELD_WORK_SPENT);
        let mut fewer_held = probe(
            incomplete(KIND_NOT_DESCRIBED),
            Vec::new(),
            FEWER_HELD_WORK_SPENT,
        );
        fewer_held.seen.reported = vec!["Test.Body".to_owned()];
        assert_eq!(work_compared_by_probes(&held, &fewer_held), None);
    }
}

#[cfg(test)]
mod a_bounded_run_stopping_sooner {
    use std::cell::Cell;

    use debar_formats::FormatModule;
    use debar_image::Image;
    use debar_scan::{
        DeepestLevel, FinishedObject, FormatModules, Limits, Matching, ObjectObserver, ScanReport,
        ScanSettings, ScanTime, Sight, Sighting, scan_with_modules,
    };

    use super::NONE_HELD;
    use crate::seen_alike_however_many_produced_bytes_are_held;
    use crate::test_container::{
        MAGIC, TEST_CONTAINER_MODULE, add_body, add_program_reading_every_byte,
        test_container_image_builder,
    };

    const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
    const A_TEXT_NO_WIDER_SCAN_TIME_FINISHES: [u8; 30] = [
        0x55, 0x55, 0x05, 0x06, 0x55, 0x00, 0x6a, 0x6a, 0x6a, 0x6a, 0x6a, 0x6a, 0x6a, 0x6a, 0x6a,
        0x6a, 0x6a, 0x6a, 0x6a, 0x6a, 0x00, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0xd0, 0x63, 0x55,
    ];
    const A_TEXT_A_WIDER_SCAN_TIME_FINISHES: [u8; 15] = [
        0x55, 0x55, 0x05, 0x06, 0x55, 0x00, 0x00, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x55,
    ];
    const A_TEXT_REFUSED_THE_SPILL_JUST_BEFORE_THE_SCAN_TIME: ([u8; 29], [u8; 91]) = (
        [
            0x55, 0x55, 0x05, 0x06, 0x54, 0x00, 0x6a, 0x6a, 0x6a, 0x30, 0x54, 0x48, 0x48, 0x4d,
            0x54, 0x54, 0x63, 0x63, 0xd0, 0x67, 0x74, 0x55, 0x54, 0x54, 0x48, 0x48, 0x3e, 0x00,
            0x68,
        ],
        [0x57; 91],
    );
    const LONGEST_SCAN: ScanTime = ScanTime::from_milliseconds(55);
    const LONGEST_SCAN_ENDING_BEFORE_THE_SPILL_IS_CHARGED: ScanTime =
        ScanTime::from_milliseconds(42);
    const LARGEST_FILE: u64 = 32 * 1024 * 252;
    const LARGEST_SCAN: u64 = 128 * 1024 * 51;
    const MOST_FILES: u64 = 43;
    const DEEPEST_LEVEL: u32 = 11;
    const MILLISECONDS_STOPPED_SOONER: u64 = 10;
    const WIDE_ENOUGH_FOR_BOTH: u64 = 64;
    const PAGES_CLAIMED_OPENED: u64 = 640;
    const REFUSAL: &str = "what a signature sees depends on how many produced bytes are held";

    type Outcome = Result<(), Box<dyn std::error::Error>>;
    type Scan<'s> = dyn Fn(&ScanSettings<'_>, &mut dyn ObjectObserver) -> ScanReport + 's;

    fn is_explained(
        container_body: &[u8],
        scanning: impl Fn(&Scan<'_>, &ScanSettings<'_>, &mut dyn ObjectObserver) -> ScanReport,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        is_explained_within(LONGEST_SCAN, container_body, scanning)
    }

    fn is_explained_within(
        longest_scan: ScanTime,
        container_body: &[u8],
        scanning: impl Fn(&Scan<'_>, &ScanSettings<'_>, &mut dyn ObjectObserver) -> ScanReport,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let mut builder = test_container_image_builder()?;
        add_body(&mut builder, "Test.Body", b"BODY")?;
        add_program_reading_every_byte(&mut builder, "Test.Program", b"PROG")?;
        let image = builder.finish()?;
        let image = Image::open(&image)?;
        let container = [MAGIC, &[0; 4], container_body].concat();
        let settings = ScanSettings {
            matching: Matching::EveryMatch,
            alert_on_limits: true,
            limits: Limits {
                longest_scan: Some(longest_scan),
                largest_file: Some(LARGEST_FILE),
                largest_scan: Some(LARGEST_SCAN),
                most_files: Some(MOST_FILES),
                deepest_level: DeepestLevel::new(DEEPEST_LEVEL).ok_or("no such deepest level")?,
                ..Limits::default()
            },
            ..ScanSettings::default()
        };
        let scan = |settings: &ScanSettings<'_>, observer: &mut dyn ObjectObserver| {
            scan_with_modules(
                &image,
                &container.as_slice(),
                settings,
                FormatModules::new(MODULES),
                observer,
            )
        };
        let compared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            seen_alike_however_many_produced_bytes_are_held(&settings, |settings, observer| {
                scanning(&scan, settings, observer)
            });
        }));
        match compared {
            Ok(()) => Ok(true),
            Err(refusal) => {
                let refusal = refusal.downcast_ref::<String>().ok_or("no message")?;
                assert!(refusal.contains(REFUSAL), "{refusal}");
                Ok(false)
            }
        }
    }

    struct SeeingAnotherByte<'o>(&'o mut dyn ObjectObserver);

    impl ObjectObserver for SeeingAnotherByte<'_> {
        fn object_finished(&mut self, object: &FinishedObject<'_>) {
            self.0.object_finished(object);
        }

        fn records_sightings(&self) -> bool {
            self.0.records_sightings()
        }

        fn sighted(&mut self, mut sighting: Sighting) {
            if let Sight::Matched { reads, .. } = &mut sighting.sight
                && let Some(first) = reads.last_mut().and_then(|read| read.sha256.first_mut())
            {
                *first ^= 1;
            }
            self.0.sighted(sighting);
        }
    }

    const fn is_bounded(settings: &ScanSettings<'_>) -> bool {
        settings.limits.most_produced_bytes_held.is_some()
    }

    #[test]
    fn having_spent_more_on_the_bytes_it_read_is_explained() -> Outcome {
        assert!(is_explained(
            &A_TEXT_NO_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| scan(settings, observer)
        )?);
        Ok(())
    }

    #[test]
    fn having_been_refused_the_spill_just_before_the_scan_time_is_explained() -> Outcome {
        let (text, repeated) = A_TEXT_REFUSED_THE_SPILL_JUST_BEFORE_THE_SCAN_TIME;
        assert!(is_explained_within(
            LONGEST_SCAN_ENDING_BEFORE_THE_SPILL_IS_CHARGED,
            &[text.as_slice(), &repeated].concat(),
            |scan, settings, observer| scan(settings, observer)
        )?);
        Ok(())
    }

    #[test]
    fn having_spent_no_more_is_refused() -> Outcome {
        assert!(!is_explained(
            &A_TEXT_NO_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| {
                if !is_bounded(settings) {
                    return scan(settings, observer);
                }
                let sooner = ScanSettings {
                    limits: Limits {
                        most_produced_bytes_held: None,
                        longest_scan: settings.limits.longest_scan.map(|longest_scan| {
                            ScanTime::from_milliseconds(
                                longest_scan
                                    .milliseconds()
                                    .saturating_sub(MILLISECONDS_STOPPED_SOONER),
                            )
                        }),
                        ..settings.limits
                    },
                    ..*settings
                };
                let mut report = scan(&sooner, observer);
                report.pages_opened_from_the_spill = PAGES_CLAIMED_OPENED;
                report
            }
        )?);
        Ok(())
    }

    #[test]
    fn having_read_another_byte_in_its_last_read_is_refused() -> Outcome {
        assert!(!is_explained(
            &A_TEXT_NO_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| {
                if is_bounded(settings) {
                    scan(settings, &mut SeeingAnotherByte(observer))
                } else {
                    scan(settings, observer)
                }
            }
        )?);
        Ok(())
    }

    #[test]
    fn having_seen_what_it_does_not_see_again_is_refused() -> Outcome {
        let bounded_runs = Cell::new(0u64);
        assert!(!is_explained(
            &A_TEXT_NO_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| {
                if is_bounded(settings) {
                    bounded_runs.set(bounded_runs.get().saturating_add(1));
                    if bounded_runs.get() == 1 {
                        return scan(settings, &mut SeeingAnotherByte(observer));
                    }
                }
                scan(settings, observer)
            }
        )?);
        Ok(())
    }

    fn a_scan_time_only_the_run_holding_every_byte_finishes_within()
    -> Result<ScanTime, Box<dyn std::error::Error>> {
        let wide = ScanTime::from_milliseconds(
            LONGEST_SCAN
                .milliseconds()
                .saturating_mul(WIDE_ENOUGH_FOR_BOTH),
        );
        let spent_holding_every_byte = Cell::new(0);
        let spent_holding_none = Cell::new(0);
        is_explained_within(
            wide,
            &A_TEXT_A_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| {
                let report = scan(settings, observer);
                match settings.limits.most_produced_bytes_held {
                    None => spent_holding_every_byte.set(report.work_spent),
                    Some(NONE_HELD) => spent_holding_none.set(report.work_spent),
                    Some(_) => {}
                }
                report
            },
        )?;
        let between = ScanTime::from_milliseconds(
            spent_holding_every_byte
                .get()
                .div_ceil(ScanTime::from_milliseconds(1).work_allowed())
                .saturating_add(1),
        );
        assert!(spent_holding_none.get() > between.work_allowed());
        Ok(between)
    }

    #[test]
    fn stopping_where_the_run_holding_every_byte_finishes_is_explained_by_the_spill() -> Outcome {
        assert!(is_explained_within(
            a_scan_time_only_the_run_holding_every_byte_finishes_within()?,
            &A_TEXT_A_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| scan(settings, observer)
        )?);
        Ok(())
    }

    #[test]
    fn stopping_where_the_run_holding_every_byte_finishes_is_refused_without_a_page_opened()
    -> Outcome {
        assert!(!is_explained_within(
            a_scan_time_only_the_run_holding_every_byte_finishes_within()?,
            &A_TEXT_A_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| {
                let mut report = scan(settings, observer);
                report.pages_opened_from_the_spill = 0;
                report
            }
        )?);
        Ok(())
    }

    #[test]
    fn stopping_where_the_run_holding_every_byte_finishes_is_refused_after_seeing_another_byte()
    -> Outcome {
        assert!(!is_explained_within(
            a_scan_time_only_the_run_holding_every_byte_finishes_within()?,
            &A_TEXT_A_WIDER_SCAN_TIME_FINISHES,
            |scan, settings, observer| {
                if is_bounded(settings) {
                    scan(settings, &mut SeeingAnotherByte(observer))
                } else {
                    scan(settings, observer)
                }
            }
        )?);
        Ok(())
    }

    #[test]
    fn having_spent_more_in_all_is_explained_where_no_shorter_scan_stops_at_the_same_byte()
    -> Outcome {
        let within_a_shorter = |settings: &ScanSettings<'_>| {
            settings.limits.longest_scan.is_some_and(|longest_scan| {
                longest_scan.milliseconds() < LONGEST_SCAN.milliseconds()
            })
        };
        for (container_body, explained) in [
            (&A_TEXT_A_WIDER_SCAN_TIME_FINISHES[..], true),
            (&A_TEXT_NO_WIDER_SCAN_TIME_FINISHES[..], false),
        ] {
            assert_eq!(
                is_explained(container_body, |scan, settings, observer| {
                    if !is_bounded(settings) && within_a_shorter(settings) {
                        scan(settings, &mut SeeingAnotherByte(observer))
                    } else {
                        scan(settings, observer)
                    }
                })?,
                explained
            );
        }
        Ok(())
    }
}
