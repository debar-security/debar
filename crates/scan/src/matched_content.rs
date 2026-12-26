use debar_formats::Limit;

use crate::report::{Completion, ScanReport, Verdict};
use crate::scan::{FinishedObject, ObjectObserver};
use crate::sightings::Sighting;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedContent {
    pub seen: Vec<Sighting>,
    pub verdict: Verdict,
    pub reported: Vec<String>,
    pub limits: Vec<Limit>,
    pub ending: ScanEnding,
    pub pages_opened_from_the_spill: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEnding {
    Complete,
    LimitReached,
    Incomplete(String),
}

pub fn matched_content(
    scanning: impl FnOnce(&mut dyn ObjectObserver) -> ScanReport,
) -> MatchedContent {
    let mut recorder = SightingRecorder { seen: Vec::new() };
    let report = scanning(&mut recorder);
    let mut reported: Vec<String> = report
        .reported
        .into_iter()
        .map(|reported| reported.name.to_string())
        .collect();
    reported.sort();
    MatchedContent {
        seen: recorder.seen,
        verdict: report.verdict,
        reported,
        limits: report.limits.iter().map(|event| event.limit).collect(),
        ending: match report.completion {
            Completion::Complete => ScanEnding::Complete,
            Completion::LimitReached => ScanEnding::LimitReached,
            Completion::Incomplete(failure) => ScanEnding::Incomplete(failure.to_string()),
        },
        pages_opened_from_the_spill: report.pages_opened_from_the_spill,
    }
}

impl MatchedContent {
    #[must_use]
    pub fn first_difference_from(&self, other: &Self) -> Option<String> {
        let longest = self.seen.len().max(other.seen.len());
        let differing = (0..longest).find_map(|index| {
            let here = self.seen.get(index);
            let there = other.seen.get(index);
            let alike = match (here, there) {
                (Some(here), Some(there)) => here.seen_alike(there),
                (None, None) => true,
                _ => false,
            };
            (!alike).then(|| format!("sighting {index} differs: {here:?} against {there:?}"))
        });
        differing.or_else(|| {
            let report = (&self.verdict, &self.reported, &self.limits, &self.ending);
            let other_report = (
                &other.verdict,
                &other.reported,
                &other.limits,
                &other.ending,
            );
            (report != other_report)
                .then(|| format!("the reports differ: {report:?} against {other_report:?}"))
        })
    }
}

struct SightingRecorder {
    seen: Vec<Sighting>,
}

impl ObjectObserver for SightingRecorder {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        self.seen.push(sighting);
    }
}
