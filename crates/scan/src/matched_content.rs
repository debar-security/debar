use crate::report::{Completion, LayerId, ScanReport};
use crate::scan::{FinishedObject, ObjectObserver};
use crate::sightings::Sighting;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedContent {
    pub seen: Vec<Sighting>,
    pub ending: ScanEnding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEnding {
    Complete,
    Incomplete(String),
}

pub fn matched_content(
    also_observing: &mut dyn ObjectObserver,
    scanning: impl FnOnce(&mut dyn ObjectObserver) -> ScanReport,
) -> MatchedContent {
    let mut recorder = SightingRecorder {
        seen: Vec::new(),
        also_observing,
    };
    let report = scanning(&mut recorder);
    MatchedContent {
        seen: recorder.seen,
        ending: match report.completion {
            Completion::Complete => ScanEnding::Complete,
            Completion::Incomplete(failure) => ScanEnding::Incomplete(failure.to_string()),
        },
    }
}

impl MatchedContent {
    #[must_use]
    pub fn first_difference_from(&self, other: &Self) -> Option<String> {
        let longest = self.seen.len().max(other.seen.len());
        let differing = (0..longest).find_map(|index| {
            let here = self.seen.get(index);
            let there = other.seen.get(index);
            (here != there).then(|| format!("sighting {index} differs: {here:?} against {there:?}"))
        });
        differing.or_else(|| {
            (self.ending != other.ending).then(|| {
                format!(
                    "the scans end differently: {:?} against {:?}",
                    self.ending, other.ending
                )
            })
        })
    }
}

struct SightingRecorder<'a> {
    seen: Vec<Sighting>,
    also_observing: &'a mut dyn ObjectObserver,
}

impl ObjectObserver for SightingRecorder<'_> {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.also_observing.object_finished(object);
    }

    fn view_pushed(&mut self, view: LayerId, of: LayerId) {
        self.also_observing.view_pushed(view, of);
    }

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        self.seen.push(sighting);
    }
}
