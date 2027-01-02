use debar_image::FoundBy;
use debar_scan::{FinishedObject, Limits, ObjectObserver};

pub struct ObjectsWithinTheLimits {
    deepest_level: u32,
    required: Count,
    extra: Count,
}

struct Count {
    most: u64,
    finished: u64,
}

impl ObjectsWithinTheLimits {
    #[must_use]
    pub fn of(limits: &Limits) -> Self {
        Self {
            deepest_level: limits.deepest_level.level(),
            required: Count::allowing(limits.most_files.unwrap_or(u64::MAX)),
            extra: Count::allowing(limits.extra_content.most_files),
        }
    }

    #[must_use]
    pub const fn required_finished(&self) -> u64 {
        self.required.finished
    }
}

impl Count {
    const fn allowing(most: u64) -> Self {
        Self { most, finished: 0 }
    }

    fn one_more_finished(&mut self, content: &str) {
        self.finished = self.finished.saturating_add(1);
        assert!(
            self.finished <= self.most,
            "{} {content} objects finished where {} are allowed",
            self.finished,
            self.most
        );
    }
}

impl ObjectObserver for ObjectsWithinTheLimits {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
        match object.found_by {
            FoundBy::TheReference => self.required.one_more_finished("required"),
            FoundBy::DebarAlone => self.extra.one_more_finished("extra"),
        }
    }

    fn extra_content_waiting(&mut self, waiting: usize) {
        assert!(
            u64::try_from(waiting).is_ok_and(|waiting| waiting <= self.extra.most),
            "{waiting} objects of extra content wait where {} may",
            self.extra.most
        );
    }
}
