use debar_image::Indicator;

const DETECTIONS_LEAVE_ONE_OF: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RoomForFinds {
    left: Option<u64>,
    left_for_detections: Option<u64>,
}

impl RoomForFinds {
    pub(crate) fn of(most: Option<u64>) -> Self {
        Self {
            left: most,
            left_for_detections: most.map(|most| most / DETECTIONS_LEAVE_ONE_OF),
        }
    }

    pub(crate) fn takes(&mut self, bytes: u64) -> bool {
        let Some(left) = self.left else {
            return true;
        };
        let Some(after) = left.checked_sub(bytes) else {
            return false;
        };
        self.left = Some(after);
        true
    }

    pub(crate) fn takes_a_detection(&mut self, bytes: u64) -> bool {
        let Some(left) = self.left_for_detections else {
            return true;
        };
        let Some(after) = left.checked_sub(bytes) else {
            return false;
        };
        if !self.takes(bytes) {
            return false;
        }
        self.left_for_detections = Some(after);
        true
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DetectionsLeftUnlisted {
    pub strong: bool,
    pub potentially_unwanted: bool,
    pub weak: bool,
}

impl DetectionsLeftUnlisted {
    #[must_use]
    pub const fn any(self) -> bool {
        self.strong || self.potentially_unwanted || self.weak
    }

    pub(crate) const fn note(&mut self, indicator: Indicator) {
        match indicator {
            Indicator::Strong => self.strong = true,
            Indicator::PotentiallyUnwanted => self.potentially_unwanted = true,
            Indicator::Weak => self.weak = true,
        }
    }

    #[must_use]
    pub const fn joined_with(self, other: Self) -> Self {
        Self {
            strong: self.strong || other.strong,
            potentially_unwanted: self.potentially_unwanted || other.potentially_unwanted,
            weak: self.weak || other.weak,
        }
    }
}
