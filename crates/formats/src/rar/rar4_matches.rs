const DISTANCES_REMEMBERED: usize = 4;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub length: u32,
    pub distance: u32,
}

#[derive(Default)]
pub struct RememberedMatches {
    distances: [u32; DISTANCES_REMEMBERED],
    next_place: usize,
    last: Match,
}

impl RememberedMatches {
    pub const fn new() -> Self {
        Self {
            distances: [0; DISTANCES_REMEMBERED],
            next_place: 0,
            last: Match {
                length: 0,
                distance: 0,
            },
        }
    }

    pub const fn last(&self) -> Match {
        self.last
    }

    pub const fn set_last(&mut self, last: Match) {
        self.last = last;
    }

    pub fn distance_back(&self, back: usize) -> u32 {
        self.distances
            .get(self.next_place.wrapping_sub(back) % DISTANCES_REMEMBERED)
            .copied()
            .unwrap_or(0)
    }

    pub fn remember_in_turn(&mut self, found: Match) {
        if let Some(place) = self.distances.get_mut(self.next_place) {
            *place = found.distance;
        }
        self.next_place = self.next_place.wrapping_add(1) % DISTANCES_REMEMBERED;
        self.last = found;
    }

    pub fn repeat_from_the_front(&self) -> Option<Match> {
        let [distance, ..] = self.distances;
        (self.last.length != 0).then_some(Match {
            length: self.last.length,
            distance,
        })
    }

    pub fn put_in_front(&mut self, found: Match) {
        let [first, second, third, _] = self.distances;
        self.distances = [found.distance, first, second, third];
        self.last.length = found.length;
    }

    pub fn bring_to_the_front(&mut self, place: usize, length: u32) -> Match {
        if let Some(up_to_the_place) = self.distances.get_mut(..=place) {
            up_to_the_place.rotate_right(1);
        }
        let [distance, ..] = self.distances;
        self.last.length = length;
        Match { length, distance }
    }
}
